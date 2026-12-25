//! sbx-guest-agent: serves one sbx-proto request per vsock connection, each on its own thread.
//!
//! * `Ping` -> `Pong`
//! * `ExecStart` -> runs the command in its own process group with raw stdin/stdout/stderr streaming and the
//!   exact exit code (`128 + signal` when killed). When the host goes away mid-exec the group is SIGKILLed; after
//!   the command exited, what is left in its group goes after [`SESSION_END_GRACE`]. The leader stays unreaped
//!   until then, so the group id can never name another process. Host stdin is queued (bounded, lossless) for its
//!   own writer thread, so a command that does not read it no longer holds up signals or the hangup behind a full
//!   64 KiB pipe. For the in-band `Signal` frame and the hangup that is all: signals stay prompt up to about 1.1 MiB
//!   of unread stdin, a hangup up to about 1.4 MiB on Firecracker vsock (see `stdin_feed`). An `ExecStart` with an
//!   `exec_id` lifts both limits: the exec is registered (a duplicate active id is refused with `duplicate_exec_id`)
//!   and can be reached from a fresh connection, see below.
//! * `ExecSignal { id, signal }` -> `Pong` once `signal` (`1..=64`, else `invalid_signal`) is sent to the process group
//!   of the active exec `id` (queued while it is still starting), or `not_found`.
//! * `ExecKill { id }` -> SIGKILLs that group at once (no grace, whatever stdin is unread), wakes its `exec-control`
//!   wherever it waits, and answers `Pong` only once the leader is reaped and the command's stdin closed (at most
//!   about 5 s, else `kill_timeout`), or `not_found`. See [`exec_ctl`].
//! * `ExecStart { pty: true, cols, rows }` -> the same, on a pseudo-terminal of `cols` x `rows` (80 x 24 by default,
//!   clamped to `1..=1000`) in a session of its own (`setsid`, the terminal as its controlling one, `TERM` defaulting to
//!   `xterm-256color`): all its output is `Stdout`, `StdinEof` is ignored (closing the master would hang it up), and
//!   an in-band `Resize { cols, rows }` resizes the terminal (the kernel sends the `SIGWINCH`). Its teardown (host
//!   gone, the grace over, `ExecKill`) kills the whole session, a shell's jobs in groups of their own included. See
//!   [`pty`].
//! * `ExecResize { id, cols, rows }` -> `Pong` once the terminal of the active `pty` exec `id` is resized (kept for
//!   one still starting), `bad_request` for a size outside `1..=1000` or an exec without a terminal, or `not_found`.
//! * `SyncStart { path }` -> tar of `path` (relative to, and confined under, the sync root; symlinks are
//!   archived as links, never followed), streamed as `SyncChunk`s, then `SyncDone { bytes }`.
//! * `Shutdown` -> `Pong`, then every process is ended, the upper made read-only (clean on disk) and the guest rebooted
//!   (Firecracker exits on the guest's reboot with `reboot=k`), see [`shutdown`]. From then on `ExecStart`,
//!   `SyncStart`, `PrepareSnapshot` and `TcpConnect` are refused with `shutting_down`.
//! * `PrepareSnapshot { freeze }` -> hygiene, `FITRIM`, optional `FIFREEZE` held until `ThawSnapshot` (see
//!   [`snapshot`]).
//! * `TcpConnect { port }` -> connects to the guest's own `127.0.0.1:<port>` (5 s timeout; never another address,
//!   never port 0), answers `TcpConnected`, then splices the vsock connection and the TCP socket byte for byte in
//!   both directions; an EOF on either side is passed on as a write shutdown on the other (see [`tcp_tunnel`]).
//! * `FsStat`, `FsList`, `FsRead`, `FsWriteStart`, `FsMkdir`, `FsMove`, `FsRemove` -> files under the sync root, never
//!   outside it (see [`fs`]); `FsWatchStart` -> changes to them as they happen (see [`watch`]).
//! * `ProcStart` and the other `Proc*` requests -> processes that outlive the connection that started them (see
//!   [`procs`]).
//!
//! At most [`MAX_ACTIVE_CONNS`] connections are served at once; one more is refused with `limit_exceeded`. Not counted,
//! and never refused, are what the host must always get through with (`Ping`, `Shutdown`, signals, kills and
//! `PrepareSnapshot`, of which one runs at a time) and the loopback tunnels, which the host itself bounds.
//!
//! In a base built from an OCI image, every exec and detached process takes the image's environment, working directory
//! and user (see [`oci_runtime`]); the same binary is that base's PID 1 (see [`init`]) and builds such bases (see
//! [`oci_build`]).

mod exec_ctl;
mod fs;
pub mod init;
pub mod oci_build;
mod oci_registry;
pub mod oci_runtime;
pub mod oci_unpack;
mod procs;
mod pty;
mod shutdown;
pub mod snapshot;
mod stdin_feed;
mod watch;

use exec_ctl::{
    ActiveExecs, ExecRegistration, KillWake, RegisterErr, ResizeOutcome, SignalOutcome, KILL_REAP_WAIT,
};
use stdin_feed::StdinFeed;

use sbx_proto::{
    read_msg, valid_exec_id, valid_winsize, write_msg, ExecStart, Message, ProtoError, CHUNK, MAX_WINSIZE,
};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// P2-B: a `pre_exec` hook for every command the agent spawns. `sbx-init` sets the agent's own `oom_score_adj` to
/// `-1000` (it may hold `FIFREEZE` on the upper), and that value is inherited across fork and exec; reset the child
/// to `0` so the OOM killer can still pick the workload that ran the guest out of memory (OpenSSH's
/// `oom_adjust_restore`). Runs between fork and exec, so it uses only async-signal-safe calls (open, write, close)
/// and allocates nothing. Raising the value needs no privilege; any error (no `/proc`, `EPERM`) is ignored and the
/// command runs anyway.
pub(crate) fn reset_oom_score_adj() -> io::Result<()> {
    // SAFETY: open/write/close on a static NUL-terminated path and a static buffer; no allocation, no locks.
    unsafe {
        let fd = libc::open(
            c"/proc/self/oom_score_adj".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            let _ = libc::write(fd, b"0".as_ptr().cast(), 1);
            libc::close(fd);
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Root that `Sync` paths are confined to (and the default exec cwd when it exists).
    pub sync_root: PathBuf,
    /// Really power off on `Shutdown` (false in tests).
    pub power_off: bool,
    /// Pre-snapshot hygiene, trim and freeze of the upper disk.
    pub snapshot: snapshot::SnapshotConfig,
    /// `KEY=VALUE` defaults every exec gets (a base's `/etc/environment`, e.g. `TESTCONTAINERS_RYUK_DISABLED`);
    /// the request's own `env` wins, and `PATH` always stays the agent's.
    pub env_file: Option<PathBuf>,
    /// The OCI image metadata of a base built from one, given once at start ([`oci_runtime`]) and never read from the
    /// guest's own disk; `None` for every other base.
    pub oci_runtime: Option<Arc<oci_runtime::OciRuntime>>,
    /// The active execs with an `exec_id`: shared by every connection of one agent (clones share it, like
    /// `SnapshotConfig::busy`), separate for each `simulated()`/`default()` instance.
    execs: Arc<ActiveExecs>,
    /// Set by the first `Shutdown` and never cleared: nothing new starts, and a second `Shutdown` does nothing. Shared
    /// by every connection of one agent, like `execs`.
    shutting_down: Arc<AtomicBool>,
    /// The detached processes, the file watches' budget and the connections being served: all shared like `execs`.
    procs: Arc<procs::ProcTable>,
    watches: Arc<watch::WatchLimits>,
    active_conns: Arc<AtomicUsize>,
}

/// Connections served at once (see the module docs).
pub const MAX_ACTIVE_CONNS: usize = 128;

/// How long a connection past [`MAX_ACTIVE_CONNS`] has to say what it is for.
const OVER_CAP_WAIT: Duration = Duration::from_secs(2);

/// How long a `Shutdown` waits for the file watches to end.
const WATCH_END_WAIT: Duration = Duration::from_millis(500);

/// One more in `n`, unless there are `most`.
pub(crate) fn reserve(n: &AtomicUsize, most: usize) -> bool {
    let fits = n.fetch_add(1, Ordering::SeqCst) < most;
    if !fits {
        n.fetch_sub(1, Ordering::SeqCst);
    }
    fits
}

/// One of the [`MAX_ACTIVE_CONNS`].
struct ConnSlot(Arc<AtomicUsize>);

impl ConnSlot {
    fn take(n: &Arc<AtomicUsize>) -> Option<ConnSlot> {
        reserve(n, MAX_ACTIVE_CONNS).then(|| ConnSlot(n.clone()))
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AgentConfig {
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Tests and mock VMs: sync root `root`, no power-off, a simulated snapshot pass under `root`.
    pub fn simulated(root: &Path) -> AgentConfig {
        AgentConfig {
            sync_root: root.to_path_buf(),
            power_off: false,
            snapshot: snapshot::SnapshotConfig::simulated(root),
            env_file: None,
            oci_runtime: None,
            execs: Arc::default(),
            shutting_down: Arc::default(),
            procs: Arc::default(),
            watches: Arc::default(),
            active_conns: Arc::default(),
        }
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            sync_root: PathBuf::from("/workspace"),
            power_off: true,
            snapshot: snapshot::SnapshotConfig::default(),
            env_file: Some(PathBuf::from("/etc/environment")),
            oci_runtime: None,
            execs: Arc::default(),
            shutting_down: Arc::default(),
            procs: Arc::default(),
            watches: Arc::default(),
            active_conns: Arc::default(),
        }
    }
}

pub(crate) type Shared = Arc<Mutex<UnixStream>>;

fn send(w: &Shared, m: &Message) -> Result<(), ProtoError> {
    let mut g = w.lock().unwrap_or_else(|p| p.into_inner());
    write_msg(&mut *g, m)
}

fn send_err(w: &Shared, code: &str, message: impl Into<String>) {
    let _ = send(
        w,
        &Message::Error {
            code: code.into(),
            message: message.into(),
        },
    );
}

/// Refuse a request that would start a writer (or hold the upper) while the guest is going down.
fn refuse_shutting_down(w: &Shared) {
    send_err(w, "shutting_down", "the guest is shutting down");
}

/// Serve one connection (any connected stream socket: vsock in the VM, a Unix socket in tests).
pub fn serve_conn(stream: UnixStream, cfg: &AgentConfig) -> Result<(), ProtoError> {
    let mut reader = stream.try_clone()?;
    let slot = ConnSlot::take(&cfg.active_conns);
    if slot.is_none() {
        stream.set_read_timeout(Some(OVER_CAP_WAIT))?;
    }
    let w: Shared = Arc::new(Mutex::new(stream));
    let first = read_msg(&mut reader);
    if slot.is_none() {
        if !matches!(&first, Ok(m) if passes_cap(m)) {
            send_err(&w, "limit_exceeded", "too many concurrent agent connections");
            return Ok(());
        }
        reader.set_read_timeout(None)?;
    }
    let _slot = slot.filter(|_| !matches!(first, Ok(Message::TcpConnect { .. })));
    match first {
        Ok(Message::Ping) => send(&w, &Message::Pong),
        Ok(
            Message::ExecStart(_)
            | Message::SyncStart { .. }
            | Message::PrepareSnapshot { .. }
            | Message::TcpConnect { .. }
            | Message::FsWriteStart(_)
            | Message::FsMkdir(_)
            | Message::FsMove(_)
            | Message::FsRemove(_)
            | Message::FsWatchStart(_)
            | Message::ProcStart(_)
            | Message::ProcStdin(_),
        ) if cfg.is_shutting_down() => {
            refuse_shutting_down(&w);
            Ok(())
        }
        Ok(Message::ExecStart(e)) => exec(e, reader, &w, cfg),
        Ok(Message::SyncStart { path }) => sync(path.as_deref(), &w, cfg),
        Ok(Message::PrepareSnapshot { freeze }) => {
            snapshot::prepare(freeze, reader, &w, &cfg.snapshot, &cfg.shutting_down)
        }
        Ok(Message::TcpConnect { port }) => tcp_tunnel(port, reader, &w),
        Ok(Message::ExecSignal { id, signal }) => {
            exec_signal(&id, signal, &w, cfg);
            Ok(())
        }
        Ok(Message::ExecKill { id }) => {
            exec_kill(&id, &w, cfg);
            Ok(())
        }
        Ok(Message::ExecResize { id, cols, rows }) => {
            exec_resize(&id, cols, rows, &w, cfg);
            Ok(())
        }
        Ok(Message::Shutdown) => {
            // The latch first, so whoever has seen the answer can start nothing more.
            let first = !cfg.shutting_down.swap(true, Ordering::SeqCst);
            let sent = send(&w, &Message::Pong);
            if first {
                cfg.procs.kill_all();
                let until = Instant::now() + WATCH_END_WAIT;
                while cfg.watches.streams() > 0 && Instant::now() < until {
                    thread::sleep(Duration::from_millis(10));
                }
                power_off(cfg);
            }
            sent
        }
        Ok(Message::FsStat(r)) => answer(&w, fs::stat(&r, cfg).map(Message::FsStatOk)),
        Ok(Message::FsList(r)) => answer(&w, fs::list(&r, cfg).map(Message::FsListOk)),
        Ok(Message::FsRead(r)) => stream_end(&w, fs::read(&r, &w, cfg)),
        Ok(Message::FsWriteStart(r)) => {
            fs::write(&r, &mut reader, &w, cfg);
            Ok(())
        }
        Ok(Message::FsMkdir(r)) => answer(&w, fs::mkdir(&r, cfg).map(Message::FsStatOk)),
        Ok(Message::FsMove(r)) => answer(&w, fs::rename(&r, cfg).map(Message::FsStatOk)),
        Ok(Message::FsRemove(r)) => {
            let done = fs::remove(&r, cfg).map(|(path, removed)| Message::FsRemoved { path, removed });
            answer(&w, done)
        }
        Ok(Message::FsWatchStart(r)) => stream_end(&w, watch::watch(&r, &w, cfg)),
        Ok(Message::ProcStart(r)) => answer(&w, procs::start(r, cfg).map(Message::ProcInfo)),
        Ok(Message::ProcList { include_exited }) => {
            let processes = procs::list(include_exited, cfg);
            send(&w, &Message::ProcListOk { processes })
        }
        Ok(Message::ProcStatus { proc_id }) => {
            answer(&w, procs::status(&proc_id, cfg).map(Message::ProcInfo))
        }
        Ok(Message::ProcAttach(r)) => stream_end(&w, procs::attach(&r, &reader, &w, cfg)),
        Ok(Message::ProcStdin(r)) => {
            let done = procs::stdin(&r, cfg).map(|(written, eof)| Message::ProcStdinOk { written, eof });
            answer(&w, done)
        }
        Ok(Message::ProcSignal { proc_id, signal }) => {
            answer(&w, procs::signal(&proc_id, signal, cfg).map(|()| Message::Pong))
        }
        Ok(Message::ProcDelete { proc_id, force }) => {
            let done = procs::delete(&proc_id, force, cfg);
            answer(&w, done.map(|killed| Message::ProcDeleted { proc_id, killed }))
        }
        Ok(other) => {
            send_err(&w, "bad_request", format!("unexpected first frame {other:?}"));
            Ok(())
        }
        Err(ProtoError::Closed) => Ok(()),
        Err(e) => {
            send_err(&w, "bad_frame", e.to_string());
            Err(e)
        }
    }
}

/// Whether a connection that opens with `m` is served even past [`MAX_ACTIVE_CONNS`].
fn passes_cap(m: &Message) -> bool {
    matches!(
        m,
        Message::Ping
            | Message::Shutdown
            | Message::TcpConnect { .. }
            | Message::PrepareSnapshot { .. }
            | Message::ExecSignal { .. }
            | Message::ExecKill { .. }
            | Message::ProcSignal { .. }
            | Message::ProcDelete { .. }
    )
}

fn answer(w: &Shared, r: fs::Res<Message>) -> Result<(), ProtoError> {
    match r {
        Ok(m) => send(w, &m),
        Err(e) => {
            send_err(w, e.code, e.message);
            Ok(())
        }
    }
}

/// The end of a request that sent its own answers.
fn stream_end(w: &Shared, r: fs::Res<Result<(), ProtoError>>) -> Result<(), ProtoError> {
    r.unwrap_or_else(|e| {
        send_err(w, e.code, e.message);
        Ok(())
    })
}

/// `ExecSignal`: out of band, on its own connection (see [`exec_ctl`]).
fn exec_signal(id: &str, signal: i32, w: &Shared, cfg: &AgentConfig) {
    if !(1..=64).contains(&signal) {
        send_err(w, "invalid_signal", "signal must be 1..=64");
        return;
    }
    let Some(entry) = cfg.execs.get(id) else {
        send_err(w, "not_found", "no active exec with that id");
        return;
    };
    match entry.signal(signal) {
        SignalOutcome::Delivered => {
            let _ = send(w, &Message::Pong);
        }
        SignalOutcome::Gone => send_err(w, "not_found", "the exec has ended"),
    }
}

/// `ExecKill`: out of band, on its own connection; answers once the exec's leader is reaped (see [`exec_ctl`]).
fn exec_kill(id: &str, w: &Shared, cfg: &AgentConfig) {
    let Some(entry) = cfg.execs.get(id) else {
        send_err(w, "not_found", "no active exec with that id");
        return;
    };
    match entry.kill_and_wait(KILL_REAP_WAIT) {
        Some(true) => {
            let _ = send(w, &Message::Pong);
        }
        Some(false) => send_err(
            w,
            "kill_timeout",
            "the process group was killed but is not reaped yet",
        ),
        None => send_err(w, "not_found", "the exec has ended"),
    }
}

/// `ExecResize`: out of band, on its own connection; resizes the terminal of a `pty` exec (see [`exec_ctl`]).
fn exec_resize(id: &str, cols: u16, rows: u16, w: &Shared, cfg: &AgentConfig) {
    if !valid_winsize(cols, rows) {
        send_err(
            w,
            "bad_request",
            format!("cols and rows must be 1..={MAX_WINSIZE}"),
        );
        return;
    }
    let Some(entry) = cfg.execs.get(id) else {
        send_err(w, "not_found", "no active exec with that id");
        return;
    };
    match entry.resize(cols, rows) {
        ResizeOutcome::Applied => {
            let _ = send(w, &Message::Pong);
        }
        ResizeOutcome::NotPty => send_err(w, "bad_request", "the exec has no terminal"),
        ResizeOutcome::Gone => send_err(w, "not_found", "the exec has ended"),
    }
}

/// Stop every process, make the upper clean and reboot (see [`shutdown`]); nothing at all with `--no-poweroff`.
fn power_off(cfg: &AgentConfig) {
    if !cfg.power_off {
        return;
    }
    shutdown::run(&shutdown::Guest {
        upper: cfg.snapshot.rw_mount.clone(),
        started: Instant::now(),
    });
}

fn valid_env_key(k: &str) -> bool {
    !k.is_empty() && !k.contains('=') && !k.contains('\0')
}

/// Parse a pam_env-style `/etc/environment`: `KEY=VALUE` lines, `#` comments, optional quotes around the value.
/// `PATH` and malformed names are skipped.
pub fn parse_env_file(body: &str) -> Vec<(String, String)> {
    body.lines()
        .filter_map(|l| {
            let l = l.trim();
            let l = l.strip_prefix("export ").unwrap_or(l);
            if l.is_empty() || l.starts_with('#') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            let k = k.trim();
            let ok = !k.is_empty()
                && k != "PATH"
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !k.as_bytes()[0].is_ascii_digit();
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            (ok && !v.contains('\0')).then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// `cmd` (not empty) with the environment and the directory every command in the guest gets, that directory, and the user
/// it must drop to before it runs ([`oci_runtime::UserDrop::apply`], in the caller's `pre_exec`). Its stdio is still to be
/// set. `term`: it runs on a terminal. `root`: one of the daemon's own, which takes nothing but the directory from an OCI
/// image.
fn guest_command(
    cmd: &[String],
    env: &BTreeMap<String, String>,
    cwd: Option<&str>,
    cfg: &AgentConfig,
    term: bool,
    root: bool,
) -> (Command, PathBuf, Option<oci_runtime::UserDrop>) {
    let not_oci = oci_runtime::OciRuntime::default();
    let oci = cfg.oci_runtime.as_deref().unwrap_or(&not_oci);
    // SAFETY: geteuid has no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    let drop_to = oci.drop_to().filter(|_| is_root && !root);
    let cwd = match (cwd, oci.cwd()) {
        (Some(c), _) => PathBuf::from(c),
        (None, Some(d)) => d.to_path_buf(),
        (None, None) if cfg.sync_root.is_dir() => cfg.sync_root.clone(),
        (None, None) => PathBuf::from("/"),
    };
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..])
        .env_clear()
        .env("PATH", BASE_PATH)
        .env(
            "HOME",
            Some(oci.home.as_str())
                .filter(|h| !root && !h.is_empty() && !h.contains('\0'))
                .unwrap_or("/root"),
        )
        .env("LANG", "C.UTF-8");
    // The daemon's own commands (`root`) want the agent's `PATH`, not whatever the image made of it.
    if !root {
        c.envs(oci.env_pairs().filter(|(k, _)| !(term && *k == "TERM")));
    }
    // M10: a terminal's `TERM` is the agent's default unless the request names one. The base's environment file
    // describes the machine, not this terminal (a `TERM=dumb` or `linux` there is meant for pipes and the console), so
    // it never overrides the default here; for an exec on pipes it still applies as before.
    c.envs(
        cfg.env_file
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|b| parse_env_file(&b))
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| !(term && k == "TERM")),
    );
    if term {
        c.env("TERM", pty::DEFAULT_TERM);
    }
    c.envs(env).current_dir(&cwd);
    (c, cwd, drop_to)
}

/// Kill the exec's process group and reap its leader, then close its stdin, in that order (P2-1: closing stdin first
/// would hand a reader a clean EOF on input that was cut short), and tell `ExecKill` waiters it is reaped. For a `pty`
/// exec (`session`: its leader called `setsid`, so its pid is also the session id) everything else in that session
/// goes too, other process groups included, while the unreaped leader still pins the session id (P2-7, see [`pty`]);
/// `stdin` also carries its [`pty::PtyEnd`], so the terminal's master is closed after the reap (spec §3 item 8:
/// closing it first would hang the terminal up under a group that is still running).
fn kill_reap_close<T>(pgid: i32, session: bool, reg: &ExecRegistration, stdin: T) {
    // SAFETY: kill(2) on our own child's process group; its unreaped leader pins the group id.
    unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if session {
        pty::kill_session(pgid);
    }
    reg.unregister_before_reap();
    reap(pgid);
    drop(stdin);
    reg.mark_reaped();
}

fn exec(e: ExecStart, mut reader: UnixStream, w: &Shared, cfg: &AgentConfig) -> Result<(), ProtoError> {
    if e.cmd.iter().any(|a| a.contains('\0'))
        || e.env.iter().any(|(k, v)| !valid_env_key(k) || v.contains('\0'))
    {
        send_err(
            w,
            "bad_request",
            "NUL byte or '=' in a command or environment name",
        );
        return Ok(());
    }
    // Registered before anything runs: a duplicate id starts nothing and leaves the active exec alone. The guard
    // takes the id out of the table however this function ends.
    let reg = match e.exec_id.as_deref() {
        None => ExecRegistration::none(),
        Some(id) if !valid_exec_id(id) => {
            send_err(w, "bad_request", "exec_id must be 1..=128 of [A-Za-z0-9_-]");
            return Ok(());
        }
        Some(id) => match ExecRegistration::register(&cfg.execs, id, e.pty) {
            Ok(r) => r,
            Err(RegisterErr::Duplicate) => {
                send_err(w, "duplicate_exec_id", "exec_id is already active");
                return Ok(());
            }
        },
    };
    let reg = Arc::new(reg);
    // A `pty` exec's terminal, opened (and sized) before anything runs. Its slave is the command's stdin, stdout and
    // stderr; the agent keeps the master.
    let pty_pair = if e.pty {
        let (cols, rows) = pty::initial_size(e.cols, e.rows);
        match pty::open(cols, rows) {
            Ok(p) => Some(p),
            Err(err) => {
                send_err(
                    w,
                    "resources",
                    format!("the guest agent cannot open a pseudo-terminal: {err}"),
                );
                return Ok(());
            }
        }
    } else {
        None
    };
    let is_pty = pty_pair.is_some();
    let (mut cmd, _, drop_to) = guest_command(&e.cmd, &e.env, e.cwd.as_deref(), cfg, is_pty, e.root);
    let master = match pty_pair {
        None => {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
            // SAFETY: the hook is async-signal-safe (see `reset_oom_score_adj` and `UserDrop::apply`).
            unsafe {
                cmd.pre_exec(move || {
                    reset_oom_score_adj()?;
                    drop_to.as_ref().map_or(Ok(()), |d| d.apply(true))
                })
            };
            None
        }
        Some(p) => {
            let stdio = (|| Ok::<_, io::Error>((p.slave.try_clone()?, p.slave.try_clone()?)))();
            let Ok((s_out, s_err)) = stdio else {
                send_err(w, "resources", "the guest agent cannot set up the terminal (dup)");
                return Ok(());
            };
            if let Some(d) = &drop_to {
                if let Err(err) = pty::give_to(&p.slave, d.uid, d.gid) {
                    send_err(
                        w,
                        "resources",
                        format!("the guest agent cannot hand the terminal to uid {}: {err}", d.uid),
                    );
                    return Ok(());
                }
            }
            // No `process_group(0)`: the hook's `setsid` makes the command a session (and group) leader itself.
            cmd.stdin(Stdio::from(p.slave))
                .stdout(Stdio::from(s_out))
                .stderr(Stdio::from(s_err));
            // SAFETY: the hook is async-signal-safe (see `pty::child_setup` and `UserDrop::apply`).
            unsafe {
                cmd.pre_exec(move || {
                    pty::child_setup()?;
                    drop_to.as_ref().map_or(Ok(()), |d| d.apply(false))
                })
            };
            Some(p.master)
        }
    };
    // A `Shutdown` since the request came in: do not start a writer behind its back. One that slips past this may outlive
    // the shutdown's look at the process table (it stops once that is empty), but the upper still ends clean: it is made
    // read-only, or frozen, after that whoever still writes.
    if cfg.is_shutting_down() {
        refuse_shutting_down(w);
        return Ok(());
    }
    let spawned = cmd.spawn();
    // The `Command` holds the parent's copies of a terminal's slave: they must close now, or the master never reads the
    // hangup (EIO) once the command and its children are gone.
    drop(cmd);
    let mut child = match spawned {
        Ok(c) => c,
        Err(err) => {
            // Same convention as a shell: 127 not found, 126 not executable.
            let code = match err.kind() {
                io::ErrorKind::NotFound => 127,
                io::ErrorKind::PermissionDenied => 126,
                _ => 126,
            };
            let _ = send(
                w,
                &Message::Stderr(format!("sbx-guest-agent: {}: {err}\n", e.cmd[0]).into_bytes()),
            );
            return send(w, &Message::ExecExit { code });
        }
    };
    let pgid = child.id() as i32;
    let done = Arc::new(AtomicBool::new(false));

    // `false` when the thread cannot be started (M10): the caller tears the exec down through `kill_reap_close`.
    // Left running, a command on pipes would lose its output to EPIPE unnoticed, and one on a terminal would block
    // for good once nothing reads the master, the exec never ending.
    let pump = |mut src: Box<dyn Read + Send>, mk: fn(Vec<u8>) -> Message, tx: mpsc::Sender<()>| {
        let w = w.clone();
        let done = done.clone();
        spawn_thread("exec-pump", move || {
            let mut buf = vec![0u8; CHUNK];
            loop {
                match src.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if done.load(Ordering::SeqCst) || send(&w, &mk(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = tx.send(());
        })
        .is_some()
    };
    let (tx, rx) = mpsc::channel();

    // Host -> child: stdin bytes, EOF, signals. Host gone = kill the whole process group: at once while the command
    // runs; once it has exited, after SESSION_END_GRACE, so a child it started with `setsid ... &` (an agent's background jobs) that
    // has not yet left the group when the host hangs up is not killed with it. Anything still in the group then goes.
    // `ExecKill` (out of band, see `exec_ctl`) is the same teardown at once, without the grace.
    //
    // #77 #13: the leader is only *observed* exiting here (`waitid(.., WNOWAIT)`): it stays a zombie, so its pid (and
    // with it the group id) cannot be reused by an unrelated process before the grace kill. This thread reaps it, as
    // its very last step, after that kill: on every path, since it only ends when the host's connection ends.
    //
    // Stdin goes through a bounded queue to its own writer thread (see `stdin_feed`): this thread never blocks on the
    // command's stdin pipe. With the queue full it stops reading frames (backpressure on the host, no byte dropped)
    // and only polls for the hangup (and, for an exec with an id, for `ExecKill`). So for a command that does not read
    // its stdin, in-band signals stay prompt up to about 1.1 MiB of unread stdin, and a hangup up to about 1.4 MiB on
    // Firecracker vsock (which reports it only while the guest's 256 KiB receive window has room); past that both wait
    // for the command to read or exit. `ExecSignal`/`ExecKill` have no such limit.
    //
    // A `pty` exec: one pump reads the master (stdout and stderr are both the terminal), the feed writes it, and the
    // terminal's end rides with the feed, so the master is closed only after the kill and the reap.
    let stdin_failed = |w: &Shared| {
        send_err(
            w,
            "resources",
            "the guest agent cannot set up the command's stdin (pipe, socket pair or thread)",
        );
    };
    let pump_failed = |w: &Shared| {
        // A pump that did start stops at its next read instead of sending after the error.
        done.store(true, Ordering::SeqCst);
        send_err(w, "resources", "the guest agent cannot start a thread (output)");
    };
    let (feed, pty_end) = match master {
        None => {
            let pumped = pump(
                Box::new(child.stdout.take().expect("piped")),
                Message::Stdout,
                tx.clone(),
            ) && pump(Box::new(child.stderr.take().expect("piped")), Message::Stderr, tx);
            if !pumped {
                kill_reap_close(pgid, false, &reg, child.stdin.take());
                drop(child);
                pump_failed(w);
                return Ok(());
            }
            match StdinFeed::start(child.stdin.take().expect("piped")) {
                Ok(f) => (f, None),
                Err(stdin) => {
                    // No writer: never leave the command running unfed or unwatched. r2: kill and reap before the pipe
                    // closes.
                    kill_reap_close(pgid, false, &reg, stdin);
                    drop(child);
                    stdin_failed(w);
                    return Ok(());
                }
            }
        }
        Some(master) => {
            let io = match pty::split(master) {
                Ok(io) => io,
                Err((end, _)) => {
                    kill_reap_close(pgid, true, &reg, end);
                    drop(child);
                    stdin_failed(w);
                    return Ok(());
                }
            };
            if !pump(Box::new(io.reader), Message::Stdout, tx) {
                // Nobody reads the master: kill, reap, then close it, as on every other path.
                kill_reap_close(pgid, true, &reg, (io.writer, io.end));
                drop(child);
                pump_failed(w);
                return Ok(());
            }
            match StdinFeed::start(io.writer) {
                Ok(f) => (f, Some(io.end)),
                Err(writer) => {
                    kill_reap_close(pgid, true, &reg, (writer, io.end));
                    drop(child);
                    stdin_failed(w);
                    return Ok(());
                }
            }
        }
    };
    let pty_master = pty_end.as_ref().map(|end| end.master.clone());
    // An exec with an id: the wake `ExecKill` uses, and a clone of the connection it may shut down for reading.
    let kill_rx = if reg.is_registered() {
        match (KillWake::new(), reader.try_clone()) {
            (Ok((wake, rx)), Ok(conn)) => {
                // Signals (and a resize) that came while it was starting are delivered now; a kill that came then is
                // carried out now (and `exec-control` below tears down at once).
                reg.start_running(pgid, conn, wake, pty_master.clone());
                Some(rx)
            }
            _ => {
                let session = pty_end.is_some();
                kill_reap_close(pgid, session, &reg, (feed, pty_end));
                drop(child);
                send_err(
                    w,
                    "resources",
                    "the guest agent cannot set up the exec's control (socket pair)",
                );
                return Ok(());
            }
        }
    } else {
        None
    };
    let exited = Arc::new(AtomicBool::new(false));
    let exited2 = exited.clone();
    // r2: the feed (with a terminal's end) stays in this slot until `exec-control` takes it, so when that thread cannot
    // be started (its closure dropped) the feed is still here and is closed only after the kill and the reap.
    let feed_slot = Arc::new(Mutex::new(Some((feed, pty_end))));
    let (slot2, reg2) = (feed_slot.clone(), reg.clone());
    let control = spawn_thread("exec-control", move || {
        let Some((feed, pty_end)) = slot2.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            return;
        };
        let kill_fd = kill_rx.as_ref().map(|k| k.as_raw_fd());
        loop {
            if reg2.is_killed() || !feed.wait_room(&reader, kill_fd) {
                break; // ExecKill, or the host hung up while the queue was full
            }
            if let Some(fd) = kill_fd {
                // Never sit in a read while ExecKill may come: wait for a frame (or EOF) or the kill.
                if !exec_ctl::wait_readable_or_killed(&reader, fd) {
                    break;
                }
            }
            match read_msg(&mut reader) {
                Ok(Message::Stdin(b)) => feed.push(b),
                // A terminal's stdin is its master: closing it would hang the session up. It stays open until the end.
                Ok(Message::StdinEof) if pty_end.is_some() => {}
                Ok(Message::StdinEof) => feed.eof(),
                Ok(Message::Resize { cols, rows }) => {
                    if let Some(end) = &pty_end {
                        if valid_winsize(cols, rows) {
                            reg2.resize_in_band(&end.master, cols, rows);
                        }
                    }
                }
                Ok(Message::Signal(sig)) => {
                    // SAFETY: kill(2) on our own child's process group (its leader is unreaped until below).
                    unsafe { libc::kill(-pgid, sig) };
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        // Host gone, session over or ExecKill: nothing left in the group outlives it. The command's stdin stays open
        // until the group is dead: closing it first would hand a reader the stdin cut short by the hangup as a clean
        // EOF (for the whole grace, once the leader has exited), and it could act on the partial input as if complete.
        if exited2.load(Ordering::SeqCst) && !reg2.is_killed() {
            reg2.wait_grace(SESSION_END_GRACE); // ExecKill ends it at once
        }
        // Only after the kill and the reap is the writer cancelled and joined: it never outlives the session, even when
        // something outside the group holds the pipe's read end and keeps it full. A terminal's master closes last.
        let session = pty_end.is_some();
        kill_reap_close(pgid, session, &reg2, (feed, pty_end));
        drop(kill_rx);
    });
    if control.is_none() {
        // No thread to watch the host: never leave the command running unwatched. The closure (and the kill wake's
        // end) is gone; the feed is still in its slot.
        let feed = feed_slot.lock().unwrap_or_else(|p| p.into_inner()).take();
        kill_reap_close(pgid, is_pty, &reg, feed);
        drop(child);
        send_err(w, "resources", "the guest agent cannot start a thread");
        return Ok(());
    }
    drop(feed_slot);

    // The exit status, without reaping (the control thread reaps after the grace kill). ECHILD only when the control
    // thread has already reaped it (the host left mid-exec, or ExecKill, and the group was killed): report a SIGKILL.
    let code = observe_exit(pgid).map_or(128 + libc::SIGKILL, |(code, _)| code);
    exited.store(true, Ordering::SeqCst);
    drop(child);
    // Background children that kept the pipes open must not hold the exit back for long.
    for _ in 0..2 {
        if rx.recv_timeout(Duration::from_secs(5)).is_err() {
            break;
        }
    }
    let mut g = w.lock().unwrap_or_else(|p| p.into_inner());
    done.store(true, Ordering::SeqCst);
    write_msg(&mut *g, &Message::ExecExit { code })
}

/// Start a thread with `std::thread::Builder` (never `thread::spawn`, which panics the agent when the guest is out of
/// threads or memory): `None`, logged, when it cannot be created; the caller drops what it was for.
pub fn spawn_thread<F>(name: &str, f: F) -> Option<thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    if testutil::REFUSE_THREAD.with(|r| r.get()) == Some(name) {
        drop(f);
        eprintln!("sbx-guest-agent: cannot start a {name} thread: refused by the test");
        return None;
    }
    match thread::Builder::new().name(name.to_string()).spawn(f) {
        Ok(h) => Some(h),
        Err(e) => {
            eprintln!("sbx-guest-agent: cannot start a {name} thread: {e}");
            None
        }
    }
}

/// `waitid(P_PID, pid, WEXITED | WNOWAIT)`: the exit code of `pid` (`128 + signal` when killed) once it has
/// exited, and that signal, leaving it unreaped. `None` when it is no longer our child (already reaped).
fn observe_exit(pid: i32) -> Option<(i32, Option<i32>)> {
    loop {
        // SAFETY: a zeroed siginfo_t is a valid out-parameter for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid on our own child with a valid siginfo_t pointer.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 {
            // SAFETY: waitid filled a SIGCHLD siginfo_t.
            let status = unsafe { info.si_status() };
            return Some(match info.si_code {
                libc::CLD_EXITED => (status, None),
                _ => (128 + status, Some(status)),
            });
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
}

/// Reap `pid` (blocking until it has exited); a no-op when it is no longer our child.
fn reap(pid: i32) {
    loop {
        let mut st = 0;
        // SAFETY: waitpid on our own child.
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// After an exec's command exited, how long what it left in its process group has to leave it (`setsid`) before the
/// group is killed when the host hangs up.
pub const SESSION_END_GRACE: Duration = Duration::from_secs(2);

/// How long the agent waits for a guest service to accept a tunnelled connection.
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Copy `src` into `dst` until EOF, then shut `dst`'s write half (the peer sees EOF). On an error both sockets are
/// shut down completely so the opposite pump wakes up and the tunnel ends.
fn pump_half(
    mut src: impl Read,
    mut dst: impl Write,
    shut_dst: impl Fn(Shutdown),
    shut_src: impl Fn(Shutdown),
) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        match src.read(&mut buf) {
            Ok(0) => {
                let _ = dst.flush();
                shut_dst(Shutdown::Write);
                return;
            }
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    shut_dst(Shutdown::Both);
    shut_src(Shutdown::Both);
}

/// `TcpConnect { port }`: dial the guest's own loopback service and splice it to this vsock connection. Only
/// `127.0.0.1` is ever dialled (the request carries a port, never an address), and port 0 is refused.
pub fn tcp_tunnel(port: u16, reader: UnixStream, w: &Shared) -> Result<(), ProtoError> {
    if port == 0 {
        send_err(w, "invalid_port", "port must be 1..=65535");
        return Ok(());
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let tcp = match TcpStream::connect_timeout(&addr, TCP_CONNECT_TIMEOUT) {
        Ok(t) => t,
        Err(e) => {
            send_err(w, "connect_failed", format!("127.0.0.1:{port}: {e}"));
            return Ok(());
        }
    };
    let _ = tcp.set_nodelay(true);
    // The frame writer is ours alone from here on: nothing else writes frames on a tunnel connection.
    let vs_w = {
        let g = w.lock().unwrap_or_else(|p| p.into_inner());
        g.try_clone()?
    };
    send(w, &Message::TcpConnected)?;
    let (tcp_r, tcp_w) = (tcp.try_clone()?, tcp);
    let (a, b) = (reader.try_clone()?, tcp_w.try_clone()?);
    // host -> guest service (no thread: the tunnel is dropped, both sockets close)
    let Some(up) = spawn_thread("tunnel-up", move || {
        let (sa, sb) = (a, b);
        pump_half(
            &reader,
            &tcp_w,
            move |h| {
                let _ = sb.shutdown(h);
            },
            move |h| {
                let _ = sa.shutdown(h);
            },
        );
    }) else {
        return Ok(());
    };
    // guest service -> host
    let (c, d) = (vs_w.try_clone()?, tcp_r.try_clone()?);
    pump_half(
        &tcp_r,
        &vs_w,
        move |h| {
            let _ = c.shutdown(h);
        },
        move |h| {
            let _ = d.shutdown(h);
        },
    );
    let _ = up.join();
    Ok(())
}

/// Resolve a requested sync path under `root`. Rejects NUL, `..`, absolute paths outside the root and
/// anything whose real path (symlinks resolved) leaves the root.
pub fn resolve_sync_path(root: &Path, req: Option<&str>) -> Result<PathBuf, String> {
    let req = req.unwrap_or("");
    if req.contains('\0') {
        return Err("NUL in path".into());
    }
    let p = Path::new(req);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("'..' is not allowed".into());
    }
    let joined = if p.is_absolute() {
        if !p.starts_with(root) {
            return Err(format!("{req} is outside {}", root.display()));
        }
        p.to_path_buf()
    } else {
        root.join(p)
    };
    let real_root = root
        .canonicalize()
        .map_err(|e| format!("{}: {e}", root.display()))?;
    let real = joined.canonicalize().map_err(|e| format!("{req}: {e}"))?;
    if !real.starts_with(&real_root) {
        return Err(format!("{req} resolves outside {}", root.display()));
    }
    Ok(real)
}

struct ChunkWriter<'a> {
    w: &'a Shared,
    buf: Vec<u8>,
    total: u64,
}

impl ChunkWriter<'_> {
    fn emit(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::take(&mut self.buf);
        self.total += chunk.len() as u64;
        send(self.w, &Message::SyncChunk(chunk)).map_err(|e| io::Error::other(e.to_string()))?;
        self.buf.reserve(CHUNK);
        Ok(())
    }
}

impl Write for ChunkWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == CHUNK {
            self.emit()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.emit()
    }
}

fn write_tar(src: &Path, out: &mut ChunkWriter<'_>) -> io::Result<()> {
    let mut b = tar::Builder::new(out);
    b.follow_symlinks(false);
    // Plain entries only: a file with holes is sent whole, which every reader understands (the daemon takes no other).
    b.sparse(false);
    if src.is_dir() {
        b.append_dir_all(".", src)?;
    } else {
        let name = src
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("file"));
        b.append_path_with_name(src, name)?;
    }
    b.finish()
}

fn sync(path: Option<&str>, w: &Shared, cfg: &AgentConfig) -> Result<(), ProtoError> {
    let src = match resolve_sync_path(&cfg.sync_root, path) {
        Ok(p) => p,
        Err(m) => {
            send_err(w, "bad_path", m);
            return Ok(());
        }
    };
    let mut cw = ChunkWriter {
        w,
        buf: Vec::with_capacity(CHUNK),
        total: 0,
    };
    if let Err(e) = write_tar(&src, &mut cw) {
        send_err(w, "sync_failed", e.to_string());
        return Ok(());
    }
    cw.flush()?;
    send(w, &Message::SyncDone { bytes: cw.total })
}

#[cfg(test)]
pub(crate) mod testutil {
    use sbx_proto::{read_msg, write_msg, Message};
    use std::cell::Cell;
    use std::os::unix::net::UnixStream;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    thread_local! {
        /// The name of a thread `spawn_thread` refuses to start when asked on this thread, as if the guest were out of
        /// threads (M10's failure paths).
        pub static REFUSE_THREAD: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    /// A connection to an agent with `cfg`.
    pub fn connect(cfg: &crate::AgentConfig) -> UnixStream {
        let (a, b) = UnixStream::pair().unwrap();
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            let _ = crate::serve_conn(b, &cfg);
        });
        a
    }

    /// One request on a connection of its own, and the first answer.
    pub fn ask(cfg: &crate::AgentConfig, m: &Message) -> Message {
        let mut c = connect(cfg);
        write_msg(&mut c, m).unwrap();
        read_msg(&mut c).unwrap()
    }

    /// The code of an `Error` answer.
    pub fn code(m: &Message) -> &str {
        match m {
            Message::Error { code, .. } => code,
            m => panic!("not an error: {m:?}"),
        }
    }

    /// Polls `done` for up to 10 seconds.
    pub fn eventually(what: &str, done: impl Fn() -> bool) {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The raised `oom_score_adj` this test process runs at (set once; raising needs no privilege).
    pub const RAISED: i32 = 500;

    /// Raise this test process's own `oom_score_adj` to [`RAISED`] (process-wide, idempotent) and return it, so a
    /// child that inherits it shows a non-zero value.
    pub fn raise_own_oom_score_adj() -> i32 {
        static DONE: OnceLock<()> = OnceLock::new();
        DONE.get_or_init(|| {
            std::fs::write("/proc/self/oom_score_adj", RAISED.to_string()).unwrap();
        });
        let now: i32 = std::fs::read_to_string("/proc/self/oom_score_adj")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(now, RAISED);
        RAISED
    }
}

#[cfg(test)]
mod tests_fs;
#[cfg(test)]
mod tests_procs;
#[cfg(test)]
mod tests_watch;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdin_feed::STDIN_QUEUE_BYTES;
    use sbx_proto::{read_msg, write_msg};
    use std::collections::BTreeMap;

    fn start(cfg: AgentConfig) -> UnixStream {
        let (a, b) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let _ = serve_conn(b, &cfg);
        });
        a
    }

    fn cfg(root: &Path) -> AgentConfig {
        AgentConfig::simulated(root)
    }

    /// An agent of a base built from an image that says `rt`.
    fn oci_cfg(root: &Path, rt: &oci_runtime::OciRuntime) -> AgentConfig {
        AgentConfig {
            oci_runtime: Some(Arc::new(rt.clone())),
            ..cfg(root)
        }
    }

    /// The output of `sh -c script`, run as `e` asks otherwise.
    fn sh(cfg: &AgentConfig, script: &str, e: ExecStart) -> String {
        let mut c = start(cfg.clone());
        let e = ExecStart {
            cmd: ["/bin/sh", "-c", script].map(String::from).to_vec(),
            ..e
        };
        write_msg(&mut c, &Message::ExecStart(e)).unwrap();
        let mut out = vec![];
        loop {
            match read_msg(&mut c).unwrap() {
                Message::Stdout(b) | Message::Stderr(b) => out.extend(b),
                Message::ExecExit { .. } => break,
                m => panic!("unexpected {m:?}"),
            }
        }
        String::from_utf8_lossy(&out).replace('\r', "").trim().to_string()
    }

    #[test]
    fn an_oci_base_gives_its_environment_and_directory() {
        let d = tempfile::tempdir().unwrap();
        let app = d.path().join("app");
        std::fs::create_dir(&app).unwrap();
        let rt = oci_runtime::OciRuntime {
            schema_version: 1,
            env: [
                "PATH=/opt/x:/usr/bin:/bin",
                "PYTHON_VERSION=3.13.1",
                "TERM=dumb",
                "WHO=image",
                "bad",
            ]
            .map(String::from)
            .to_vec(),
            working_dir: app.to_str().unwrap().into(),
            home: "/home/app".into(),
            ..Default::default()
        };
        let env_file = d.path().join("environment");
        std::fs::write(&env_file, "PATH=/never\nMACHINE=1\nPYTHON_VERSION=file\n").unwrap();
        let mut cfg = oci_cfg(d.path(), &rt);
        cfg.env_file = Some(env_file);
        let show = "echo $PATH $HOME $PYTHON_VERSION $MACHINE $WHO $TERM; pwd";
        assert_eq!(
            sh(&cfg, show, ExecStart::default()),
            format!(
                "/opt/x:/usr/bin:/bin /home/app file 1 image dumb\n{}",
                app.display()
            )
        );
        // The caller wins; a terminal's TERM is never the image's.
        let env = BTreeMap::from([("WHO".into(), "caller".into()), ("PATH".into(), "/bin".into())]);
        let e = ExecStart {
            env,
            cwd: Some("/".into()),
            pty: true,
            ..Default::default()
        };
        assert_eq!(
            sh(&cfg, show, e),
            "/bin /home/app file 1 caller xterm-256color\n/"
        );
        // The daemon's own commands get the agent's defaults.
        let e = ExecStart {
            root: true,
            cwd: Some("/".into()),
            ..Default::default()
        };
        assert_eq!(
            sh(&cfg, "echo $PATH $HOME $WHO.", e),
            format!("{BASE_PATH} /root .")
        );
        // A working directory that is gone falls back.
        std::fs::remove_dir(&app).unwrap();
        let root = d.path().canonicalize().unwrap();
        assert_eq!(sh(&cfg, "pwd -P", ExecStart::default()), root.to_str().unwrap());
    }

    /// Nothing in the guest's own tree is asked who a command runs as.
    #[test]
    fn the_guests_own_disk_never_says_who_runs() {
        assert!(
            AgentConfig::default().oci_runtime.is_none(),
            "no path is read by default"
        );
        let d = tempfile::tempdir().unwrap();
        let rt = oci_runtime::OciRuntime {
            schema_version: 1,
            env: vec!["WHO=image".into()],
            home: "/home/app".into(),
            ..Default::default()
        };
        let cfg = oci_cfg(d.path(), &rt);
        let etc = d.path().join("etc/home-sandbox");
        std::fs::create_dir_all(&etc).unwrap();
        let p = etc.join("oci-runtime.json");
        for forged in [
            &b"{"[..],
            br#"{"schema_version":1,"source_ref":"","source_digest":"","platform":"","home":"/x"}"#,
        ] {
            std::fs::write(&p, forged).unwrap();
            assert_eq!(
                sh(&cfg, "echo $WHO $HOME", ExecStart::default()),
                "image /home/app"
            );
        }
        std::fs::remove_file(&p).unwrap();
        assert_eq!(
            sh(&cfg, "echo $WHO $HOME", ExecStart::default()),
            "image /home/app"
        );
    }

    /// Needs root: a command of an image with a `User` runs as that user for good.
    #[test]
    fn an_oci_base_drops_to_its_user() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("not root: skipped");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let rt = oci_runtime::OciRuntime {
            schema_version: 1,
            uid: 65532,
            gid: 65531,
            supplementary_gids: vec![65531, 70],
            working_dir: "/".into(),
            ..Default::default()
        };
        let cfg = oci_cfg(d.path(), &rt);
        let ids = "grep -E '^(Uid|Gid|Groups|CapEff):' /proc/self/status | tr -s '\\t ' ' '";
        let want = format!(
            "Uid: 65532 65532 65532 65532\nGid: 65531 65531 65531 65531\nGroups: 70 65531 \nCapEff: {}",
            "0".repeat(16)
        );
        assert_eq!(sh(&cfg, ids, ExecStart::default()), want);
        // Its own pipes and its own terminal open by name.
        assert_eq!(sh(&cfg, "echo hi >/dev/stdout", ExecStart::default()), "hi");
        let pty = || ExecStart {
            pty: true,
            ..Default::default()
        };
        assert_eq!(sh(&cfg, ids, pty()), want);
        let tty = "echo hi >/dev/tty; stat -c '%u %g %a' \"$(readlink /proc/self/fd/0)\"";
        assert_eq!(sh(&cfg, tty, pty()), "hi\n65532 65531 620");
        // The daemon's own commands stay root.
        let e = ExecStart {
            root: true,
            ..Default::default()
        };
        assert_eq!(sh(&cfg, "id -u", e), "0");
        // An id that cannot be taken fails the exec; it never runs as root.
        let bad = oci_runtime::OciRuntime { uid: u32::MAX, ..rt };
        let out = sh(&oci_cfg(d.path(), &bad), "id -u", ExecStart::default());
        assert!(out.contains("Invalid argument") && !out.ends_with('0'), "{out}");
    }

    fn run(c: &mut UnixStream, cmd: &[&str], stdin: &[u8]) -> (Vec<u8>, Vec<u8>, i32) {
        write_msg(
            c,
            &Message::ExecStart(ExecStart {
                cmd: cmd.iter().map(|s| s.to_string()).collect(),
                env: BTreeMap::from([("SBX_T".to_string(), "v=1".to_string())]),
                cwd: None,
                exec_id: None,
                ..Default::default()
            }),
        )
        .unwrap();
        if !stdin.is_empty() {
            write_msg(c, &Message::Stdin(stdin.to_vec())).unwrap();
        }
        write_msg(c, &Message::StdinEof).unwrap();
        let (mut out, mut err) = (vec![], vec![]);
        loop {
            match read_msg(c).unwrap() {
                Message::Stdout(b) => out.extend(b),
                Message::Stderr(b) => err.extend(b),
                Message::ExecExit { code } => return (out, err, code),
                m => panic!("unexpected {m:?}"),
            }
        }
    }

    #[test]
    fn env_file_defaults_never_override_path_or_the_request() {
        let v = parse_env_file(
            "# c\nPATH=\"/evil\"\nTESTCONTAINERS_RYUK_DISABLED=true\nexport A='x y'\nB=\"q\"\n1X=bad\nno-dash=1\n\n",
        );
        assert_eq!(
            v,
            [
                ("TESTCONTAINERS_RYUK_DISABLED".to_string(), "true".to_string()),
                ("A".into(), "x y".into()),
                ("B".into(), "q".into())
            ]
        );
        let d = tempfile::tempdir().unwrap();
        let envf = d.path().join("environment");
        std::fs::write(&envf, "PATH=/nope\nSBX_T=from-file\nSBX_U=file\n").unwrap();
        let mut cfg = cfg(d.path());
        cfg.env_file = Some(envf);
        let mut c = start(cfg);
        let (out, _, code) = run(&mut c, &["sh", "-c", "echo $SBX_T $SBX_U $PATH"], b"");
        assert_eq!(code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            format!("v=1 file {BASE_PATH}")
        );
    }

    #[test]
    fn ping() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        write_msg(&mut c, &Message::Ping).unwrap();
        assert_eq!(read_msg(&mut c).unwrap(), Message::Pong);
    }

    /// Once `Shutdown` is answered nothing that could write starts any more, on any connection of the agent; probes and
    /// a repeated `Shutdown` are still answered.
    #[test]
    fn a_shutdown_refuses_everything_that_could_start_a_writer() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let ask = |m: &Message| {
            let mut c = start(cfg.clone());
            write_msg(&mut c, m).unwrap();
            read_msg(&mut c).unwrap()
        };
        assert_eq!(ask(&Message::Ping), Message::Pong);
        assert!(!cfg.is_shutting_down());
        assert_eq!(ask(&Message::Shutdown), Message::Pong);
        assert!(cfg.is_shutting_down());
        let marker = d.path().join("started");
        for m in [
            Message::ExecStart(ExecStart {
                cmd: vec!["touch".into(), marker.to_string_lossy().into_owned()],
                ..Default::default()
            }),
            Message::SyncStart { path: None },
            Message::PrepareSnapshot { freeze: true },
            Message::PrepareSnapshot { freeze: false },
            Message::TcpConnect { port: 1 },
            Message::FsWriteStart(sbx_proto::FsWriteStart {
                path: "started".into(),
                ..Default::default()
            }),
            Message::FsMkdir(sbx_proto::FsMkdirReq {
                path: "started".into(),
                ..Default::default()
            }),
            Message::FsMove(Default::default()),
            Message::FsRemove(Default::default()),
            Message::FsWatchStart(Default::default()),
            Message::ProcStart(sbx_proto::ProcStart {
                proc_id: "p".into(),
                cmd: vec!["touch".into(), marker.to_string_lossy().into_owned()],
                ..Default::default()
            }),
            Message::ProcStdin(sbx_proto::ProcStdin {
                proc_id: "p".into(),
                eof: true,
                data: vec![],
            }),
        ] {
            match ask(&m) {
                Message::Error { code, .. } => assert_eq!(code, "shutting_down", "{m:?}"),
                other => panic!("{m:?} answered {other:?}"),
            }
        }
        assert!(!marker.exists());
        assert_eq!(ask(&Message::Shutdown), Message::Pong);
        assert_eq!(ask(&Message::Ping), Message::Pong);
        // Another agent (its own config) is not affected.
        assert!(!AgentConfig::simulated(d.path()).is_shutting_down());
    }

    /// Past the cap a connection is refused, except for what must always get through; tunnels take no place.
    #[test]
    fn connections_are_capped_but_control_always_gets_through() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut tunnel = start(cfg.clone());
        write_msg(&mut tunnel, &Message::TcpConnect { port }).unwrap();
        assert_eq!(read_msg(&mut tunnel).unwrap(), Message::TcpConnected);
        let active = || cfg.active_conns.load(Ordering::SeqCst);
        testutil::eventually("the tunnel still counts", || active() == 0);

        let held: Vec<UnixStream> = (0..MAX_ACTIVE_CONNS).map(|_| start(cfg.clone())).collect();
        testutil::eventually("not all are served", || active() == MAX_ACTIVE_CONNS);
        let stat = Message::FsStat(sbx_proto::FsStatReq::default());
        for m in [&stat, &Message::ProcList { include_exited: true }] {
            assert_eq!(testutil::code(&testutil::ask(&cfg, m)), "limit_exceeded");
        }
        assert_eq!(testutil::ask(&cfg, &Message::Ping), Message::Pong);
        assert_eq!(
            testutil::ask(&cfg, &Message::TcpConnect { port }),
            Message::TcpConnected
        );
        let kill = Message::ExecKill { id: "ex_0".into() };
        assert_eq!(testutil::code(&testutil::ask(&cfg, &kill)), "not_found");
        let prepare = Message::PrepareSnapshot { freeze: false };
        assert!(matches!(
            testutil::ask(&cfg, &prepare),
            Message::PrepareSnapshotDone(_)
        ));
        drop(held);
        testutil::eventually("places are not given back", || active() == 0);
        assert!(matches!(testutil::ask(&cfg, &stat), Message::FsStatOk(_)));
    }

    #[test]
    fn exec_streams_and_keeps_exit_code() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        let (out, err, code) = run(
            &mut c,
            &["sh", "-c", "cat; printf 'E:%s' \"$SBX_T\" >&2; pwd; exit 7"],
            b"in\x00\xff\n",
        );
        // pwd prints the logical cwd; compare on the canonical root either way.
        let got_tail = String::from_utf8_lossy(&out[5..]).trim().to_string();
        assert_eq!(&out[..5], b"in\x00\xff\n");
        assert!(Path::new(&got_tail).canonicalize().unwrap() == d.path().canonicalize().unwrap());
        assert_eq!(err, b"E:v=1");
        assert_eq!(code, 7);
    }

    #[test]
    fn exec_large_output_and_signals() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        let (out, _, code) = run(&mut c, &["sh", "-c", "head -c 300000 /dev/zero"], b"");
        assert_eq!(out.len(), 300000);
        assert_eq!(code, 0);

        let mut c = start(cfg(d.path()));
        write_msg(
            &mut c,
            &Message::ExecStart(ExecStart {
                cmd: vec!["sleep".into(), "30".into()],
                ..Default::default()
            }),
        )
        .unwrap();
        write_msg(&mut c, &Message::Signal(libc::SIGTERM)).unwrap();
        loop {
            if let Message::ExecExit { code } = read_msg(&mut c).unwrap() {
                assert_eq!(code, 128 + libc::SIGTERM);
                break;
            }
        }
    }

    /// P2-B: the agent's own `oom_score_adj` (`-1000` in the guest; here a raised value any user may set) never
    /// reaches the commands it runs.
    #[test]
    fn exec_children_reset_oom_score_adj_to_zero() {
        let parent = testutil::raise_own_oom_score_adj();
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        let (out, err, code) = run(&mut c, &["cat", "/proc/self/oom_score_adj"], b"");
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        assert_eq!(String::from_utf8_lossy(&out).trim(), "0");
        // Without the hook a child inherits the agent's value: the reset is what makes it 0.
        let inherited = Command::new("cat")
            .arg("/proc/self/oom_score_adj")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&inherited.stdout).trim(),
            parent.to_string()
        );
    }

    fn tunnel(port: u16, d: &Path) -> (UnixStream, Message) {
        let mut c = start(cfg(d));
        write_msg(&mut c, &Message::TcpConnect { port }).unwrap();
        let m = read_msg(&mut c).unwrap();
        (c, m)
    }

    #[test]
    fn tcp_tunnel_splices_loopback_and_propagates_eof() {
        use std::net::TcpListener;
        let d = tempfile::tempdir().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // An echo service that upper-cases, and answers "bye" after the client's EOF before closing.
        let srv = thread::spawn(move || {
            let (mut s, peer) = l.accept().unwrap();
            assert!(peer.ip().is_loopback());
            let mut all = vec![];
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                s.write_all(&buf[..n].to_ascii_uppercase()).unwrap();
            }
            s.write_all(b"bye").unwrap();
            all
        });
        let (mut c, m) = tunnel(port, d.path());
        assert_eq!(m, Message::TcpConnected);
        // Raw bytes from here on, including what would look like a frame.
        c.write_all(b"hello \x00\x00\x00\x01\x01").unwrap();
        let mut got = vec![0u8; 11];
        c.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"HELLO \x00\x00\x00\x01\x01");
        let big = noise_bytes(300_000);
        let mut w = c.try_clone().unwrap();
        let big2 = big.clone();
        let writer = thread::spawn(move || {
            w.write_all(&big2).unwrap();
            w.shutdown(Shutdown::Write).unwrap();
        });
        let mut rest = vec![];
        c.read_to_end(&mut rest).unwrap();
        writer.join().unwrap();
        let mut want = big.to_ascii_uppercase();
        want.extend_from_slice(b"bye");
        assert_eq!(rest.len(), want.len());
        assert!(rest == want, "the tunnel must pass every byte through, in order");
        let seen = srv.join().unwrap();
        assert_eq!(seen.len(), 11 + big.len());
    }

    fn noise_bytes(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn tcp_tunnel_refuses_port_zero_closed_ports_and_other_addresses() {
        let d = tempfile::tempdir().unwrap();
        let (_c, m) = tunnel(0, d.path());
        assert!(
            matches!(m, Message::Error { ref code, .. } if code == "invalid_port"),
            "{m:?}"
        );
        // A port nothing listens on.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let (_c, m) = tunnel(port, d.path());
        assert!(
            matches!(m, Message::Error { ref code, .. } if code == "connect_failed"),
            "{m:?}"
        );
        // A service on another loopback address (127.0.0.2) is never reached: only 127.0.0.1 is dialled.
        if let Ok(other) = std::net::TcpListener::bind("127.0.0.2:0") {
            let port = other.local_addr().unwrap().port();
            let (_c, m) = tunnel(port, d.path());
            assert!(
                matches!(m, Message::Error { ref code, .. } if code == "connect_failed"),
                "{m:?}"
            );
        }
    }

    #[test]
    fn a_setsid_child_outlives_its_exec() {
        let d = tempfile::tempdir().unwrap();
        let marker = d.path().join("survivor");
        // The child stays in the exec's process group for 0.5 s before it calls setsid (a slow scheduler), and the
        // host hangs up at once: it still gets away.
        let script = format!(
            "(sleep 0.5; exec setsid sh -c 'sleep 1; echo alive > {}') </dev/null >/dev/null 2>&1 & echo started",
            marker.display()
        );
        let mut c = start(cfg(d.path()));
        let (out, _, code) = run(&mut c, &["sh", "-c", &script], b"");
        assert_eq!((String::from_utf8_lossy(&out).trim(), code), ("started", 0));
        drop(c); // the host leaves: the exec's own process group is killed, the setsid one is not

        // `echo alive > marker` creates the file before it writes to it: wait for the line, not for the file.
        let t = std::time::Instant::now();
        while std::fs::read_to_string(&marker).unwrap_or_default().trim() != "alive" {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "the setsid child did not survive (marker: {:?})",
                std::fs::read_to_string(&marker).ok()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn what_a_finished_exec_leaves_in_its_group_is_killed_after_the_grace() {
        let d = tempfile::tempdir().unwrap();
        let pidfile = d.path().join("pid");
        let script = format!(
            "sleep 60 </dev/null >/dev/null 2>&1 & echo $! > {}",
            pidfile.display()
        );
        let mut c = start(cfg(d.path()));
        let (_, _, code) = run(&mut c, &["sh", "-c", &script], b"");
        assert_eq!(code, 0);
        let pid: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        let alive = |p: i32| {
            std::fs::read_to_string(format!("/proc/{p}/stat"))
                .map(|s| !s.split(") ").nth(1).unwrap_or("").starts_with('Z'))
                .unwrap_or(false)
        };
        drop(c);
        thread::sleep(Duration::from_millis(500));
        assert!(alive(pid), "killed before the grace");
        let t = std::time::Instant::now();
        while alive(pid) {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "a background child of a finished exec survived"
            );
            thread::sleep(Duration::from_millis(50));
        }
        assert!(t.elapsed() + Duration::from_millis(500) >= SESSION_END_GRACE - Duration::from_millis(100));
    }

    /// #77 #13: the exec's leader is reported at once but stays unreaped (a zombie pinning its pid, which is the
    /// group id) through the grace, so the grace kill can never hit a reused pid; it is reaped right after the kill.
    #[test]
    fn the_leader_stays_unreaped_until_the_grace_kill_then_is_reaped() {
        let d = tempfile::tempdir().unwrap();
        let pidfile = d.path().join("leader");
        let script = format!(
            "echo $$ > {}; sleep 60 </dev/null >/dev/null 2>&1 &",
            pidfile.display()
        );
        let mut c = start(cfg(d.path()));
        let t = std::time::Instant::now();
        let (_, _, code) = run(&mut c, &["sh", "-c", &script], b"");
        assert_eq!(code, 0);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "the exit is reported at once"
        );
        let leader: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        let state = |p: i32| {
            std::fs::read_to_string(format!("/proc/{p}/stat"))
                .ok()
                .and_then(|s| s.rsplit_once(") ").map(|(_, r)| r.chars().next().unwrap_or('?')))
        };
        assert_eq!(state(leader), Some('Z'), "the leader is kept as a zombie");
        drop(c);
        thread::sleep(Duration::from_millis(500));
        assert_eq!(state(leader), Some('Z'), "still pinned during the grace");
        let t = std::time::Instant::now();
        while state(leader).is_some() {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "the leader was never reaped"
            );
            thread::sleep(Duration::from_millis(50));
        }
        // A command killed by a signal still reports 128 + signal through waitid.
        let mut c = start(cfg(d.path()));
        let (_, _, code) = run(&mut c, &["sh", "-c", "kill -TERM $$"], b"");
        assert_eq!(code, 128 + libc::SIGTERM);
    }

    fn exec_start(c: &mut UnixStream, cmd: &[&str]) {
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        write_msg(
            c,
            &Message::ExecStart(ExecStart {
                cmd: cmd.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }),
        )
        .unwrap();
    }

    /// Read frames until `ExecExit`, returning (stdout, code).
    fn until_exit(c: &mut UnixStream) -> (Vec<u8>, i32) {
        let mut out = vec![];
        loop {
            match read_msg(c).expect("no ExecExit") {
                Message::Stdout(b) => out.extend(b),
                Message::Stderr(_) => {}
                Message::ExecExit { code } => return (out, code),
                m => panic!("unexpected {m:?}"),
            }
        }
    }

    /// The state of `p`, whatever bytes its command name holds (P2-D: a non-UTF-8 name is still a live process).
    fn proc_state(p: i32) -> Option<char> {
        let stat = std::fs::read(format!("/proc/{p}/stat")).ok()?;
        pty::parse_stat(&stat).map(|(state, _, _)| state)
    }

    fn read_pid(f: &Path) -> i32 {
        let t = std::time::Instant::now();
        loop {
            if let Some(p) = std::fs::read_to_string(f)
                .ok()
                .and_then(|s| s.trim().parse().ok())
            {
                return p;
            }
            assert!(t.elapsed() < Duration::from_secs(10), "no pid file");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The command never reads its stdin and its pipe is full: a `Signal` is still delivered at once (before, the
    /// control thread sat in the pipe write and never read the frame). This holds up to about 1.1 MiB of unread
    /// stdin in front of the signal (queue + one frame + pipe); here it is 512 KiB.
    #[test]
    fn a_signal_gets_through_while_the_command_leaves_its_stdin_pipe_full() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        exec_start(&mut c, &["sleep", "30"]);
        // 8 x 64 KiB: the 64 KiB pipe fills, the rest waits in the queue (under STDIN_QUEUE_BYTES).
        for _ in 0..8 {
            write_msg(&mut c, &Message::Stdin(vec![b'x'; CHUNK])).unwrap();
        }
        thread::sleep(Duration::from_millis(200));
        let t = std::time::Instant::now();
        write_msg(&mut c, &Message::Signal(libc::SIGTERM)).unwrap();
        let (_, code) = until_exit(&mut c);
        assert_eq!(code, 128 + libc::SIGTERM);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    /// The command never reads its stdin and the host floods it until the pipe, the queue and the socket are all
    /// full (the host's writes block). An `AF_UNIX` hangup still kills and reaps the command at once.
    ///
    /// This tests the agent's logic over `AF_UNIX`, which reports the peer's shutdown however much is unread. It is
    /// not the production transport: on Firecracker vsock a hangup behind a full guest receive window is not
    /// reported, so there this holds only up to about 1.4 MiB of unread stdin (see `stdin_feed`; the real transport
    /// is proven on a KVM host).
    #[test]
    fn an_af_unix_hangup_kills_and_reaps_at_once_with_pipe_queue_and_socket_full() {
        use std::sync::atomic::AtomicUsize;
        let d = tempfile::tempdir().unwrap();
        let pidfile = d.path().join("pid");
        let script = format!("echo $$ > {}; exec sleep 600", pidfile.display());
        let mut c = start(cfg(d.path()));
        exec_start(&mut c, &["sh", "-c", &script]);
        let pid = read_pid(&pidfile);
        let sent = Arc::new(AtomicUsize::new(0));
        let (mut w, s2) = (c.try_clone().unwrap(), sent.clone());
        let flood = thread::spawn(move || {
            for _ in 0..(8 * STDIN_QUEUE_BYTES / CHUNK) {
                if write_msg(&mut w, &Message::Stdin(vec![b'y'; CHUNK])).is_err() {
                    return;
                }
                s2.fetch_add(CHUNK, Ordering::SeqCst);
            }
        });
        // Wait for the host's writes to stall: the guest has stopped reading.
        let mut last = usize::MAX;
        loop {
            thread::sleep(Duration::from_millis(300));
            let now = sent.load(Ordering::SeqCst);
            if now == last {
                break;
            }
            last = now;
        }
        assert!(last >= STDIN_QUEUE_BYTES, "stalled after only {last} bytes");
        assert!(
            last < 8 * STDIN_QUEUE_BYTES,
            "the guest buffered without bound ({last} bytes)"
        );
        assert_eq!(proc_state(pid), Some('S'), "the command is still running");
        let t = std::time::Instant::now();
        c.shutdown(Shutdown::Both).unwrap(); // the host goes away
        while proc_state(pid).is_some() {
            if t.elapsed() > Duration::from_secs(3) {
                // SAFETY: clean up our own test child before failing.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                panic!("the command survived the hangup (state {:?})", proc_state(pid));
            }
            thread::sleep(Duration::from_millis(20));
        }
        flood.join().unwrap();
    }

    /// Many frames, more than the queue holds, to a command that starts reading late: every byte arrives, in order,
    /// and `StdinEof` closes its stdin after the last one.
    #[test]
    fn stdin_frames_reach_a_slow_reader_whole_and_in_order() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        exec_start(&mut c, &["sh", "-c", "sleep 0.5; exec cat"]);
        let data = noise_bytes(3 * STDIN_QUEUE_BYTES + 4321);
        let mut w = c.try_clone().unwrap();
        let d2 = data.clone();
        let feeder = thread::spawn(move || {
            for ch in d2.chunks(CHUNK - 3) {
                write_msg(&mut w, &Message::Stdin(ch.to_vec())).unwrap();
            }
            write_msg(&mut w, &Message::StdinEof).unwrap();
        });
        let (out, code) = until_exit(&mut c);
        feeder.join().unwrap();
        assert_eq!(code, 0);
        assert_eq!(out.len(), data.len());
        assert!(out == data, "stdin bytes reordered or corrupted");
    }

    /// The command stops reading and exits (EPIPE for the writer): the rest of the host's stdin is drained and
    /// dropped, so the host is never blocked and the exit comes through.
    #[test]
    fn a_command_that_quits_reading_never_wedges_the_session() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        exec_start(&mut c, &["head", "-c", "10"]);
        let mut w = c.try_clone().unwrap();
        let feeder = thread::spawn(move || {
            for _ in 0..(4 * STDIN_QUEUE_BYTES / CHUNK) {
                write_msg(&mut w, &Message::Stdin(vec![b'z'; CHUNK])).unwrap();
            }
            write_msg(&mut w, &Message::StdinEof).unwrap();
        });
        let (out, code) = until_exit(&mut c);
        assert_eq!((out, code), (b"zzzzzzzzzz".to_vec(), 0));
        let t = std::time::Instant::now();
        while !feeder.is_finished() {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "the host's stdin writes were never drained"
            );
            thread::sleep(Duration::from_millis(20));
        }
        feeder.join().unwrap();
        // The session ends cleanly: after the host's hangup the control thread finishes (the writer, gone since the
        // EPIPE, does not hold it) and the agent closes the connection, after the grace for a finished command.
        c.shutdown(Shutdown::Write).unwrap();
        let t = std::time::Instant::now();
        assert!(
            matches!(read_msg(&mut c), Err(ProtoError::Closed)),
            "the agent kept the session open"
        );
        assert!(t.elapsed() < SESSION_END_GRACE + Duration::from_secs(3));
    }

    /// P2-1: the host hangs up in the middle of the command's stdin (no `StdinEof`). The command must never see a
    /// clean EOF on the cut-off input before it is killed: the pipe stays open until the group is dead.
    ///
    /// Two shapes, 25 sessions each, all at once: the leader itself reads (killed at once on the hangup), and the
    /// leader has exited while a background reader in its group goes on (killed after `SESSION_END_GRACE`, during
    /// which an early close would hand it the EOF for certain). A reader that saw EOF writes its marker.
    #[test]
    fn a_hangup_mid_stdin_never_hands_the_command_a_clean_eof() {
        const EACH: usize = 25;
        let d = tempfile::tempdir().unwrap();
        let runs: Vec<_> = (0..2 * EACH)
            .map(|i| {
                let marker = d.path().join(format!("eof-{i}"));
                let script = if i % 2 == 0 {
                    format!("cat >/dev/null; echo eof > {}", marker.display())
                } else {
                    // An asynchronous list gets /dev/null as stdin: hand it the real one on fd 3. Its stdout and
                    // stderr go elsewhere so the exit is not held for the output pipes.
                    format!(
                        "exec 3<&0; (cat <&3; echo eof > {}) >/dev/null 2>&1 & exit 0",
                        marker.display()
                    )
                };
                let mut c = start(cfg(d.path()));
                exec_start(&mut c, &["sh", "-c", &script]);
                (i, c, marker)
            })
            .collect();
        let hung_up: Vec<_> = runs
            .into_iter()
            .map(|(i, mut c, marker)| {
                thread::spawn(move || {
                    if i % 2 == 1 {
                        // The leader exits at once; its exit comes before the hangup.
                        let (_, code) = until_exit(&mut c);
                        assert_eq!(code, 0);
                    }
                    for _ in 0..4 {
                        write_msg(&mut c, &Message::Stdin(vec![b'p'; CHUNK])).unwrap();
                    }
                    thread::sleep(Duration::from_millis(100)); // the reader is now blocked in read(2)
                    c.shutdown(Shutdown::Both).unwrap(); // the host goes away, no StdinEof
                    marker
                })
            })
            .collect();
        let markers: Vec<_> = hung_up.into_iter().map(|h| h.join().unwrap()).collect();
        // Past the grace kill of the exited-leader shape, with room to spare.
        thread::sleep(SESSION_END_GRACE + Duration::from_secs(2));
        let saw_eof: Vec<_> = markers.iter().filter(|m| m.exists()).collect();
        assert!(
            saw_eof.is_empty(),
            "{} of {} commands saw a clean EOF on stdin cut short by the hangup: {saw_eof:?}",
            saw_eof.len(),
            markers.len()
        );
    }

    // ---- out-of-band exec control (ExecSignal / ExecKill) ----

    fn exec_start_id(c: &mut UnixStream, cmd: &[&str], id: &str) {
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        write_msg(
            c,
            &Message::ExecStart(ExecStart {
                cmd: cmd.iter().map(|s| s.to_string()).collect(),
                exec_id: Some(id.to_string()),
                ..Default::default()
            }),
        )
        .unwrap();
    }

    /// One control request on its own, fresh connection; its one answer.
    fn ctl(cfg: &AgentConfig, m: Message) -> Message {
        let mut c = start(cfg.clone());
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write_msg(&mut c, &m).unwrap();
        read_msg(&mut c).unwrap()
    }

    fn sig(cfg: &AgentConfig, id: &str, signal: i32) -> Message {
        ctl(
            cfg,
            Message::ExecSignal {
                id: id.into(),
                signal,
            },
        )
    }

    fn kill_ctl(cfg: &AgentConfig, id: &str) -> Message {
        ctl(cfg, Message::ExecKill { id: id.into() })
    }

    /// Each connection is served on its own thread: wait until the exec `id` has been registered (its `ExecStart`
    /// read) before sending control for it.
    fn wait_registered(cfg: &AgentConfig, id: &str) {
        let t = std::time::Instant::now();
        while cfg.execs.get(id).is_none() {
            assert!(t.elapsed() < Duration::from_secs(10), "{id} never registered");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn err_code(m: &Message) -> &str {
        match m {
            Message::Error { code, .. } => code,
            _ => "",
        }
    }

    /// Write `data` as `Stdin` frames, then `StdinEof`, on a thread; counts the bytes the guest has taken so far.
    fn feeder(
        c: &UnixStream,
        data: Vec<u8>,
        eof: bool,
    ) -> (thread::JoinHandle<()>, Arc<std::sync::atomic::AtomicUsize>) {
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut w, s2) = (c.try_clone().unwrap(), sent.clone());
        w.set_write_timeout(None).unwrap();
        let h = thread::spawn(move || {
            for ch in data.chunks(CHUNK) {
                if write_msg(&mut w, &Message::Stdin(ch.to_vec())).is_err() {
                    return;
                }
                s2.fetch_add(ch.len(), Ordering::SeqCst);
            }
            if eof {
                let _ = write_msg(&mut w, &Message::StdinEof);
            }
        });
        (h, sent)
    }

    /// Wait until the guest stops taking stdin (the host's writes stall); the bytes it took. It always takes a whole
    /// queue of them, so a pause before that is a busy machine and not yet the stall.
    fn wait_stalled(sent: &std::sync::atomic::AtomicUsize) -> usize {
        let t = std::time::Instant::now();
        while sent.load(Ordering::SeqCst) < STDIN_QUEUE_BYTES && t.elapsed() < Duration::from_secs(20) {
            thread::sleep(Duration::from_millis(10));
        }
        let mut last = usize::MAX;
        loop {
            thread::sleep(Duration::from_millis(300));
            let now = sent.load(Ordering::SeqCst);
            if now == last {
                return now;
            }
            last = now;
        }
    }

    /// The command is stopped (SIGSTOP, out of band) and more stdin than the queue, the pipe and the socket hold is
    /// sent (past the ~1.4 MiB at which a Firecracker hangup is lost, and the ~1.1 MiB at which an in-band `Signal`
    /// waits): the host's writes stall, so an in-band SIGCONT could never be read. `ExecSignal(SIGCONT)` on a fresh
    /// connection gets through; every byte then arrives, in order, and the command exits 0.
    #[test]
    fn exec_signal_sigcont_reaches_a_stopped_command_behind_unread_stdin() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let pidfile = d.path().join("pid");
        let script = format!("echo $$ > {}; exec cat", pidfile.display());
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["sh", "-c", &script], "ex_cont");
        let pid = read_pid(&pidfile);
        assert_eq!(sig(&cfg, "ex_cont", libc::SIGSTOP), Message::Pong);
        let t = std::time::Instant::now();
        while proc_state(pid) != Some('T') {
            assert!(t.elapsed() < Duration::from_secs(5), "never stopped");
            thread::sleep(Duration::from_millis(10));
        }
        let data = noise_bytes(2 * STDIN_QUEUE_BYTES + 4321);
        let (feed, sent) = feeder(&c, data.clone(), true);
        let took = wait_stalled(&sent);
        assert!(
            took < data.len(),
            "the guest took all {took} bytes: nothing was held up"
        );
        assert!(!feed.is_finished(), "the host's stdin writes are not stalled");
        assert_eq!(proc_state(pid), Some('T'));
        assert_eq!(sig(&cfg, "ex_cont", libc::SIGCONT), Message::Pong);
        let (out, code) = until_exit(&mut c);
        feed.join().unwrap();
        assert_eq!(code, 0);
        assert_eq!(out.len(), data.len());
        assert!(out == data, "stdin bytes lost, reordered or corrupted");
    }

    /// `ExecSignal(SIGTERM)` reaches a command that never reads, with the queue, the pipe and the socket full and the
    /// host's writes stalled (past where the in-band `Signal` frame could ever be read).
    #[test]
    fn exec_signal_is_prompt_past_any_unread_stdin() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["sleep", "600"], "ex_term");
        wait_registered(&cfg, "ex_term");
        let (feed, sent) = feeder(&c, vec![b'x'; 3 * STDIN_QUEUE_BYTES], false);
        let took = wait_stalled(&sent);
        assert!(
            (STDIN_QUEUE_BYTES..3 * STDIN_QUEUE_BYTES).contains(&took),
            "{took}"
        );
        assert!(!feed.is_finished());
        let t = std::time::Instant::now();
        assert_eq!(sig(&cfg, "ex_term", libc::SIGTERM), Message::Pong);
        let (_, code) = until_exit(&mut c);
        assert_eq!(code, 128 + libc::SIGTERM);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        c.shutdown(Shutdown::Both).unwrap();
        feed.join().unwrap();
    }

    /// `ExecKill` with the host still connected and silent, stdin wedged (queue, pipe and socket full), and a `setsid`
    /// child outside the group holding the stdin pipe's read end (so the writer can never finish on its own): the
    /// group is killed and the leader reaped *before* the `Pong` (no zombie left), the writer thread is cancelled and
    /// joined (the `Pong` comes after it), the id leaves the table, and the setsid child is left alone.
    #[test]
    fn exec_kill_kills_and_reaps_before_it_answers_with_stdin_wedged() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let (pidfile, spidfile) = (d.path().join("pid"), d.path().join("spid"));
        let script = format!(
            "exec 3<&0; setsid sleep 600 <&3 >/dev/null 2>&1 & echo $! > {}; echo $$ > {}; exec sleep 600 3<&-",
            spidfile.display(),
            pidfile.display()
        );
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["sh", "-c", &script], "ex_kill");
        let (pid, spid) = (read_pid(&pidfile), read_pid(&spidfile));
        let (feed, sent) = feeder(&c, vec![b'k'; 3 * STDIN_QUEUE_BYTES], false);
        let took = wait_stalled(&sent);
        assert!(took < 3 * STDIN_QUEUE_BYTES, "{took}");
        assert_eq!(proc_state(pid), Some('S'));
        assert_eq!(cfg.execs.len(), 1);
        let t = std::time::Instant::now();
        let answer = kill_ctl(&cfg, "ex_kill");
        let el = t.elapsed();
        // At the Pong the leader is already reaped: no /proc entry at all, not even a zombie.
        let state_at_pong = proc_state(pid);
        // SAFETY: clean up the setsid child (our own test's process) whatever happens below.
        let setsid_state = proc_state(spid);
        unsafe { libc::kill(spid, libc::SIGKILL) };
        assert_eq!(answer, Message::Pong);
        assert!(el < Duration::from_secs(3), "{el:?}");
        assert_eq!(state_at_pong, None, "the leader was not reaped before the Pong");
        assert_eq!(
            setsid_state,
            Some('S'),
            "the setsid child is not the exec's to kill"
        );
        assert_eq!(cfg.execs.len(), 0, "the id stayed in the table");
        // The exec connection gets the exit (the SIGKILL) and is closed.
        if let Some(code) = until_exit_or_closed(&mut c) {
            assert_eq!(code, 128 + libc::SIGKILL);
        }
        c.shutdown(Shutdown::Both).unwrap();
        feed.join().unwrap();
        // A replay finds nothing.
        assert_eq!(err_code(&kill_ctl(&cfg, "ex_kill")), "not_found");
        assert_eq!(err_code(&sig(&cfg, "ex_kill", libc::SIGTERM)), "not_found");
    }

    fn until_exit_or_closed(c: &mut UnixStream) -> Option<i32> {
        loop {
            match read_msg(c) {
                Ok(Message::ExecExit { code }) => return Some(code),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    /// P2-1 for `ExecKill`: killed in the middle of its stdin (no `StdinEof`), a command never sees a clean EOF on the
    /// cut-off input. Both shapes as for the hangup: the leader reads, and the leader has exited while a background
    /// reader in its group goes on (`ExecKill` cuts the grace short, the pipe still closes only after the kill).
    #[test]
    fn exec_kill_mid_stdin_never_hands_the_command_a_clean_eof() {
        const EACH: usize = 10;
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let runs: Vec<_> = (0..2 * EACH)
            .map(|i| {
                let marker = d.path().join(format!("eof-{i}"));
                let script = if i % 2 == 0 {
                    format!("cat >/dev/null; echo eof > {}", marker.display())
                } else {
                    format!(
                        "exec 3<&0; (cat <&3; echo eof > {}) >/dev/null 2>&1 & exit 0",
                        marker.display()
                    )
                };
                let mut c = start(cfg.clone());
                let id = format!("ex_eof_{i}");
                exec_start_id(&mut c, &["sh", "-c", &script], &id);
                (i, c, marker, id)
            })
            .collect();
        let killed: Vec<_> = runs
            .into_iter()
            .map(|(i, mut c, marker, id)| {
                let cfg = cfg.clone();
                thread::spawn(move || {
                    if i % 2 == 1 {
                        let (_, code) = until_exit(&mut c);
                        assert_eq!(code, 0);
                    }
                    for _ in 0..4 {
                        write_msg(&mut c, &Message::Stdin(vec![b'p'; CHUNK])).unwrap();
                    }
                    thread::sleep(Duration::from_millis(100)); // the reader is now blocked in read(2)
                    wait_registered(&cfg, &id);
                    assert_eq!(kill_ctl(&cfg, &id), Message::Pong);
                    (c, marker)
                })
            })
            .collect();
        let done: Vec<_> = killed.into_iter().map(|h| h.join().unwrap()).collect();
        // Every group is dead (Pong): a marker written now would have been written before the kill.
        thread::sleep(Duration::from_millis(500));
        let saw_eof: Vec<_> = done.iter().filter(|(_, m)| m.exists()).map(|(_, m)| m).collect();
        assert!(
            saw_eof.is_empty(),
            "{} of {} commands saw a clean EOF on stdin cut short by ExecKill: {saw_eof:?}",
            saw_eof.len(),
            done.len()
        );
        assert_eq!(cfg.execs.len(), 0);
    }

    /// A second `ExecStart` with an id that is active is refused, starts nothing, and leaves the first exec working.
    #[test]
    fn a_duplicate_active_exec_id_is_refused_without_harm() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let marker = d.path().join("second-ran");
        let mut a = start(cfg.clone());
        exec_start_id(&mut a, &["cat"], "ex_dup");
        wait_registered(&cfg, "ex_dup");
        let mut b = start(cfg.clone());
        exec_start_id(
            &mut b,
            &["sh", "-c", &format!("touch {}", marker.display())],
            "ex_dup",
        );
        let m = read_msg(&mut b).unwrap();
        assert_eq!(err_code(&m), "duplicate_exec_id", "{m:?}");
        assert!(matches!(read_msg(&mut b), Err(ProtoError::Closed)));
        // The first one still runs, and is still the one the id names.
        assert_eq!(sig(&cfg, "ex_dup", libc::SIGCONT), Message::Pong);
        write_msg(&mut a, &Message::Stdin(b"still here".to_vec())).unwrap();
        write_msg(&mut a, &Message::StdinEof).unwrap();
        let (out, code) = until_exit(&mut a);
        assert_eq!((out, code), (b"still here".to_vec(), 0));
        assert!(!marker.exists(), "the refused exec ran");
    }

    /// Requests that find nothing or are malformed, and a host that names no exec (the old protocol) still works.
    #[test]
    fn exec_control_refusals_and_the_legacy_path() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        assert_eq!(err_code(&sig(&cfg, "ex_none", libc::SIGTERM)), "not_found");
        assert_eq!(err_code(&kill_ctl(&cfg, "ex_none")), "not_found");
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["sleep", "30"], "ex_bad");
        wait_registered(&cfg, "ex_bad");
        for bad in [0, -1, 65, i32::MAX] {
            assert_eq!(err_code(&sig(&cfg, "ex_bad", bad)), "invalid_signal", "{bad}");
        }
        // An invalid id is no frame at all.
        let m = ctl(&cfg, Message::ExecKill { id: "x".repeat(129) });
        assert_eq!(err_code(&m), "bad_frame", "{m:?}");
        // Still running after all that: a kill now ends it.
        assert_eq!(kill_ctl(&cfg, "ex_bad"), Message::Pong);
        assert_eq!(until_exit_or_closed(&mut c), Some(128 + libc::SIGKILL));

        // Replay after a normal exit: once the host hangs up and the grace is over, the id is gone.
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["true"], "ex_done");
        assert_eq!(until_exit(&mut c).1, 0);
        drop(c);
        let t = std::time::Instant::now();
        while !cfg.execs.is_empty() {
            assert!(
                t.elapsed() < SESSION_END_GRACE + Duration::from_secs(5),
                "the id never left"
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(err_code(&sig(&cfg, "ex_done", libc::SIGTERM)), "not_found");
        assert_eq!(err_code(&kill_ctl(&cfg, "ex_done")), "not_found");

        // Legacy: no exec_id, the in-band Signal works and nothing is registered.
        let mut c = start(cfg.clone());
        exec_start(&mut c, &["sleep", "30"]);
        assert_eq!(cfg.execs.len(), 0);
        write_msg(&mut c, &Message::Signal(libc::SIGTERM)).unwrap();
        assert_eq!(until_exit(&mut c).1, 128 + libc::SIGTERM);
    }

    /// `ExecKill` after the command exited, with the host still connected and a background child in the group: the
    /// whole group goes at once (no `SESSION_END_GRACE`), and the answer comes after the reap.
    #[test]
    fn exec_kill_after_the_exit_takes_the_group_without_the_grace() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let bg = d.path().join("bg");
        let script = format!("sleep 60 </dev/null >/dev/null 2>&1 & echo $! > {}", bg.display());
        let mut c = start(cfg.clone());
        exec_start_id(&mut c, &["sh", "-c", &script], "ex_bg");
        write_msg(&mut c, &Message::StdinEof).unwrap();
        assert_eq!(until_exit(&mut c).1, 0);
        let bgpid = read_pid(&bg);
        assert!(
            matches!(proc_state(bgpid), Some(s) if s != 'Z'),
            "the background child is not running"
        );
        let t = std::time::Instant::now();
        assert_eq!(kill_ctl(&cfg, "ex_bg"), Message::Pong);
        assert!(t.elapsed() < SESSION_END_GRACE, "{:?}", t.elapsed());
        let t = std::time::Instant::now();
        while matches!(proc_state(bgpid), Some(s) if s != 'Z') {
            assert!(
                t.elapsed() < Duration::from_secs(3),
                "the background child survived"
            );
            thread::sleep(Duration::from_millis(20));
        }
        // The agent ends the session: the connection closes.
        assert!(read_msg(&mut c).is_err());
    }

    #[test]
    fn exec_missing_binary_is_127() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        let (_, err, code) = run(&mut c, &["/nonexistent/sbx-nothing"], b"");
        assert_eq!(code, 127);
        assert!(String::from_utf8_lossy(&err).contains("sbx-nothing"));
    }

    #[test]
    fn sync_streams_tar_and_confines_paths() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src/sub")).unwrap();
        std::fs::write(d.path().join("src/sub/a.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("src/link")).unwrap();
        // A file with a hole goes out as a plain one, whole.
        let holed = std::fs::File::create(d.path().join("src/holed")).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&holed, b"end", 1 << 20).unwrap();
        let mut c = start(cfg(d.path()));
        write_msg(
            &mut c,
            &Message::SyncStart {
                path: Some("src".into()),
            },
        )
        .unwrap();
        let mut tarball = vec![];
        let bytes = loop {
            match read_msg(&mut c).unwrap() {
                Message::SyncChunk(b) => tarball.extend(b),
                Message::SyncDone { bytes } => break bytes,
                m => panic!("unexpected {m:?}"),
            }
        };
        assert_eq!(bytes as usize, tarball.len());
        let mut ar = tar::Archive::new(&tarball[..]);
        let mut seen = vec![];
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().to_string();
            if p.ends_with("a.txt") {
                let mut s = String::new();
                e.read_to_string(&mut s).unwrap();
                assert_eq!(s, "hello");
            }
            if p.ends_with("link") {
                assert!(e.header().entry_type().is_symlink());
            }
            if p.ends_with("holed") {
                assert!(e.header().entry_type().is_file(), "{:?}", e.header().entry_type());
                assert_eq!(e.header().entry_size().unwrap(), (1 << 20) + 3);
            }
            seen.push(p);
        }
        assert!(seen.iter().any(|p| p.ends_with("sub/a.txt")), "{seen:?}");

        for bad in ["../etc", "/etc", "src/../../x", "a\0b"] {
            assert!(resolve_sync_path(d.path(), Some(bad)).is_err(), "{bad}");
        }
        std::os::unix::fs::symlink("/", d.path().join("escape")).unwrap();
        assert!(resolve_sync_path(d.path(), Some("escape")).is_err());
        let mut c = start(cfg(d.path()));
        write_msg(
            &mut c,
            &Message::SyncStart {
                path: Some("../x".into()),
            },
        )
        .unwrap();
        assert!(matches!(read_msg(&mut c).unwrap(), Message::Error { code, .. } if code == "bad_path"));
    }

    #[test]
    fn prepare_snapshot_freezes_until_thaw_and_cleans() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("tmp")).unwrap();
        std::fs::write(d.path().join("tmp/junk"), vec![0u8; 4096]).unwrap();
        let cfg = cfg(d.path()); // one agent: its connections share the busy flag
        let mut c = start(cfg.clone());
        write_msg(&mut c, &Message::PrepareSnapshot { freeze: true }).unwrap();
        match read_msg(&mut c).unwrap() {
            Message::PrepareSnapshotDone(p) => assert!(p.frozen, "{p:?}"),
            m => panic!("unexpected {m:?}"),
        }
        assert!(!d.path().join("tmp/junk").exists());
        // A second preparation while the first holds its freeze is refused.
        let mut c2 = start(cfg.clone());
        write_msg(&mut c2, &Message::PrepareSnapshot { freeze: false }).unwrap();
        assert!(matches!(read_msg(&mut c2).unwrap(), Message::Error { code, .. } if code == "busy"));
        write_msg(&mut c, &Message::ThawSnapshot).unwrap();
        assert_eq!(
            read_msg(&mut c).unwrap(),
            Message::ThawSnapshotDone { auto_thawed: false }
        );
        // Without freeze: one answer, nothing held.
        let mut c3 = start(cfg);
        write_msg(&mut c3, &Message::PrepareSnapshot { freeze: false }).unwrap();
        assert!(matches!(read_msg(&mut c3).unwrap(), Message::PrepareSnapshotDone(p) if !p.frozen));
    }

    #[test]
    fn freeze_deadline_thaws_and_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = cfg(d.path());
        cfg.snapshot.freeze_deadline = Duration::from_millis(100);
        let mut c = start(cfg.clone());
        write_msg(&mut c, &Message::PrepareSnapshot { freeze: true }).unwrap();
        assert!(matches!(read_msg(&mut c).unwrap(), Message::PrepareSnapshotDone(p) if p.frozen));
        thread::sleep(Duration::from_millis(400));
        write_msg(&mut c, &Message::ThawSnapshot).unwrap();
        assert_eq!(
            read_msg(&mut c).unwrap(),
            Message::ThawSnapshotDone { auto_thawed: true }
        );
        // A host that disappears mid-freeze releases it (the next preparation is not `busy`).
        let mut c = start(cfg.clone());
        write_msg(&mut c, &Message::PrepareSnapshot { freeze: true }).unwrap();
        assert!(matches!(read_msg(&mut c).unwrap(), Message::PrepareSnapshotDone(p) if p.frozen));
        drop(c);
        let t = std::time::Instant::now();
        loop {
            let mut c = start(cfg.clone());
            write_msg(&mut c, &Message::PrepareSnapshot { freeze: false }).unwrap();
            match read_msg(&mut c).unwrap() {
                Message::PrepareSnapshotDone(_) => break,
                Message::Error { code, .. } if code == "busy" => {
                    assert!(t.elapsed() < Duration::from_secs(5), "freeze never released");
                    thread::sleep(Duration::from_millis(20));
                }
                m => panic!("unexpected {m:?}"),
            }
        }
    }

    // ---- interactive PTY exec and window resize (OSS Phase 2, spec §2.6B) ----

    fn exec_start_pty(c: &mut UnixStream, cmd: &[&str], id: Option<&str>, size: Option<(u16, u16)>) {
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        write_msg(
            c,
            &Message::ExecStart(ExecStart {
                cmd: cmd.iter().map(|s| s.to_string()).collect(),
                exec_id: id.map(str::to_string),
                pty: true,
                cols: size.map(|s| s.0),
                rows: size.map(|s| s.1),
                ..Default::default()
            }),
        )
        .unwrap();
    }

    /// Read `Stdout` until what has come so far contains `want` (a terminal sends no `Stderr`). Panics on the exit.
    fn read_until(c: &mut UnixStream, out: &mut Vec<u8>, want: &str) {
        while !String::from_utf8_lossy(out).contains(want) {
            match read_msg(c).expect("no more output") {
                Message::Stdout(b) => out.extend(b),
                m => panic!(
                    "unexpected {m:?} waiting for {want:?}; output so far: {:?}",
                    String::from_utf8_lossy(out)
                ),
            }
        }
    }

    /// A `pty` exec runs on a terminal (`isatty` on fds 0, 1 and 2, `TERM` defaulted, a session of its own) of the
    /// size asked for; `stty size` (`TIOCGWINSZ`) then follows an in-band `Resize` and an out-of-band `ExecResize`.
    /// `StdinEof` leaves the terminal open (stdin keeps working after it); stderr comes back as `Stdout`.
    #[test]
    fn a_pty_exec_is_a_terminal_and_follows_resizes_in_and_out_of_band() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let mut c = start(cfg.clone());
        let script = "test -t 0 && test -t 1 && test -t 2 && echo IS-A-TTY; echo TERM=$TERM; \
                      echo SELF=$$ PGID=$(cut -d' ' -f5 /proc/$$/stat) \
                      SID=$(cut -d' ' -f6 /proc/$$/stat); \
                      echo S1=$(stty size); echo ERR >&2; read a; echo S2=$(stty size); read b; \
                      echo S3=$(stty size); read c; echo GOT=$c; exit 3";
        exec_start_pty(&mut c, &["sh", "-c", script], Some("ex_pty"), Some((100, 30)));
        wait_registered(&cfg, "ex_pty");
        let mut out = vec![];
        read_until(&mut c, &mut out, "S1=30 100");
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("IS-A-TTY"), "{text:?}");
        assert!(text.contains("TERM=xterm-256color"), "{text:?}");
        // setsid: the command leads its own session and process group.
        let line = text.lines().find(|l| l.starts_with("SELF=")).unwrap().trim();
        let f: Vec<&str> = line.split([' ', '=']).collect();
        assert_eq!((f[1], f[1]), (f[3], f[5]), "{line:?}");
        // The host's EOF does not hang the terminal up.
        write_msg(&mut c, &Message::StdinEof).unwrap();
        // In band: applied before the stdin behind it is read.
        write_msg(&mut c, &Message::Resize { cols: 120, rows: 40 }).unwrap();
        // An invalid in-band size is ignored, nothing else happens.
        write_msg(&mut c, &Message::Resize { cols: 0, rows: 40 }).unwrap();
        write_msg(&mut c, &Message::Stdin(b"go\n".to_vec())).unwrap();
        read_until(&mut c, &mut out, "S2=40 120");
        assert!(
            String::from_utf8_lossy(&out).contains("ERR"),
            "stderr is the terminal"
        );
        // Out of band, on a fresh connection.
        assert_eq!(
            ctl(
                &cfg,
                Message::ExecResize {
                    id: "ex_pty".into(),
                    cols: 132,
                    rows: 43
                }
            ),
            Message::Pong
        );
        write_msg(&mut c, &Message::Stdin(b"go\n".to_vec())).unwrap();
        read_until(&mut c, &mut out, "S3=43 132");
        // Refusals: a size out of range, an unknown exec.
        for (cols, rows) in [(0, 10), (10, 0), (1001, 10), (10, 1001)] {
            let m = ctl(
                &cfg,
                Message::ExecResize {
                    id: "ex_pty".into(),
                    cols,
                    rows,
                },
            );
            assert_eq!(err_code(&m), "bad_request", "{cols}x{rows}: {m:?}");
        }
        let m = ctl(
            &cfg,
            Message::ExecResize {
                id: "ex_nope".into(),
                cols: 80,
                rows: 24,
            },
        );
        assert_eq!(err_code(&m), "not_found", "{m:?}");
        write_msg(&mut c, &Message::Stdin(b"last\n".to_vec())).unwrap();
        let (rest, code) = until_exit(&mut c);
        out.extend(rest);
        assert_eq!(code, 3);
        assert!(
            String::from_utf8_lossy(&out).contains("GOT=last"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
        // Once the host hangs up and the grace is over, the exec is gone: a resize finds nothing.
        drop(c);
        let t = std::time::Instant::now();
        while !cfg.execs.is_empty() {
            assert!(
                t.elapsed() < SESSION_END_GRACE + Duration::from_secs(5),
                "the id never left"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let m = ctl(
            &cfg,
            Message::ExecResize {
                id: "ex_pty".into(),
                cols: 80,
                rows: 24,
            },
        );
        assert_eq!(err_code(&m), "not_found", "{m:?}");
    }

    /// Without an id (no out-of-band control) and without a size: 80 x 24, and the in-band `Resize` still works. Sizes
    /// out of range are clamped at the start.
    #[test]
    fn a_pty_exec_without_id_defaults_to_80x24_and_clamps() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let mut c = start(cfg.clone());
        exec_start_pty(
            &mut c,
            &["sh", "-c", "echo S1=$(stty size); read a; echo S2=$(stty size)"],
            None,
            None,
        );
        let mut out = vec![];
        read_until(&mut c, &mut out, "S1=24 80");
        assert!(cfg.execs.is_empty());
        write_msg(&mut c, &Message::Resize { cols: 91, rows: 33 }).unwrap();
        write_msg(&mut c, &Message::Stdin(b"\n".to_vec())).unwrap();
        read_until(&mut c, &mut out, "S2=33 91");
        assert_eq!(until_exit(&mut c).1, 0);

        let mut c = start(cfg.clone());
        exec_start_pty(&mut c, &["stty", "size"], None, Some((5000, 0)));
        let (out, code) = until_exit(&mut c);
        assert_eq!(code, 0);
        assert!(
            String::from_utf8_lossy(&out).contains("1 1000"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// A `pty` exec on its own terminal is no different for `ExecKill`: the group is killed and the leader reaped
    /// before the `Pong`, a resize afterwards finds nothing, and the master is closed (the exec's stream ends).
    /// `ExecResize` of an exec without a terminal is refused, and that exec is unchanged (no terminal).
    #[test]
    fn a_pty_exec_is_killed_and_reaped_and_a_pipe_exec_refuses_resizes() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        let pidfile = d.path().join("pid");
        let mut c = start(cfg.clone());
        let script = format!("echo $$ > {}; echo READY; exec sleep 600", pidfile.display());
        exec_start_pty(&mut c, &["sh", "-c", &script], Some("ex_pk"), None);
        let pid = read_pid(&pidfile);
        let mut out = vec![];
        read_until(&mut c, &mut out, "READY");
        assert_eq!(kill_ctl(&cfg, "ex_pk"), Message::Pong);
        assert_eq!(proc_state(pid), None, "the leader was not reaped before the Pong");
        let m = ctl(
            &cfg,
            Message::ExecResize {
                id: "ex_pk".into(),
                cols: 80,
                rows: 24,
            },
        );
        assert_eq!(err_code(&m), "not_found", "{m:?}");
        if let Some(code) = until_exit_or_closed(&mut c) {
            assert_eq!(code, 128 + libc::SIGKILL);
        }

        // Pipes (no `pty`): not a terminal, and an `ExecResize` is a bad request that leaves it running.
        let mut c = start(cfg.clone());
        exec_start_id(
            &mut c,
            &["sh", "-c", "test -t 0 || test -t 1 || echo NO-TTY; cat"],
            "ex_pipe",
        );
        wait_registered(&cfg, "ex_pipe");
        let m = ctl(
            &cfg,
            Message::ExecResize {
                id: "ex_pipe".into(),
                cols: 80,
                rows: 24,
            },
        );
        assert_eq!(err_code(&m), "bad_request", "{m:?}");
        // An in-band Resize on a pipe exec is ignored too.
        write_msg(&mut c, &Message::Resize { cols: 80, rows: 24 }).unwrap();
        write_msg(&mut c, &Message::Stdin(b"piped".to_vec())).unwrap();
        write_msg(&mut c, &Message::StdinEof).unwrap();
        let (out, code) = until_exit(&mut c);
        assert_eq!(
            (String::from_utf8_lossy(&out).as_ref(), code),
            ("NO-TTY\npiped", 0)
        );
    }

    // ---- Step 4 fix round: PTY session teardown (P2-7) and guest robustness (M10) ----

    /// Whether `pid` is still a live process (not gone, not a zombie).
    fn alive(pid: i32) -> bool {
        !matches!(proc_state(pid), None | Some('Z'))
    }

    /// SIGKILLs a pid when a test fails before the agent did, so a broken run leaves no `sleep` behind.
    struct KillOnDrop(i32);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if self.0 > 0 && alive(self.0) {
                // SAFETY: kill(2) without pointers, on a test's own background job.
                unsafe { libc::kill(self.0, libc::SIGKILL) };
            }
        }
    }

    /// The number after `key=` on a line of the terminal's output.
    fn field(out: &[u8], key: &str) -> i32 {
        let text = String::from_utf8_lossy(out);
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')?.trim().parse().ok())
            .unwrap_or_else(|| panic!("no {key}= in {text:?}"))
    }

    fn wait_dead(pid: i32, what: &str) {
        let t = std::time::Instant::now();
        while alive(pid) {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "{what}: pid {pid} survived the teardown"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// P2-7: a shell with job control on a terminal runs its background job in a process group of its own, which the
    /// exec's group kill misses and the kernel's hangup never reaches. `ExecKill` (and a host hangup) sweep the whole
    /// session before the leader is reaped, so the job is gone too; a child that left the session with `setsid` is not
    /// touched.
    #[test]
    fn a_pty_teardown_kills_background_jobs_in_their_own_process_groups() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        for teardown in ["exec_kill", "hangup"] {
            let (started, marker) = (
                d.path().join(format!("{teardown}.started")),
                d.path().join(format!("{teardown}.escaped")),
            );
            // `set -m`: job control, so `sleep 1000 &` gets a process group of its own (as under `bash -i`). The
            // setsid child is in a session of its own once it has written `started`, and writes the marker after the
            // teardown.
            let script = format!(
                "set -m; sleep 1000 </dev/null & echo BG=$!; \
                 setsid sh -c 'echo $$ > {}; sleep 1; echo alive > {}' </dev/null >/dev/null 2>&1 & \
                 echo LEADER=$$; echo READY; wait",
                started.display(),
                marker.display()
            );
            let id = format!("ex_jobs_{teardown}");
            let mut c = start(cfg.clone());
            exec_start_pty(&mut c, &["sh", "-c", &script], Some(&id), None);
            let mut out = vec![];
            read_until(&mut c, &mut out, "READY");
            read_pid(&started);
            let (bg, leader) = (field(&out, "BG"), field(&out, "LEADER"));
            let _guard = KillOnDrop(bg);
            let stat = std::fs::read(format!("/proc/{bg}/stat")).unwrap();
            let (_, bg_pgrp, bg_sid) = pty::parse_stat(&stat).unwrap();
            // Otherwise the test proves nothing: the job is in the exec's session but not in its process group.
            assert_eq!(bg_sid, leader, "{teardown}: the job left the session");
            assert_ne!(
                bg_pgrp, leader,
                "{teardown}: job control did not move the job to a group of its own"
            );
            assert!(alive(bg));
            match teardown {
                "exec_kill" => {
                    assert_eq!(kill_ctl(&cfg, &id), Message::Pong);
                    // The sweep ran before the reap, and the reap before the Pong: the job is killed by now.
                    assert_eq!(
                        proc_state(leader),
                        None,
                        "the leader was not reaped before the Pong"
                    );
                    wait_dead(bg, teardown);
                    if let Some(code) = until_exit_or_closed(&mut c) {
                        assert_eq!(code, 128 + libc::SIGKILL);
                    }
                }
                _ => {
                    drop(c); // mid-exec: torn down at once, no grace
                    wait_dead(bg, teardown);
                }
            }
            // The setsid child (in a session of its own) outlived the teardown.
            let t = std::time::Instant::now();
            while std::fs::read_to_string(&marker).unwrap_or_default().trim() != "alive" {
                assert!(
                    t.elapsed() < Duration::from_secs(10),
                    "{teardown}: the setsid child was killed too"
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// P2-D + M6: the shell exits on its own and leaves a background job behind, in a process group of its own and
    /// under a command name that is not UTF-8 (with a `)` in it, as a file name may hold). The job outlives the
    /// exit and the host's hangup until the grace is over; then the session sweep finds and kills it.
    #[test]
    fn a_job_left_by_an_exited_pty_shell_is_swept_after_the_grace() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        // The job: a script that blocks in a shell builtin (opening a FIFO nobody writes), so no child of its own
        // with a readable name could give its process group away.
        let (jobs, fifo) = (d.path().join("job"), d.path().join("fifo"));
        std::fs::create_dir(&jobs).unwrap();
        let name: &[u8] = b"job) Z 1 1 \xe3\x81";
        let script = jobs.join(std::ffi::OsStr::from_bytes(name));
        std::fs::write(&script, "#!/bin/sh\nread x < \"$1\"\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: mkfifo with a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        // `set -m`: the job gets a group of its own (as under `bash -i`); the glob names the script by its raw bytes.
        let cmd = format!(
            "set -m; '{}'/* '{}' </dev/null >/dev/null 2>&1 & echo BG=$!; echo LEADER=$$",
            jobs.display(),
            fifo.display()
        );
        let mut c = start(cfg(d.path()));
        exec_start_pty(&mut c, &["sh", "-c", &cmd], None, None);
        let (out, code) = until_exit(&mut c);
        assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&out));
        let (bg, leader) = (field(&out, "BG"), field(&out, "LEADER"));
        let _guard = KillOnDrop(bg);
        // Once the job runs the script, the kernel names it after the file.
        let t = std::time::Instant::now();
        let stat = loop {
            let stat = std::fs::read(format!("/proc/{bg}/stat")).unwrap_or_default();
            if stat.windows(name.len()).any(|w| w == name) {
                break stat;
            }
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "the job never ran the script: {:?}",
                String::from_utf8_lossy(&stat)
            );
            thread::sleep(Duration::from_millis(20));
        };
        // Otherwise the test proves nothing: `/proc/<job>/stat` is not text, and the job is in the exec's session
        // but not in its process group.
        assert!(std::str::from_utf8(&stat).is_err());
        let (_, bg_pgrp, bg_sid) = pty::parse_stat(&stat).unwrap();
        assert_eq!(bg_sid, leader, "the job left the session");
        assert_ne!(
            bg_pgrp, leader,
            "job control did not move the job to a group of its own"
        );
        assert!(alive(bg), "the job died with its shell");

        drop(c); // the host leaves after the exit: the grace starts
        thread::sleep(Duration::from_millis(500));
        assert!(alive(bg), "killed before the grace");
        let t = std::time::Instant::now();
        while alive(bg) {
            assert!(
                t.elapsed() < SESSION_END_GRACE + Duration::from_secs(5),
                "the job survived the session sweep"
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert!(t.elapsed() + Duration::from_millis(500) >= SESSION_END_GRACE - Duration::from_millis(100));
    }

    /// M10: a burst of output written just before the command exits all arrives, in order, before `ExecExit`.
    #[test]
    fn a_pty_burst_just_before_the_exit_arrives_whole_before_the_exit_frame() {
        let d = tempfile::tempdir().unwrap();
        let mut c = start(cfg(d.path()));
        // 1 MiB of "y\n"; the terminal's output processing (ONLCR) makes each line "y\r\n".
        exec_start_pty(&mut c, &["sh", "-c", "yes | head -c 1048576; exit 5"], None, None);
        let (out, code) = until_exit(&mut c);
        assert_eq!(code, 5);
        assert_eq!(out.len(), 1_572_864, "output lost or added before the exit");
        assert!(
            out.chunks(3).all(|l| l == b"y\r\n"),
            "output out of order or corrupted"
        );
    }

    /// M10: the base's environment file never overrides a terminal's default `TERM`; the request still does, and an exec
    /// on pipes still gets the file's.
    #[test]
    fn the_env_file_never_overrides_a_terminals_default_term() {
        let d = tempfile::tempdir().unwrap();
        let envf = d.path().join("environment");
        std::fs::write(&envf, "TERM=dumb\nSBX_U=file\n").unwrap();
        let mut cfg = cfg(d.path());
        cfg.env_file = Some(envf);
        let term_of = |pty: bool, env: &[(&str, &str)]| {
            let mut c = start(cfg.clone());
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            write_msg(
                &mut c,
                &Message::ExecStart(ExecStart {
                    cmd: vec!["sh".into(), "-c".into(), "echo T=$TERM U=$SBX_U".into()],
                    env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                    pty,
                    ..Default::default()
                }),
            )
            .unwrap();
            if !pty {
                write_msg(&mut c, &Message::StdinEof).unwrap();
            }
            let (out, code) = until_exit(&mut c);
            assert_eq!(code, 0);
            String::from_utf8_lossy(&out).trim().to_string()
        };
        assert_eq!(term_of(true, &[]), "T=xterm-256color U=file");
        assert_eq!(term_of(true, &[("TERM", "vt100")]), "T=vt100 U=file");
        assert_eq!(term_of(false, &[]), "T=dumb U=file");
        assert_eq!(term_of(false, &[("TERM", "vt100")]), "T=vt100 U=file");
    }

    /// Serve one connection on a thread that refuses to start threads named `refused`.
    fn start_refusing(cfg: AgentConfig, refused: &'static str) -> UnixStream {
        let (a, b) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            testutil::REFUSE_THREAD.with(|r| r.set(Some(refused)));
            let _ = serve_conn(b, &cfg);
        });
        a
    }

    /// Whether any process runs exactly `argv` (by `/proc/<pid>/cmdline`).
    fn running(argv: &[&str]) -> bool {
        let want: Vec<u8> = argv.iter().flat_map(|a| a.bytes().chain([0])).collect();
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name().to_str().is_some_and(|n| n.parse::<i32>().is_ok())
                    && std::fs::read(e.path().join("cmdline")).is_ok_and(|c| c == want)
            })
    }

    /// M10: when the output pump cannot be started, the exec is not left hanging (a terminal nobody reads blocks its
    /// command for good) nor running unwatched: it is killed and reaped, its id leaves the table, and the host gets
    /// `resources` at once. On pipes too, where the output would otherwise be lost unnoticed.
    #[test]
    fn a_failed_output_pump_kills_reaps_and_reports_instead_of_hanging() {
        let d = tempfile::tempdir().unwrap();
        let cfg = cfg(d.path());
        for pty in [true, false] {
            // A command line no other test runs, so `/proc` tells whether it is still around.
            let argv = ["sleep", if pty { "4321.5" } else { "4321.25" }];
            let mut c = start_refusing(cfg.clone(), "exec-pump");
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            write_msg(
                &mut c,
                &Message::ExecStart(ExecStart {
                    cmd: argv.iter().map(|s| s.to_string()).collect(),
                    exec_id: Some(format!("ex_nopump_{pty}")),
                    pty,
                    ..Default::default()
                }),
            )
            .unwrap();
            let m = read_msg(&mut c).expect("the exec hung instead of reporting the failure");
            assert_eq!(err_code(&m), "resources", "pty={pty}: {m:?}");
            // Killed and reaped before the error was sent.
            assert!(!running(&argv), "pty={pty}: the command was left running");
            assert!(cfg.execs.is_empty(), "pty={pty}: the id stayed registered");
        }
    }
}
