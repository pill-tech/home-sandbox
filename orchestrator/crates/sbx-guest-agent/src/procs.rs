//! Detached processes: commands that outlive the connection that started them, their output in a ring buffer that any
//! number of later connections can read from any offset.
//!
//! Each process is in the agent's [`ProcTable`] from its `ProcStart` until it is deleted, or until `retain_s` after its
//! exit, or until a new one needs its place (the longest exited goes first; a running one is never evicted). Phases:
//! * `Starting`: its place is taken, nothing runs yet, no request finds it.
//! * `Running { pgid }`: signals go to `-pgid` *under the entry's lock*.
//! * `Exited`: all its output is in the buffer, which never changes again. No signal is sent from here on, so none can
//!   hit a reused pid: the leader is reaped only after this, by [`supervise`].
//!
//! When the leader exits, what it left in its process group has [`SESSION_END_GRACE`] to leave it (`setsid`), as after
//! an `ExecStart`, and is then killed. The exit is reported as soon as all output is in, so without anything left behind
//! at once. Output of a process that left the group is not part of it once the exit is reported; it is still read, so that
//! the process can go on, but that keeps nothing else of the exited one in memory.
//!
//! Lock order: the table's lock before an entry's, never the other way round, and neither is ever held while a
//! connection is written to. `stdin` is a lock of its own, taken with no other.

use crate::fs::{err, json_len, poll_in, Res};
use crate::oci_runtime::UserDrop;
use crate::{
    guest_command, observe_exit, reap, reset_oom_score_adj, send, spawn_thread, valid_env_key, AgentConfig,
    Shared, KILL_REAP_WAIT, SESSION_END_GRACE,
};
use sbx_proto::{
    Message, ProcAttachEnd, ProcAttachHead, ProcAttachReq, ProcInfo, ProcOutput, ProcStart, ProcState,
    ProcStdin, ProcTruncated, ProtoError, CHUNK, PROC_DEFAULT_BUFFER_BYTES, PROC_DEFAULT_RETAIN_S,
    PROC_MAX_BUFFER_BYTES, PROC_MAX_RETAIN_S, PROC_MAX_STDIN_BYTES, PROC_MIN_BUFFER_BYTES, STREAM_STDERR,
    STREAM_STDOUT,
};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// Processes in one guest: all of them, and those that run.
pub(crate) const MAX_PROCS_TOTAL: usize = 32;
pub(crate) const MAX_PROCS_RUNNING: usize = 16;
/// The buffers of all of them together.
pub(crate) const PROC_TOTAL_BUFFER_BUDGET_BYTES: usize = 16 * 1024 * 1024;

/// How long a stdin write waits for the process to read.
const STDIN_WAIT: Duration = Duration::from_secs(2);
/// How often an idle attach looks whether its host is still there.
const ATTACH_TICK: Duration = Duration::from_millis(250);
/// After its process group was killed, how long output may still come from outside it.
const LAST_OUTPUT: Duration = Duration::from_secs(1);
/// How often exited processes are looked at for eviction.
const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// Most JSON one `ProcInfo` spends on its command (`MAX_PROCS_TOTAL` of them fit a frame), and on its cwd.
const MAX_SHOWN_CMD: usize = 16 * 1024;
const MAX_SHOWN_CWD: usize = 4 * 1024;

/// One stretch of output of one stream.
struct Slice {
    offset: u64,
    stream: u8,
    data: Vec<u8>,
    /// Bytes at the front of `data` already dropped (`offset` is past them).
    skip: usize,
}

impl Slice {
    fn len(&self) -> usize {
        self.data.len() - self.skip
    }
}

/// The last `cap` bytes of output, by offset. Always `stored == head - tail <= cap`, and every byte of `tail..head` is
/// in `slices`, in order and without a gap.
struct RingBuf {
    cap: usize,
    /// Most slices: a process that switches streams byte by byte must not cost many times `cap`.
    most: usize,
    stored: usize,
    tail: u64,
    head: u64,
    slices: VecDeque<Slice>,
}

impl RingBuf {
    fn new(cap: usize) -> RingBuf {
        RingBuf {
            cap,
            most: cap / 64 + 16,
            stored: 0,
            tail: 0,
            head: 0,
            slices: VecDeque::new(),
        }
    }

    /// Append at most `CHUNK` bytes.
    fn push(&mut self, stream: u8, data: &[u8]) {
        let len = data.len();
        if len == 0 {
            return;
        }
        if len >= self.cap {
            let start = len - self.cap;
            self.slices.clear();
            self.tail = self.head + start as u64;
            self.head += len as u64;
            self.stored = self.cap;
            self.slices.push_back(Slice {
                offset: self.tail,
                stream,
                data: data[start..].to_vec(),
                skip: 0,
            });
            return;
        }
        match self.slices.back_mut() {
            Some(s) if s.stream == stream && s.data.len() + len <= CHUNK => s.data.extend_from_slice(data),
            _ => self.slices.push_back(Slice {
                offset: self.head,
                stream,
                data: data.to_vec(),
                skip: 0,
            }),
        }
        self.head += len as u64;
        self.stored += len;
        if self.slices.len() > self.most {
            let n = self.slices.front().map_or(0, Slice::len);
            self.drop_front(n);
        }
        self.drop_front(self.stored.saturating_sub(self.cap));
    }

    fn drop_front(&mut self, mut n: usize) {
        self.stored -= n;
        self.tail += n as u64;
        while n > 0 {
            let s = self.slices.front_mut().expect("as many bytes as `stored` says");
            if s.len() <= n {
                n -= s.len();
                self.slices.pop_front();
            } else {
                s.skip += n;
                s.offset += n as u64;
                n = 0;
            }
        }
    }

    /// Output from `pos` (`tail <= pos < head`): up to `CHUNK` bytes of one stream.
    fn read(&self, pos: u64) -> Option<ProcOutput> {
        let i = self.slices.partition_point(|s| s.offset <= pos).checked_sub(1)?;
        let s = &self.slices[i];
        let from = s.skip + (pos - s.offset) as usize;
        let data = s.data.get(from..).filter(|d| !d.is_empty())?;
        Some(ProcOutput {
            stream: s.stream,
            offset: pos,
            data: data[..data.len().min(CHUNK)].to_vec(),
        })
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Starting,
    Running {
        pgid: i32,
    },
    Exited {
        code: i32,
        signal: Option<i32>,
        at: i64,
        until: i64,
        /// `until`, on the clock that cannot be set.
        expires: Instant,
    },
}

struct St {
    phase: Phase,
    pid: u32,
    ring: RingBuf,
    /// Output still being read; at 0 all of it is in `ring`.
    readers: u8,
    /// Nothing more goes into `ring`.
    closed: bool,
    /// Killed for good (`ProcDelete`, `Shutdown`): no grace for what it leaves behind.
    killed: bool,
    stdin_open: bool,
}

struct Proc {
    id: String,
    /// As shown (see `MAX_SHOWN_CMD`).
    cmd: Vec<String>,
    cwd: String,
    started_at: i64,
    retain_s: u32,
    st: Mutex<St>,
    /// Output came, or the phase changed.
    cv: Condvar,
    stdin: Mutex<Option<File>>,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `s` cut so that its JSON takes at most `most` bytes.
fn shown(s: &str, most: usize) -> String {
    if json_len(s) <= most {
        return s.to_string();
    }
    let mut n = 0;
    let mut out: String = s
        .chars()
        .take_while(|c| {
            n += json_len(c.encode_utf8(&mut [0; 4])) - 2;
            n + 5 <= most
        })
        .collect();
    out.push_str("...");
    out
}

/// `cmd` cut so that its JSON takes about `MAX_SHOWN_CMD` bytes.
fn shown_cmd(cmd: &[String]) -> Vec<String> {
    let mut left = MAX_SHOWN_CMD;
    let mut out = Vec::new();
    for a in cmd {
        if left < 64 {
            out.push("...".into());
            break;
        }
        let a = shown(a, left);
        left = left.saturating_sub(json_len(&a) + 1);
        out.push(a);
    }
    out
}

impl Proc {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn info(&self) -> ProcInfo {
        let st = self.lock();
        let (state, exit_code, signal, exited_at, retain_until) = match st.phase {
            Phase::Exited {
                code,
                signal,
                at,
                until,
                ..
            } => (ProcState::Exited, Some(code), signal, Some(at), Some(until)),
            _ => (ProcState::Running, None, None, None, None),
        };
        ProcInfo {
            id: self.id.clone(),
            cmd: self.cmd.clone(),
            cwd: self.cwd.clone(),
            pid: st.pid,
            state,
            exit_code,
            signal,
            started_at: self.started_at,
            exited_at,
            retain_until,
            buffer_bytes: st.ring.cap as u32,
            buffered_bytes: st.ring.stored as u32,
            tail_cursor: st.ring.tail,
            head_cursor: st.ring.head,
            dropped_bytes: st.ring.tail,
            stdin_open: st.stdin_open,
        }
    }

    /// SIGKILL its group, now or as soon as it runs. Whether it had not exited yet.
    fn kill(&self) -> bool {
        let mut st = self.lock();
        st.killed = true;
        self.cv.notify_all();
        match st.phase {
            // What it left in its group goes at once too: `supervise` sees to it.
            Phase::Exited { .. } => return false,
            // SAFETY: kill(2) on our own child's process group; while `Running` its leader is unreaped.
            Phase::Running { pgid } => unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            },
            Phase::Starting => {}
        }
        true
    }

    fn close_stdin(&self) {
        self.lock().stdin_open = false;
        *self.stdin.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// The agent's detached processes, shared by all its connections (see `AgentConfig`).
#[derive(Default)]
pub(crate) struct ProcTable {
    map: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    procs: HashMap<String, Arc<Proc>>,
    /// The `proc-sweep` thread runs.
    sweeping: bool,
}

impl fmt::Debug for ProcTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcTable")
            .field("procs", &self.lock().procs.len())
            .finish()
    }
}

/// The buffers of `of` together.
fn caps<'a>(of: impl Iterator<Item = &'a Arc<Proc>>) -> usize {
    of.map(|p| p.lock().ring.cap).sum()
}

impl Table {
    /// Drop the exited processes that were kept long enough.
    fn evict_expired(&mut self) {
        let now = Instant::now();
        self.procs
            .retain(|_, p| !matches!(p.lock().phase, Phase::Exited { expires, .. } if expires <= now));
    }

    /// Whether one more process with a buffer of `cap` fits, after dropping as many exited ones as that takes, the
    /// longest exited first.
    fn make_room(&mut self, cap: usize) -> Result<(), String> {
        self.evict_expired();
        let exit_of = |p: &Proc| match p.lock().phase {
            Phase::Exited { expires, at, .. } => Some((at, expires)),
            _ => None,
        };
        // Whether it fits beside those that run comes first: a refusal costs no exited one its output.
        let running: Vec<_> = self.procs.values().filter(|p| exit_of(p).is_none()).collect();
        if running.len() >= MAX_PROCS_RUNNING {
            return Err(format!(
                "{MAX_PROCS_RUNNING} detached processes already run in this sandbox"
            ));
        }
        if caps(running.into_iter()) + cap > PROC_TOTAL_BUFFER_BUDGET_BYTES {
            return Err(format!(
                "the output buffers of this sandbox's processes may take {PROC_TOTAL_BUFFER_BUDGET_BYTES} bytes in \
                 all"
            ));
        }
        while self.procs.len() >= MAX_PROCS_TOTAL
            || caps(self.procs.values()) + cap > PROC_TOTAL_BUFFER_BUDGET_BYTES
        {
            let oldest = self
                .procs
                .iter()
                .filter_map(|(id, p)| Some((exit_of(p)?, id.clone())))
                .min();
            let Some((_, id)) = oldest else { break };
            self.procs.remove(&id);
        }
        Ok(())
    }
}

impl ProcTable {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.map.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn get(&self, id: &str) -> Res<Arc<Proc>> {
        let mut t = self.lock();
        t.evict_expired();
        match t.procs.get(id) {
            Some(p) if !matches!(p.lock().phase, Phase::Starting) => Ok(p.clone()),
            _ => err("process_not_found", "no such process in this sandbox"),
        }
    }

    /// Take `p` out, unless its id is another process's by now.
    fn remove(&self, p: &Arc<Proc>) {
        let mut t = self.lock();
        if t.procs.get(&p.id).is_some_and(|q| Arc::ptr_eq(p, q)) {
            t.procs.remove(&p.id);
        }
    }

    /// `Shutdown`: SIGKILL every process group. The caller has set `shutting_down`, so nothing new starts, and one that
    /// is starting is killed as soon as it runs.
    pub(crate) fn kill_all(&self) {
        let all: Vec<Arc<Proc>> = self.lock().procs.values().cloned().collect();
        for p in all {
            p.kill();
        }
    }

    /// Exited processes go in time even when nobody asks. The thread ends with the last process.
    fn start_sweeping(self: &Arc<Self>) {
        let mut t = self.lock();
        if t.sweeping {
            return;
        }
        let table: Weak<ProcTable> = Arc::downgrade(self);
        t.sweeping = spawn_thread("proc-sweep", move || loop {
            std::thread::sleep(SWEEP_EVERY);
            let Some(table) = table.upgrade() else { return };
            let mut t = table.lock();
            t.evict_expired();
            if t.procs.is_empty() {
                t.sweeping = false;
                return;
            }
        })
        .is_some();
    }
}

/// `ProcStart`.
pub(crate) fn start(r: ProcStart, cfg: &AgentConfig) -> Res<ProcInfo> {
    if r.cmd.iter().any(|a| a.contains('\0'))
        || r.env.iter().any(|(k, v)| !valid_env_key(k) || v.contains('\0'))
        || r.cwd.as_deref().is_some_and(|c| c.contains('\0'))
    {
        return err("bad_request", "NUL byte or '=' in a command or environment name");
    }
    let cap = r.buffer_bytes.unwrap_or(PROC_DEFAULT_BUFFER_BYTES);
    if !(PROC_MIN_BUFFER_BYTES..=PROC_MAX_BUFFER_BYTES).contains(&cap) {
        return err(
            "bad_request",
            format!("buffer_bytes must be {PROC_MIN_BUFFER_BYTES}..={PROC_MAX_BUFFER_BYTES}"),
        );
    }
    let retain_s = r.retain_s.unwrap_or(PROC_DEFAULT_RETAIN_S);
    if retain_s > PROC_MAX_RETAIN_S {
        return err("bad_request", format!("retain_s must be 0..={PROC_MAX_RETAIN_S}"));
    }
    let (mut cmd, cwd, drop_to) = guest_command(&r.cmd, &r.env, r.cwd.as_deref(), cfg, false, false);
    let p = Arc::new(Proc {
        id: r.proc_id,
        cmd: shown_cmd(&r.cmd),
        cwd: shown(&cwd.to_string_lossy(), MAX_SHOWN_CWD),
        started_at: unix_now(),
        retain_s,
        st: Mutex::new(St {
            phase: Phase::Starting,
            pid: 0,
            ring: RingBuf::new(cap as usize),
            readers: 2,
            closed: false,
            killed: false,
            stdin_open: r.stdin_open,
        }),
        cv: Condvar::new(),
        stdin: Mutex::new(None),
    });
    {
        let mut t = cfg.procs.lock();
        // Under the table's lock: whatever is in the table when `kill_all` looks is killed, and nothing gets in after.
        if cfg.is_shutting_down() {
            return err("shutting_down", "the guest is shutting down");
        }
        t.evict_expired();
        if t.procs.contains_key(&p.id) {
            return err("duplicate_proc_id", "a process with that id exists");
        }
        if let Err(m) = t.make_room(cap as usize) {
            return err("limit_exceeded", m);
        }
        t.procs.insert(p.id.clone(), p.clone());
    }
    let started = spawn(&mut cmd, r.stdin_open, drop_to, &p);
    if started.is_err() {
        cfg.procs.remove(&p);
    } else {
        cfg.procs.start_sweeping();
    }
    started.map(|()| p.info())
}

/// Whose fault it is that a command did not start: its own (or its `cwd`'s), or a shortage in the guest.
fn start_err(e: &io::Error) -> &'static str {
    match e.raw_os_error().unwrap_or(0) {
        libc::ENOENT
        | libc::EACCES
        | libc::EPERM
        | libc::ENOTDIR
        | libc::EISDIR
        | libc::ELOOP
        | libc::ENAMETOOLONG
        | libc::ENOEXEC
        | libc::ELIBBAD
        | libc::EINVAL
        | libc::ETXTBSY
        | libc::E2BIG => "bad_request",
        _ => "resources",
    }
}

/// Run `cmd` as `p`, as the user `drop_to` if there is one: `Starting` -> `Running`, with the threads that go with it.
fn spawn(
    cmd: &mut std::process::Command,
    stdin_open: bool,
    drop_to: Option<UserDrop>,
    p: &Arc<Proc>,
) -> Res<()> {
    cmd.stdin(if stdin_open { Stdio::piped() } else { Stdio::null() })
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
    let mut child = cmd.spawn().map_err(|e| crate::fs::FsErr {
        code: start_err(&e),
        message: format!("cannot start {}: {e}", p.cmd[0]),
    })?;
    let pgid = child.id() as i32;
    if let Some(i) = child.stdin.take() {
        let f = File::from(OwnedFd::from(i));
        // SAFETY: fcntl on our own descriptor; the flag is on our end of the pipe only.
        unsafe {
            let fl = libc::fcntl(f.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(f.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        *p.stdin.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }
    {
        let mut st = p.lock();
        st.pid = child.id();
        st.phase = Phase::Running { pgid };
        if st.killed {
            // SAFETY: kill(2) on our own, unreaped child's process group.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        }
    }
    let (out, err_) = (child.stdout.take(), child.stderr.take());
    drop(child); // reaped by pid, in `supervise`
    let (p1, p2, p3) = (Arc::downgrade(p), Arc::downgrade(p), p.clone());
    let threads = out
        .and_then(|o| spawn_thread("proc-out", move || capture(o, STREAM_STDOUT, &p1)))
        .is_some()
        && err_
            .and_then(|e| spawn_thread("proc-err", move || capture(e, STREAM_STDERR, &p2)))
            .is_some()
        && spawn_thread("proc-wait", move || supervise(&p3, pgid)).is_some();
    if threads {
        return Ok(());
    }
    // Nobody reads it, or nobody waits for it: end it here.
    p.kill();
    let now = Instant::now();
    p.lock().phase = Phase::Exited {
        code: 128 + libc::SIGKILL,
        signal: Some(libc::SIGKILL),
        at: unix_now(),
        until: unix_now(),
        expires: now,
    };
    reap(pgid);
    p.close_stdin();
    err("resources", "the guest agent cannot start a thread")
}

/// One of the process's outputs into its buffer, until its end. Read to the end even once the buffer is closed: whoever
/// still writes to it is not to be stopped by that. But that may go on for as long as the sandbox, so `p`, with all its
/// output, is not held here: until its exit is reported [`supervise`] holds it, and after that the table alone.
fn capture(mut src: impl Read, stream: u8, p: &Weak<Proc>) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let Some(p) = p.upgrade() else { continue };
                let mut st = p.lock();
                if !st.closed {
                    st.ring.push(stream, &buf[..n]);
                    p.cv.notify_all();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    if let Some(p) = p.upgrade() {
        p.lock().readers -= 1;
        p.cv.notify_all();
    }
}

/// Whether anything but its leader is in the process group `pgid`. `true` when `/proc` cannot say.
fn group_has_others(pgid: i32) -> bool {
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return true;
    };
    rd.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| *pid != pgid)
        .any(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                // The name may hold anything: count from the last `)`. Then state, ppid, pgrp.
                .and_then(|s| {
                    s.rsplit_once(')')?
                        .1
                        .split_ascii_whitespace()
                        .nth(2)?
                        .parse()
                        .ok()
                })
                == Some(pgid)
        })
}

/// Waits for `p` to exit, reports it, and reaps it once nothing can be sent to its group any more (module docs).
fn supervise(p: &Proc, pgid: i32) {
    // Exited, but not reaped: until `reap` below, `pgid` is nobody else's.
    let code = observe_exit(pgid).unwrap_or((128 + libc::SIGKILL, Some(libc::SIGKILL)));
    let grace = Instant::now() + SESSION_END_GRACE;
    // SAFETY: kill(2) on our own child's process group, its leader unreaped.
    let kill_rest = || unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    };
    let wait = |until: Instant, done: fn(&St) -> bool| {
        let mut st = p.lock();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if done(&st) || left.is_zero() {
                return st;
            }
            st = p.cv.wait_timeout(st, left).unwrap_or_else(|p| p.into_inner()).0;
        }
    };
    let st = wait(grace, |st| st.readers == 0 || st.killed);
    let mut killed_rest = false;
    let mut st = if st.readers == 0 {
        st
    } else {
        // Something it left behind still holds its output.
        drop(st);
        kill_rest();
        killed_rest = true;
        wait(Instant::now() + LAST_OUTPUT, |st| st.readers == 0)
    };
    let at = unix_now();
    st.closed = true;
    st.stdin_open = false;
    st.phase = Phase::Exited {
        code: code.0,
        signal: code.1,
        at,
        until: at + i64::from(p.retain_s),
        expires: Instant::now() + Duration::from_secs(u64::from(p.retain_s)),
    };
    drop(st);
    p.cv.notify_all();
    p.close_stdin();
    if !killed_rest && group_has_others(pgid) {
        drop(wait(grace, |st| st.killed));
        kill_rest();
    }
    reap(pgid);
}

pub(crate) fn list(include_exited: bool, cfg: &AgentConfig) -> Vec<ProcInfo> {
    let mut all: Vec<ProcInfo> = {
        let mut t = cfg.procs.lock();
        t.evict_expired();
        t.procs
            .values()
            .filter(|p| match p.lock().phase {
                Phase::Starting => false,
                Phase::Running { .. } => true,
                Phase::Exited { .. } => include_exited,
            })
            .map(|p| p.info())
            .collect()
    };
    all.sort_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
    all
}

pub(crate) fn status(id: &str, cfg: &AgentConfig) -> Res<ProcInfo> {
    cfg.procs.get(id).map(|p| p.info())
}

/// `ProcAttach`. `Ok(Err(_))`: the host is gone.
pub(crate) fn attach(
    r: &ProcAttachReq,
    conn: &UnixStream,
    w: &Shared,
    cfg: &AgentConfig,
) -> Res<Result<(), ProtoError>> {
    let p = cfg.procs.get(&r.proc_id)?;
    let (head, mut pos) = {
        let st = p.lock();
        if r.cursor > st.ring.head {
            return err("bad_request", "cursor exceeds head_cursor");
        }
        let start = r.cursor.max(st.ring.tail);
        let (state, exit_code) = match st.phase {
            Phase::Exited { code, .. } => (ProcState::Exited, Some(code)),
            _ => (ProcState::Running, None),
        };
        let head = ProcAttachHead {
            proc_id: r.proc_id.clone(),
            state,
            requested_cursor: r.cursor,
            start_cursor: start,
            head_cursor: st.ring.head,
            truncated: r.cursor < start,
            dropped_bytes: start - r.cursor,
            exit_code,
        };
        (head, start)
    };
    // Without `follow`: what there is now, not what comes while it is sent.
    let end = (!r.follow).then_some(head.head_cursor);
    if let Err(e) = send(w, &Message::ProcAttachHead(head)) {
        return Ok(Err(e));
    }
    loop {
        // The lock is given back before anything is written.
        let next = {
            let mut st = p.lock();
            loop {
                let exited = match st.phase {
                    Phase::Exited { code, .. } => Some(code),
                    _ => None,
                };
                if pos < st.ring.tail {
                    let to = st.ring.tail;
                    break Message::ProcTruncated(ProcTruncated {
                        from_cursor: pos,
                        to_cursor: to,
                        dropped_bytes: to - pos,
                    });
                }
                if end.is_some_and(|end| pos >= end) {
                    let exited = exited.filter(|_| pos == st.ring.head);
                    break Message::ProcAttachEnd(ProcAttachEnd {
                        exit_code: exited,
                        next_cursor: pos,
                        exited: exited.is_some(),
                    });
                }
                if let Some(mut o) = st.ring.read(pos) {
                    if let Some(end) = end {
                        o.data.truncate((end - pos) as usize);
                    }
                    break Message::ProcOutput(o);
                }
                if let Some(code) = exited {
                    break Message::ProcAttachEnd(ProcAttachEnd {
                        exit_code: Some(code),
                        next_cursor: pos,
                        exited: true,
                    });
                }
                st =
                    p.cv.wait_timeout(st, ATTACH_TICK)
                        .unwrap_or_else(|p| p.into_inner())
                        .0;
                // The host says nothing more on this connection: anything to read is its hangup.
                if !matches!(poll_in(conn, Duration::ZERO), Ok(false)) {
                    return Ok(Ok(()));
                }
            }
        };
        let last = matches!(next, Message::ProcAttachEnd(_));
        match &next {
            Message::ProcOutput(o) => pos += o.data.len() as u64,
            Message::ProcTruncated(t) => pos = t.to_cursor,
            _ => {}
        }
        let sent = send(w, &next);
        if last || sent.is_err() {
            return Ok(sent);
        }
    }
}

/// `ProcStdin`: how much of it the process's pipe took, and whether it is closed now. Less than all of it (and then
/// never closed) when the process stopped reading; `stdin_full` when it took nothing at all.
pub(crate) fn stdin(r: &ProcStdin, cfg: &AgentConfig) -> Res<(u64, bool)> {
    if r.data.len() > PROC_MAX_STDIN_BYTES {
        return err(
            "payload_too_large",
            format!("at most {PROC_MAX_STDIN_BYTES} bytes of stdin at once"),
        );
    }
    let p = cfg.procs.get(&r.proc_id)?;
    let until = Instant::now() + STDIN_WAIT;
    let mut pipe = p.stdin.lock().unwrap_or_else(|p| p.into_inner());
    let Some(f) = pipe.as_mut() else {
        return err("conflict", "the process has exited or its stdin is closed");
    };
    let mut done = 0;
    while done < r.data.len() {
        match f.write(&r.data[done..]) {
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return match done {
                        0 => err("stdin_full", "the process does not read its stdin"),
                        n => Ok((n as u64, false)),
                    };
                }
                let mut fd = libc::pollfd {
                    fd: f.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one valid pollfd. Whatever it says, the next write finds out.
                unsafe { libc::poll(&mut fd, 1, left.as_millis() as i32 + 1) };
            }
            Err(e) => {
                *pipe = None;
                drop(pipe);
                p.lock().stdin_open = false;
                return err("conflict", format!("stdin closed by process: {e}"));
            }
        }
    }
    if r.eof {
        *pipe = None;
        drop(pipe);
        p.lock().stdin_open = false;
    }
    Ok((done as u64, r.eof))
}

/// `ProcSignal`.
pub(crate) fn signal(id: &str, signal: i32, cfg: &AgentConfig) -> Res<()> {
    if !(1..=64).contains(&signal) {
        return err("invalid_signal", "signal must be 1..=64");
    }
    let p = cfg.procs.get(id)?;
    let st = p.lock();
    match st.phase {
        Phase::Running { pgid } => {
            // SAFETY: kill(2) on our own child's process group; under this lock its leader is unreaped.
            unsafe { libc::kill(-pgid, signal) };
            Ok(())
        }
        _ => err("conflict", "the process has exited"),
    }
}

/// `ProcDelete`: whether it had to be killed.
pub(crate) fn delete(id: &str, force: bool, cfg: &AgentConfig) -> Res<bool> {
    let p = cfg.procs.get(id)?;
    let exited = |st: &St| matches!(st.phase, Phase::Exited { .. });
    if !force && !exited(&p.lock()) {
        return err("conflict", "the process runs: stop it first, or pass force");
    }
    let killed = p.kill();
    if killed {
        let (st, _) =
            p.cv.wait_timeout_while(p.lock(), KILL_REAP_WAIT, |st| !exited(st))
                .unwrap_or_else(|p| p.into_inner());
        if !exited(&st) {
            return err(
                "kill_timeout",
                "the process group was killed but has not ended yet",
            );
        }
    }
    cfg.procs.remove(&p);
    Ok(killed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a plain copy of everything ever written: the bookkeeping always adds up, and every byte still held is
    /// the right one of the right stream.
    #[test]
    fn the_ring_always_holds_the_newest_bytes_without_a_gap() {
        for cap in [1usize, 7, 4096, 100_000] {
            let mut ring = RingBuf::new(cap);
            let mut all: Vec<(u8, u8)> = vec![];
            let mut x = 0x9e37_79b9u32;
            for _ in 0..3000 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let stream = 1 + (x >> 8 & 1) as u8;
                let len = match x >> 28 {
                    0 => (x >> 9) as usize % (2 * cap.min(CHUNK / 2)) + 1,
                    1 => cap.min(CHUNK),
                    n => n as usize - 1,
                };
                let data: Vec<u8> = (0..len).map(|i| (x as usize + i) as u8).collect();
                ring.push(stream, &data);
                all.extend(data.iter().map(|b| (stream, *b)));

                assert_eq!(ring.head, all.len() as u64);
                assert_eq!(ring.stored as u64, ring.head - ring.tail);
                assert!(ring.stored <= cap && ring.slices.len() <= ring.most);
                let mut at = ring.tail;
                for s in &ring.slices {
                    assert_eq!(s.offset, at);
                    assert!(s.len() > 0 && s.data.len() <= CHUNK.max(cap));
                    at += s.len() as u64;
                }
                assert_eq!(at, ring.head);
            }
            let mut pos = ring.tail;
            while let Some(o) = ring.read(pos) {
                let want = &all[pos as usize..pos as usize + o.data.len()];
                assert!(o.data.iter().zip(want).all(|(b, w)| (o.stream, *b) == *w));
                assert_eq!(o.offset, pos);
                pos += o.data.len() as u64;
            }
            assert_eq!(pos, ring.head);
            // Below the tail or at the head there is nothing.
            assert!(ring.read(ring.head).is_none());
        }
    }

    /// One byte on each stream in turn: the buffer costs a small multiple of its size, not of the writes.
    #[test]
    fn switching_streams_every_byte_is_bounded() {
        let mut ring = RingBuf::new(4096);
        for i in 0..100_000u32 {
            ring.push(1 + (i & 1) as u8, b"x");
        }
        assert_eq!(ring.slices.len(), ring.most);
        assert_eq!(ring.stored, ring.most);
        assert_eq!(ring.head, 100_000);
    }

    /// Daemons that left (`setsid`) hold their dead parents' output open. Once those are deleted, or had to make room, that
    /// keeps none of their buffers in memory; and the daemons can go on writing.
    #[test]
    fn a_daemon_left_behind_keeps_no_buffer() {
        use crate::testutil::{ask, eventually};
        let d = tempfile::tempdir().unwrap();
        let cfg = AgentConfig::simulated(d.path());
        let begin = |id: &str, script: &str| {
            let r = ProcStart {
                proc_id: id.into(),
                cmd: vec!["sh".into(), "-c".into(), script.into()],
                buffer_bytes: Some(PROC_MAX_BUFFER_BYTES),
                ..Default::default()
            };
            start(r, &cfg).unwrap();
        };
        let exited = |id: &str| {
            let p = cfg.procs.get(id).unwrap();
            eventually("still running", || matches!(p.lock().phase, Phase::Exited { .. }));
            assert!(p.lock().ring.stored >= 100_000);
            Arc::downgrade(&p)
        };
        // One that says nothing more, and one that does.
        let quiet = "head -c 100000 /dev/zero; setsid sleep 30 & sleep 0.3";
        let loud = "head -c 100000 /dev/zero; \
                    setsid sh -c 'sleep 7; head -c 200000 /dev/zero && echo ok > wrote' & sleep 0.3";
        begin("a", quiet);
        begin("b", loud);
        let (a, b) = (exited("a"), exited("b"));
        for id in ["a", "b"] {
            assert!(!delete(id, false, &cfg).unwrap());
        }
        eventually("a deleted process is still in memory", || {
            a.strong_count() + b.strong_count() == 0
        });
        eventually("the daemon was stopped", || d.path().join("wrote").exists());
        // Eviction gives as much back.
        let n = PROC_TOTAL_BUFFER_BUDGET_BYTES / PROC_MAX_BUFFER_BYTES as usize;
        for i in 0..n {
            begin(&format!("e{i}"), quiet);
        }
        let all: Vec<_> = (0..n).map(|i| exited(&format!("e{i}"))).collect();
        begin("one", quiet);
        begin("two", quiet);
        eventually("an evicted process is still in memory", || {
            all.iter().filter(|p| p.strong_count() > 0).count() == n - 2
        });
        ask(&cfg, &Message::Shutdown);
    }

    #[test]
    fn a_command_that_cannot_run_is_not_the_guests_fault() {
        for e in [
            libc::ENOENT,
            libc::EACCES,
            libc::ENOEXEC,
            libc::E2BIG,
            libc::ETXTBSY,
        ] {
            assert_eq!(start_err(&io::Error::from_raw_os_error(e)), "bad_request", "{e}");
        }
        for e in [libc::EAGAIN, libc::ENOMEM, libc::EMFILE, libc::ENFILE, libc::EIO] {
            assert_eq!(start_err(&io::Error::from_raw_os_error(e)), "resources", "{e}");
        }
    }

    #[test]
    fn shown_text_fits_and_says_it_was_cut() {
        assert_eq!(shown("abc", 5), "abc");
        assert_eq!(shown("abcd", 5), "...");
        for s in ["é".repeat(100), "\u{1}".repeat(100), "\"a".repeat(100)] {
            let cut = shown(&s, 64);
            assert!((50..=64).contains(&json_len(&cut)), "{cut:?}");
            assert!(cut.ends_with("..."));
        }
    }
}
