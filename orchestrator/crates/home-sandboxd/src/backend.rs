//! VM backends. `FirecrackerBackend` spawns `firecracker` (v1.18.0) as the VM's own unprivileged uid
//! (`vm_uid_base + cid`, supplementary group `kvm`) and configures it over its API socket. Its stdout/stderr
//! (Firecracker's log and the guest serial console) are drained into a 1 MiB in-memory ring per VM, never
//! into a file (P1-2). Tests use a mock that serves the real guest agent behind an emulated hybrid-vsock
//! socket, so the whole lifecycle runs without `/dev/kvm`.

use crate::cgroup::{self, Cgroups, Leaf};
use crate::confinement::{self, Landlock, VmRuleset};
use crate::spawn::{self, SpawnError};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};

/// Console bytes kept per VM.
pub const CONSOLE_RING: usize = 1 << 20;
/// Console tail written to the journal when a VMM exits.
pub const CONSOLE_TAIL_LOG: usize = 2048;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug)]
pub struct VmSpec {
    pub id: String,
    pub vcpu: u32,
    pub mem_mib: u32,
    pub kernel: PathBuf,
    pub boot_args: String,
    pub rootfs: PathBuf,
    pub upper: PathBuf,
    pub tap: String,
    pub mac: String,
    pub cid: u32,
    pub run_dir: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub kvm_gid: Option<u32>,
    /// `SBX_BALLOON_FREE_PAGE_REPORTING`: ask the balloon for `free_page_reporting` (see [`fc_calls`]).
    pub free_page_reporting: bool,
}

impl VmSpec {
    pub fn api_sock(&self) -> PathBuf {
        self.run_dir.join("fc.sock")
    }
    pub fn vsock_uds(&self) -> PathBuf {
        self.run_dir.join("vsock.sock")
    }
}

/// Bounded byte ring: keeps the newest `cap` bytes, counts what it dropped.
pub struct Ring {
    buf: VecDeque<u8>,
    cap: usize,
    pub dropped: u64,
}

impl Ring {
    pub fn new(cap: usize) -> Ring {
        Ring {
            buf: VecDeque::with_capacity(cap.min(64 * 1024)),
            cap,
            dropped: 0,
        }
    }
    pub fn push(&mut self, b: &[u8]) {
        let b = if b.len() > self.cap {
            self.dropped += (b.len() - self.cap) as u64;
            &b[b.len() - self.cap..]
        } else {
            b
        };
        let over = (self.buf.len() + b.len()).saturating_sub(self.cap);
        if over > 0 {
            self.buf.drain(..over);
            self.dropped += over as u64;
        }
        self.buf.extend(b);
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    /// The newest `n` bytes, lossy UTF-8.
    pub fn tail(&self, n: usize) -> String {
        let skip = self.buf.len().saturating_sub(n);
        let v: Vec<u8> = self.buf.iter().skip(skip).copied().collect();
        String::from_utf8_lossy(&v).into_owned()
    }
}

/// Drain a VMM pipe into its ring until EOF. Always reading keeps Firecracker from ever blocking on it.
pub async fn drain<R: AsyncRead + Unpin>(mut r: R, ring: Arc<Mutex<Ring>>) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => ring.lock().unwrap_or_else(|p| p.into_inner()).push(&buf[..n]),
        }
    }
}

/// A started VM: its pid (if a real process) and a flag that turns true once it has exited.
pub struct Launched {
    pub pid: Option<i32>,
    pub exited: watch::Receiver<bool>,
    /// Phase 5d (#255 P2-A): the signal that killed the VMM, set before `exited` turns true (0: none, or it exited
    /// by itself). The daemon and the OOM killer only ever SIGKILL; a SIGTERM comes from the unit being stopped.
    pub exit_signal: Arc<AtomicI32>,
}

pub trait Backend: Send + Sync {
    fn launch<'a>(&'a self, spec: &'a VmSpec) -> BoxFut<'a, Result<Launched, String>>;
    /// Hard-kill a VM now. Must be a no-op for an unknown or already dead VM (never signals a bare pid
    /// that may have been reaped and reused).
    fn kill(&self, id: &str);
    /// The newest console/VMM-log bytes of a live VM (empty when unknown).
    fn console_tail(&self, _id: &str, _n: usize) -> String {
        String::new()
    }
    /// Phase 5f: the balloon statistics of a live VM (`GET /balloon/statistics`). An unknown or exited VM is
    /// [`BalloonErr::NotLive`].
    fn balloon_stats<'a>(&'a self, _id: &'a str) -> BoxFut<'a, Result<BalloonStats, BalloonErr>> {
        Box::pin(async move { Err(BalloonErr::NotLive) })
    }
    /// Phase 5f: set a live VM's balloon target (`PATCH /balloon`). An unknown or exited VM is
    /// [`BalloonErr::NotLive`].
    fn balloon_set<'a>(&'a self, _id: &'a str, _amount_mib: u32) -> BoxFut<'a, Result<(), BalloonErr>> {
        Box::pin(async move { Err(BalloonErr::NotLive) })
    }
    /// Phase 5f: best-effort host RSS of a live VM's VMM in MiB (`None`: unknown or unreadable).
    fn vm_rss_mib(&self, _id: &str) -> Option<u64> {
        None
    }
    /// How this backend confines its VMMs (`/v1/health`).
    fn confinement(&self) -> Confinement {
        Confinement::default()
    }
}

/// How every VMM is confined, settled once at startup.
#[derive(Clone, Debug, Default)]
pub struct Confinement {
    pub landlock: Landlock,
    pub cgroups: Cgroups,
}

/// Kernel command line handed to the guest: network config for `sbx-init` (`ip=` in the kernel's own
/// format), MTU, and `init_on_free=` (`SBX_GUEST_INIT_ON_FREE`, default 0: with 1 the guest zeroes all of its RAM
/// while it boots, ~5 s per GiB, and the host commits every page of it; only opt-in RAM snapshots want that). Production has no serial device at
/// all (`8250.nr_uarts=0`, Firecracker's production advice); `SBX_DEBUG_CONSOLE=1` brings `ttyS0` back.
pub fn boot_args(ip: std::net::Ipv4Addr, cfg: &crate::config::Config) -> String {
    let console = if cfg.debug_console {
        "console=ttyS0"
    } else {
        "8250.nr_uarts=0 quiet"
    };
    format!(
        "{console} reboot=k panic=1 pci=off ro rootfstype=erofs init=/sbin/sbx-init init_on_free={iof} \
         ip={ip}::{gw}:{mask}::eth0:off:{dns} sbx.mtu={mtu}",
        gw = cfg.gateway,
        mask = cfg.netmask,
        dns = cfg.dns,
        mtu = cfg.mtu,
        iof = u8::from(cfg.guest_init_on_free)
    )
}

/// The answer to [`fc_request`]: status code and body (at most [`FC_MAX_ANSWER`] bytes).
#[derive(Debug)]
pub struct FcAnswer {
    pub code: u16,
    pub body: Vec<u8>,
}

/// Largest Firecracker API answer read (head + body).
pub const FC_MAX_ANSWER: usize = 64 * 1024;
/// Timeout of each Phase 5f balloon call (`GET /balloon/statistics`, `PATCH /balloon`).
pub const BALLOON_CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// Phase 5f: why a balloon call failed. Typed (#554 M8): nothing a VMM writes into a fault body can pass for
/// [`BalloonErr::NotLive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BalloonErr {
    /// The VM has no live VMM (unknown, or reaped): there is no balloon left to deflate; never retried.
    NotLive,
    /// Anything else: transport, timeout, a refused socket check, a Firecracker fault, a bad answer.
    Other(String),
}

impl std::fmt::Display for BalloonErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BalloonErr::NotLive => f.write_str("no live VMM"),
            BalloonErr::Other(e) => f.write_str(e),
        }
    }
}

/// Phase 5f (#554 M7): how a balloon call checks the VMM's API socket before and after it connects. The per-VM run dir
/// is the VM uid's own, so a compromised VMM could swap `fc.sock` for a symlink to a neighbour's socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockCheck {
    /// No check (boot-time configuration of a VMM the daemon just spawned).
    None,
    /// The parent is a real directory and the path a real socket, never a symlink.
    Lstat,
    /// `Lstat`, the socket file is owned by exactly this uid, and so is the process listening on it (`SO_PEERCRED`).
    Owner(u32),
}

impl SockCheck {
    /// What the running daemon checks for a VM of `uid`: the owner only as root (a test runner owns every socket).
    pub fn for_vm(uid: u32) -> SockCheck {
        // SAFETY: geteuid has no failure mode.
        if unsafe { libc::geteuid() } == 0 && uid > 0 {
            SockCheck::Owner(uid)
        } else {
            SockCheck::Lstat
        }
    }
}

/// The checks of [`SockCheck`] that run before connecting.
pub fn check_api_sock(sock: &Path, check: SockCheck) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if check == SockCheck::None {
        return Ok(());
    }
    let parent = sock
        .parent()
        .ok_or_else(|| format!("{}: no parent directory", sock.display()))?;
    let pm = std::fs::symlink_metadata(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    if pm.file_type().is_symlink() || !pm.is_dir() {
        return Err(format!(
            "{}: not a directory (a symlink?): refusing",
            parent.display()
        ));
    }
    let m = std::fs::symlink_metadata(sock).map_err(|e| format!("{}: {e}", sock.display()))?;
    if m.file_type().is_symlink() {
        return Err(format!("{}: is a symlink: refusing", sock.display()));
    }
    if !m.file_type().is_socket() {
        return Err(format!("{}: not a Unix socket: refusing", sock.display()));
    }
    if let SockCheck::Owner(uid) = check {
        if m.uid() != uid {
            return Err(format!(
                "{}: owned by uid {}, not this VM's {uid}: refusing",
                sock.display(),
                m.uid()
            ));
        }
    }
    Ok(())
}

/// Minimal HTTP/1.1 request (`GET`, `PUT` or `PATCH`) over Firecracker's API Unix socket, bounded by `timeout` as a
/// whole and by [`FC_MAX_ANSWER`] bytes.
pub async fn fc_request(
    sock: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<FcAnswer, String> {
    fc_request_checked(sock, SockCheck::None, method, path, body, timeout).await
}

/// [`fc_request`] with the socket checks of `check` (before connecting, and the listener's uid after).
pub async fn fc_request_checked(
    sock: &Path,
    check: SockCheck,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<FcAnswer, String> {
    tokio::time::timeout(timeout, fc_request_inner(sock, check, method, path, body))
        .await
        .map_err(|_| format!("{method} {path}: no answer"))?
}

async fn fc_request_inner(
    sock: &Path,
    check: SockCheck,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<FcAnswer, String> {
    check_api_sock(sock, check)?;
    let mut s = UnixStream::connect(sock)
        .await
        .map_err(|e| format!("connect {}: {e}", sock.display()))?;
    if let SockCheck::Owner(uid) = check {
        // The process that listens, whatever the path resolved to between the lstat and the connect.
        let peer = s
            .peer_cred()
            .map_err(|e| format!("{}: SO_PEERCRED: {e}", sock.display()))?;
        if peer.uid() != uid {
            return Err(format!(
                "{}: answered by uid {}, not this VM's {uid}: refusing",
                sock.display(),
                peer.uid()
            ));
        }
    }
    let req = match body {
        Some(b) => {
            let payload = b.to_string();
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            )
        }
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\r\n"),
    };
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let (head_end, clen) = loop {
        let n = s.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("{method} {path}: connection closed"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            let clen = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (i + 4, clen);
        }
        if buf.len() > FC_MAX_ANSWER {
            return Err(format!("{method} {path}: oversized answer"));
        }
    };
    // #554 P2-1: compared before any addition, so a hostile Content-Length (up to usize::MAX) never overflows.
    if clen > FC_MAX_ANSWER.saturating_sub(head_end) {
        return Err(format!("{method} {path}: oversized answer"));
    }
    while buf.len() < head_end + clen {
        let n = s.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let status_line =
        String::from_utf8_lossy(&buf[..buf.iter().position(|&b| b == b'\r').unwrap_or(0)]).to_string();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let end = (head_end + clen).min(buf.len());
    Ok(FcAnswer {
        code,
        body: buf[head_end.min(buf.len())..end].to_vec(),
    })
}

/// Minimal HTTP/1.1 PUT over Firecracker's API Unix socket (boot-time configuration).
pub async fn fc_put(sock: &Path, path: &str, body: &Value) -> Result<(), String> {
    let a = fc_request(sock, "PUT", path, Some(body), Duration::from_secs(10)).await?;
    if (200..300).contains(&a.code) {
        Ok(())
    } else {
        let body = String::from_utf8_lossy(&a.body);
        Err(format!("firecracker PUT {path} -> {}: {}", a.code, body.trim()))
    }
}

/// Phase 5f: Firecracker's `GET /balloon/statistics` (memory fields in bytes, from the guest's last stats poll every
/// `stats_polling_interval_s`; `target_mib` / `actual_mib` live from the device). Every field defaults, so a
/// Firecracker or guest that omits one still parses.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct BalloonStats {
    pub target_mib: u32,
    pub actual_mib: u32,
    pub free_memory: u64,
    pub total_memory: u64,
    pub available_memory: u64,
    pub disk_caches: u64,
    pub oom_kill: u64,
    pub alloc_stall: u64,
}

/// `GET /balloon/statistics` on `sock`.
pub async fn fc_balloon_stats(sock: &Path, check: SockCheck) -> Result<BalloonStats, String> {
    let a = fc_request_checked(
        sock,
        check,
        "GET",
        "/balloon/statistics",
        None,
        BALLOON_CALL_TIMEOUT,
    )
    .await?;
    if !(200..300).contains(&a.code) {
        return Err(format!(
            "firecracker GET /balloon/statistics -> {}: {}",
            a.code,
            String::from_utf8_lossy(&a.body).trim()
        ));
    }
    serde_json::from_slice(&a.body).map_err(|e| format!("balloon statistics: {e}"))
}

/// `PATCH /balloon` `{"amount_mib": n}` on `sock`.
pub async fn fc_balloon_set(sock: &Path, amount_mib: u32, check: SockCheck) -> Result<(), String> {
    let a = fc_request_checked(
        sock,
        check,
        "PATCH",
        "/balloon",
        Some(&json!({ "amount_mib": amount_mib })),
        BALLOON_CALL_TIMEOUT,
    )
    .await?;
    if (200..300).contains(&a.code) {
        Ok(())
    } else {
        Err(format!(
            "firecracker PATCH /balloon -> {}: {}",
            a.code,
            String::from_utf8_lossy(&a.body).trim()
        ))
    }
}

/// Resident set of `pid` in MiB from `/proc/<pid>/statm` (its second field, in pages).
pub fn rss_mib_of(pid: i32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = u64::try_from(page).ok().filter(|p| *p > 0)?;
    Some(pages * page / crate::config::MIB)
}

/// The Firecracker API calls for one VM, in order (exposed for tests). Only the writable upper gets
/// `discard: true` (Firecracker v1.18 virtio-blk discard, `Sync` engine): the guest's `FITRIM` before a snapshot
/// punches the freed blocks out of the host's sparse `upper.ext4`. The read-only EROFS root never has it.
///
/// The balloon stays at 0 MiB (never inflated: no guest RAM is taken back by force) with `deflate_on_oom`. With
/// `free_page_reporting` (Firecracker >= v1.14; guest `CONFIG_PAGE_REPORTING=y`, asserted by kernel/check-kconfig.py)
/// the guest reports ranges freed to its buddy allocator, of at least `page_reporting_order` (2 MiB), about 2 s after
/// they are freed, and the VMM `MADV_DONTNEED`s them: memory of exited processes goes back to the host. Guest page
/// cache is not freed memory and is never reported, so a thread's cached files stay resident. The key is only sent
/// when enabled: a Firecracker without it rejects unknown fields.
pub fn fc_calls(spec: &VmSpec) -> Vec<(String, Value)> {
    let mut balloon = json!({"amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 5});
    if spec.free_page_reporting {
        balloon["free_page_reporting"] = json!(true);
    }
    vec![
        (
            "/machine-config".into(),
            json!({"vcpu_count": spec.vcpu, "mem_size_mib": spec.mem_mib, "smt": false}),
        ),
        (
            "/boot-source".into(),
            json!({"kernel_image_path": spec.kernel, "boot_args": spec.boot_args}),
        ),
        (
            "/drives/rootfs".into(),
            json!({"drive_id": "rootfs", "path_on_host": spec.rootfs, "is_root_device": true, "is_read_only": true}),
        ),
        (
            "/drives/upper".into(),
            json!({"drive_id": "upper", "path_on_host": spec.upper, "is_root_device": false, "is_read_only": false,
                   "io_engine": "Sync", "discard": true}),
        ),
        (
            "/network-interfaces/eth0".into(),
            json!({"iface_id": "eth0", "host_dev_name": spec.tap, "guest_mac": spec.mac}),
        ),
        (
            "/vsock".into(),
            json!({"guest_cid": spec.cid, "uds_path": spec.vsock_uds()}),
        ),
        ("/balloon".into(), balloon),
        ("/actions".into(), json!({"action_type": "InstanceStart"})),
    ]
}

/// Waits until `sock` accepts a connection; false once the VMM has exited or after `limit`. The file alone is not
/// enough: Firecracker's bind(2) creates it a moment before listen(2), and a connect in between is refused.
async fn api_sock_ready(sock: &Path, exited: &watch::Receiver<bool>, limit: Duration) -> bool {
    let t = tokio::time::Instant::now();
    while UnixStream::connect(sock).await.is_err() {
        if *exited.borrow() || t.elapsed() > limit {
            return false;
        }
        // A connect that fails costs microseconds, and every tick is boot latency.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    true
}

type KillTx = mpsc::UnboundedSender<()>;

struct Live {
    kill: KillTx,
    console: Arc<Mutex<Ring>>,
    /// Phase 5f: the VMM's API socket and pid, used only while `exited` is false (set the moment the VMM is reaped,
    /// before the entry itself goes): no balloon call or RSS read ever reaches a dead VMM's path or a reused pid.
    api_sock: PathBuf,
    pid: Option<i32>,
    exited: Arc<std::sync::atomic::AtomicBool>,
    /// The VMM's own uid: its socket's owner and the listener's (#554 M7).
    uid: u32,
}

pub struct FirecrackerBackend {
    pub bin: PathBuf,
    confinement: Confinement,
    live: Arc<Mutex<HashMap<String, Live>>>,
}

impl FirecrackerBackend {
    pub fn new(bin: PathBuf, confinement: Confinement) -> FirecrackerBackend {
        FirecrackerBackend {
            bin,
            confinement,
            live: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The API socket (and its owner check) of a VM whose VMM has not exited.
    fn live_sock(&self, id: &str) -> Result<(PathBuf, SockCheck), BalloonErr> {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .filter(|l| !l.exited.load(AtomicOrdering::SeqCst))
            .map(|l| (l.api_sock.clone(), SockCheck::for_vm(l.uid)))
            .ok_or(BalloonErr::NotLive)
    }
}

/// Raises the calling process's OOM badness bias to +500, so the kernel's OOM killer picks this guest-controlled
/// child (a Firecracker VMM, or the e2fsck of a guest-built file system in storage.rs) well before home-sandboxd,
/// tailscaled, sshd or any other host process at the default 0. home-sandboxd.service deliberately sets no
/// `OOMScoreAdjust`: the daemon stays at 0 and so does its `oom_score_adj_min`, the floor a fork inherits, so the
/// child can later lower itself back to 0 at most, never below (that needs CAP_SYS_RESOURCE, outside the unit's
/// bounding set). Raising needs no capability. Must run before setgid/setuid: after a credential change the child
/// is non-dumpable until exec and its /proc/self files stay owned by root, so the write would fail with EACCES.
/// Async-signal-safe: open/write/close of static buffers, errno read before close, no allocation, so it may run
/// in a `pre_exec` hook.
pub(crate) fn raise_child_oom_score_adj() -> std::io::Result<()> {
    write_own_oom_score_adj(b"500\n")
}

/// Writes `value` (ASCII decimal, newline-terminated) to /proc/self/oom_score_adj. The one write path behind
/// raise_child_oom_score_adj; same async-signal-safety. Split out (crate-visible for storage.rs tests) so the tests
/// can prove the hook really writes even on a runner already at +500, by staging the child at 501 first.
pub(crate) fn write_own_oom_score_adj(value: &[u8]) -> std::io::Result<()> {
    const PATH: &[u8] = b"/proc/self/oom_score_adj\0";
    // SAFETY: PATH is NUL-terminated; value is a valid buffer of value.len() bytes; fd is closed on every path.
    unsafe {
        let fd = libc::open(PATH.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = libc::write(fd, value.as_ptr().cast(), value.len());
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        if n != value.len() as isize {
            return Err(err);
        }
    }
    Ok(())
}

fn drop_privileges(uid: u32, gid: u32, groups: &[libc::gid_t]) -> std::io::Result<()> {
    // Runs in the forked child before exec: only async-signal-safe syscalls, no allocation.
    // The OOM bias first, while still root (see raise_child_oom_score_adj). A VMM that cannot be raised is not
    // started (fail closed).
    raise_child_oom_score_adj()?;
    // The plain system calls, for this one thread: libc's setgroups/setgid/setuid also change every other thread they know
    // of, and in a child made by clone3 that means taking a lock and signalling threads that are not there (spawn.rs).
    // SAFETY: setsid/setgroups/setgid/setuid with valid arguments in the child.
    unsafe {
        if libc::setsid() < 0
            || libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) != 0
            || libc::syscall(libc::SYS_setgid, gid) != 0
            || libc::syscall(libc::SYS_setuid, uid) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// What the forked child does before it execs Firecracker. Everything it needs was made by the parent: only
/// async-signal-safe system calls here, no allocation. Any step that fails fails the launch.
struct ChildSetup {
    uid: u32,
    gid: u32,
    groups: Vec<libc::gid_t>,
    /// The VM's open `cgroup.procs` (`None`: nothing to join, or born in its cgroup) and Landlock ruleset, both O_CLOEXEC.
    cgroup: Option<RawFd>,
    landlock: Option<RawFd>,
}

impl ChildSetup {
    fn apply(&self) -> std::io::Result<()> {
        // While still root: into the VM's cgroup, before the VMM can use anything.
        if let Some(fd) = self.cgroup {
            cgroup::attach_self(fd)?;
        }
        drop_privileges(self.uid, self.gid, &self.groups)?;
        // Last: /proc/self is out of reach from here on, and so is every file that is not this VM's.
        if let Some(fd) = self.landlock {
            confinement::restrict_self(fd)?;
        }
        Ok(())
    }
}

/// A running VMM: started by `Command`, or by [`spawn::spawn`] inside its cgroup.
enum Vmm {
    Forked(tokio::process::Child),
    Cloned(spawn::Cloned),
}

impl Vmm {
    fn pid(&self) -> Option<i32> {
        match self {
            Vmm::Forked(c) => c.id().map(|p| p as i32),
            Vmm::Cloned(c) => Some(c.pid()),
        }
    }

    /// Drains its stdout and stderr into `console`.
    fn drain(&mut self, console: &Arc<Mutex<Ring>>) -> [Option<tokio::task::JoinHandle<()>>; 2] {
        fn go<R: AsyncRead + Unpin + Send + 'static>(
            r: Option<R>,
            console: &Arc<Mutex<Ring>>,
        ) -> Option<tokio::task::JoinHandle<()>> {
            r.map(|r| tokio::spawn(drain(r, console.clone())))
        }
        match self {
            Vmm::Forked(c) => [go(c.stdout.take(), console), go(c.stderr.take(), console)],
            Vmm::Cloned(c) => [go(c.stdout.take(), console), go(c.stderr.take(), console)],
        }
    }

    /// Never signals a pid that has been reaped.
    fn start_kill(&mut self) {
        let _ = match self {
            Vmm::Forked(c) => c.start_kill(),
            Vmm::Cloned(c) => c.start_kill(),
        };
    }

    /// Waits for its end and reaps it: the signal that ended it, if one did. Cancel safe.
    async fn wait(&mut self) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        match self {
            Vmm::Forked(c) => c.wait().await.ok().and_then(|s| s.signal()),
            Vmm::Cloned(c) => c.wait().await.ok().flatten(),
        }
    }
}

/// Starts the VMM of `spec`: inside its cgroup from its first instruction (`clone3`) where there is one, else, and where the
/// kernel or a system call filter does not allow that, by fork, joining the cgroup before anything else.
fn start_vmm(
    bin: &Path,
    spec: &VmSpec,
    ruleset: Option<&VmRuleset>,
    leaf: Option<&Leaf>,
) -> Result<Vmm, String> {
    let api_sock = spec.api_sock();
    let id = spec.id.replace('_', "-");
    let args: [&std::ffi::OsStr; 4] = [
        "--api-sock".as_ref(),
        api_sock.as_os_str(),
        "--id".as_ref(),
        id.as_ref(),
    ];
    // Its log timestamps would make libc open /etc/localtime, which its Landlock rules rightly refuse.
    let env = [("TZ", "UTC0")];
    let setup = |cgroup: Option<RawFd>| ChildSetup {
        uid: spec.uid,
        gid: spec.gid,
        groups: spec.kvm_gid.into_iter().collect(),
        cgroup,
        landlock: ruleset.map(|r| r.as_raw_fd()),
    };
    let ctx = |e: &dyn std::fmt::Display| format!("spawn {}: {e}", bin.display());
    // Command looks a bare name up in PATH; execve does not.
    if let Some(dir) = leaf.and_then(|l| l.dir_fd()).filter(|_| bin.is_absolute()) {
        let argv: Vec<&std::ffi::OsStr> = [bin.as_os_str()].into_iter().chain(args).collect();
        let program = spawn::Program::new(&argv, &env).map_err(|e| ctx(&e))?;
        let setup = setup(None);
        match spawn::spawn(&program, Some(dir), &|| setup.apply()) {
            Ok(c) => return Ok(Vmm::Cloned(c)),
            Err(SpawnError::Failed(e)) => return Err(ctx(&e)),
            Err(SpawnError::Unsupported(e)) => {
                static ONCE: std::sync::Once = std::sync::Once::new();
                ONCE.call_once(|| {
                    eprintln!(
                        "home-sandboxd: warning: no clone3 into a cgroup here ({e}): each VMM joins its cgroup after \
                         its fork, which takes a few milliseconds longer"
                    )
                });
            }
        }
    }
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .envs(env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(false);
    let setup = setup(leaf.and_then(|l| l.procs_fd()));
    // SAFETY: ChildSetup::apply only issues async-signal-safe syscalls. Its descriptors stay open in this process until
    // spawn() has returned.
    unsafe {
        cmd.pre_exec(move || setup.apply());
    }
    cmd.spawn().map(Vmm::Forked).map_err(|e| ctx(&e))
}

/// Makes what confines `spec`'s VMM (blocking file system calls), before the fork.
fn prepare(c: &Confinement, bin: &Path, spec: &VmSpec) -> Result<(Option<VmRuleset>, Option<Leaf>), String> {
    let ruleset = match c.landlock {
        Landlock::Enforced { abi } => Some(VmRuleset::build(abi, bin, spec)?),
        Landlock::Off | Landlock::Unavailable => None,
    };
    let leaf = match c.cgroups.tree() {
        Some(t) => Some(t.create(&spec.id, spec.vcpu, spec.mem_mib)?),
        None => None,
    };
    Ok((ruleset, leaf))
}

impl Backend for FirecrackerBackend {
    fn launch<'a>(&'a self, spec: &'a VmSpec) -> BoxFut<'a, Result<Launched, String>> {
        Box::pin(async move {
            for p in [spec.api_sock(), spec.vsock_uds()] {
                let _ = std::fs::remove_file(p);
            }
            let (c, bin, mut spec) = (self.confinement.clone(), self.bin.clone(), spec.clone());
            let (spec, ruleset, mut leaf) = tokio::task::spawn_blocking(move || {
                let (ruleset, leaf) = prepare(&c, &bin, &spec)?;
                // The rules name resolved files: Firecracker is given those, not a symlink that may move meanwhile.
                if let Some(r) = &ruleset {
                    (spec.kernel, spec.rootfs) = (r.kernel.clone(), r.rootfs.clone());
                }
                Ok::<_, String>((spec, ruleset, leaf))
            })
            .await
            .map_err(|e| format!("preparing the VMM's confinement: {e}"))??;
            let spec = &spec;
            let mut child = start_vmm(&self.bin, spec, ruleset.as_ref(), leaf.as_ref())?;
            drop(ruleset);
            if let Some(l) = leaf.as_mut() {
                l.spawned();
            }
            let pid = child.pid();
            let console = Arc::new(Mutex::new(Ring::new(CONSOLE_RING)));
            let drains = child.drain(&console);
            let (tx, rx) = watch::channel(false);
            let (ktx, mut krx) = mpsc::unbounded_channel::<()>();
            let reaped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            self.live.lock().unwrap_or_else(|p| p.into_inner()).insert(
                spec.id.clone(),
                Live {
                    kill: ktx,
                    console: console.clone(),
                    api_sock: spec.api_sock(),
                    pid,
                    exited: reaped.clone(),
                    uid: spec.uid,
                },
            );
            let (live, id) = (self.live.clone(), spec.id.clone());
            let exit_signal = Arc::new(AtomicI32::new(0));
            let sig = exit_signal.clone();
            // The only owner of `child`: it kills through tokio or a pidfd (neither ever signals a reaped pid) and
            // reaps. M2: no bare-pid SIGKILL anywhere.
            tokio::spawn(async move {
                let signal = loop {
                    tokio::select! {
                        s = child.wait() => break s,
                        k = krx.recv() => {
                            if k.is_some() {
                                child.start_kill();
                            } else {
                                break child.wait().await;
                            }
                        }
                    }
                };
                // Reaped: its pid may be reused and its socket path is dead from here on (Phase 5f).
                reaped.store(true, AtomicOrdering::SeqCst);
                // Before the exit is announced: a resume finds the sandbox's cgroup gone.
                if let Some(l) = leaf {
                    let _ = tokio::task::spawn_blocking(move || l.finish()).await;
                }
                if let Some(n) = signal {
                    sig.store(n, AtomicOrdering::SeqCst);
                }
                for d in drains.into_iter().flatten() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), d).await;
                }
                live.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                let tail = {
                    let r = console.lock().unwrap_or_else(|p| p.into_inner());
                    (r.tail(CONSOLE_TAIL_LOG), r.dropped)
                };
                if !tail.0.trim().is_empty() {
                    eprintln!(
                        "home-sandboxd: {id}: VMM exited; console/log tail ({} older bytes dropped):\n{}",
                        tail.1,
                        tail.0.trim_end()
                    );
                }
                let _ = tx.send(true);
            });
            let sock = spec.api_sock();
            if !api_sock_ready(&sock, &rx, Duration::from_secs(3)).await {
                self.kill(&spec.id);
                return Err("firecracker did not open its API socket".into());
            }
            for (path, body) in fc_calls(spec) {
                if let Err(e) = fc_put(&sock, &path, &body).await {
                    self.kill(&spec.id);
                    return Err(e);
                }
            }
            Ok(Launched {
                pid,
                exited: rx,
                exit_signal,
            })
        })
    }

    fn kill(&self, id: &str) {
        if let Some(l) = self.live.lock().unwrap_or_else(|p| p.into_inner()).get(id) {
            let _ = l.kill.send(());
        }
    }

    fn console_tail(&self, id: &str, n: usize) -> String {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map(|l| l.console.lock().unwrap_or_else(|p| p.into_inner()).tail(n))
            .unwrap_or_default()
    }

    fn balloon_stats<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<BalloonStats, BalloonErr>> {
        Box::pin(async move {
            let (sock, check) = self.live_sock(id)?;
            fc_balloon_stats(&sock, check).await.map_err(BalloonErr::Other)
        })
    }

    fn balloon_set<'a>(&'a self, id: &'a str, amount_mib: u32) -> BoxFut<'a, Result<(), BalloonErr>> {
        Box::pin(async move {
            let (sock, check) = self.live_sock(id)?;
            fc_balloon_set(&sock, amount_mib, check)
                .await
                .map_err(BalloonErr::Other)
        })
    }

    fn vm_rss_mib(&self, id: &str) -> Option<u64> {
        let pid = self
            .live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .filter(|l| !l.exited.load(AtomicOrdering::SeqCst))
            .and_then(|l| l.pid)?;
        rss_mib_of(pid)
    }

    fn confinement(&self) -> Confinement {
        self.confinement.clone()
    }
}

#[cfg(test)]
pub mod mock {
    //! In-process "VM": the real guest agent behind an emulated Firecracker hybrid-vsock socket.
    use super::*;
    use sbx_guest_agent::{serve_conn, AgentConfig};
    use std::collections::HashMap;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::net::UnixListener;

    /// What a scripted guest does with a connection that opened with the message given.
    pub type Script = Arc<dyn Fn(sbx_proto::Message, UnixStream) -> BoxFut<'static, ()> + Send + Sync>;

    type MockVm = (watch::Sender<bool>, tokio::task::JoinHandle<()>, Arc<AtomicI32>);

    #[derive(Default)]
    pub struct MockBackend {
        pub workspace: PathBuf,
        pub fail_launch: Mutex<bool>,
        /// A hostile guest: answers `Ping`, then reads and ignores everything else (never answers).
        pub hostile: Mutex<bool>,
        /// A guest that does as the test says, but for `Ping`, which it answers.
        pub script: Mutex<Option<Script>>,
        /// Delay before the agent starts answering (boot time).
        pub boot_delay_ms: Mutex<u64>,
        /// A guest agent from before out-of-band exec control: a connection that opens with `ExecSignal`, `ExecKill`
        /// (tags 21, 22) or any request for files or processes (25 and up) gets what such an agent answers
        /// (`bad_frame`, "unknown frame tag 21"), counted in `legacy_rejected`.
        pub legacy_agent: Mutex<bool>,
        pub legacy_rejected: Arc<AtomicUsize>,
        /// Firecracker's hybrid-vsock hangup: the host's close reaches the guest only after every byte the host
        /// wrote before it has been delivered, so while the guest does not read (its receive window full) it never
        /// does. A proxy between the host's socket and the agent's, with a tiny send buffer towards the agent, that
        /// passes the EOF on only after the bytes. Without it (AF_UNIX straight through) a hangup is seen at once.
        pub fc_hangup: Mutex<bool>,
        vms: Mutex<HashMap<String, MockVm>>,
        /// While set, a VMM that dies (killed by the daemon or not) has its exit signal recorded but stays unreaped:
        /// its `exited` turns true only at [`MockBackend::reap`], as a real one's does some time after its SIGKILL.
        pub hold_exits: AtomicBool,
        unreaped: Mutex<HashMap<String, watch::Sender<bool>>>,
        pub launched: Mutex<Vec<VmSpec>>,
        /// Runs once inside the next `launch`, as the VMM opens its drives (e.g. a base reinstalled meanwhile).
        #[allow(clippy::type_complexity)]
        pub on_launch: Mutex<Option<Box<dyn FnOnce(&VmSpec) + Send>>>,
        /// Phase 5f: each live VM's emulated virtio-balloon (present from launch until the VMM dies).
        pub balloon: MockBalloons,
        /// How it says its VMMs are confined.
        pub confinement: Mutex<Confinement>,
    }

    /// One VM's emulated balloon: its statistics, the host RSS of its "VMM", and every target it was set to.
    #[derive(Clone, Debug, Default)]
    pub struct MockBalloon {
        pub stats: BalloonStats,
        pub rss_mib: Option<u64>,
        pub sets: Vec<u32>,
    }

    /// Phase 5f: the balloons of the mock's VMs and the knobs of how their guests behave.
    pub struct MockBalloons {
        pub vms: Mutex<HashMap<String, MockBalloon>>,
        /// Every `balloon_set` in order: (id, amount_mib).
        pub log: Mutex<Vec<(String, u32)>>,
        /// How far an inflate gets at once, in percent of its target (100: at once; 0: never moves).
        pub inflate_pct: AtomicU32,
        /// Every `balloon_stats` fails while set.
        pub fail_stats: AtomicBool,
        /// Every non-zero `balloon_set` fails while set.
        pub fail_inflate: AtomicBool,
        /// This many of the next `balloon_set(_, 0)` calls fail.
        pub fail_deflates: AtomicUsize,
        /// The guest OOM-kills something as the balloon inflates.
        pub oom_on_inflate: AtomicBool,
        /// The guest's balloon driver enters direct reclaim as it inflates (`alloc_stall` + 1), as a real one does
        /// when it outruns kswapd.
        pub stall_on_inflate: AtomicBool,
        /// Balloons inflated right now, and the most ever inflated at once.
        pub inflated_now: AtomicUsize,
        pub inflated_max: AtomicUsize,
        pub stats_calls: AtomicUsize,
    }

    impl Default for MockBalloons {
        fn default() -> Self {
            MockBalloons {
                vms: Mutex::new(HashMap::new()),
                log: Mutex::new(Vec::new()),
                inflate_pct: AtomicU32::new(100),
                fail_stats: AtomicBool::new(false),
                fail_inflate: AtomicBool::new(false),
                fail_deflates: AtomicUsize::new(0),
                oom_on_inflate: AtomicBool::new(false),
                stall_on_inflate: AtomicBool::new(false),
                inflated_now: AtomicUsize::new(0),
                inflated_max: AtomicUsize::new(0),
                stats_calls: AtomicUsize::new(0),
            }
        }
    }

    impl MockBalloons {
        /// A live VM's balloon with these statistics (and RSS), as after a launch.
        pub fn insert(&self, id: &str, stats: BalloonStats, rss_mib: Option<u64>) {
            self.vms.lock().unwrap().insert(
                id.to_string(),
                MockBalloon {
                    stats,
                    rss_mib,
                    sets: vec![],
                },
            );
        }
        pub fn set_stats(&self, id: &str, stats: BalloonStats) {
            if let Some(b) = self.vms.lock().unwrap().get_mut(id) {
                b.stats = stats;
            }
        }
        pub fn get(&self, id: &str) -> Option<MockBalloon> {
            self.vms.lock().unwrap().get(id).cloned()
        }
        pub fn remove(&self, id: &str) {
            if let Some(b) = self.vms.lock().unwrap().remove(id) {
                if b.stats.target_mib > 0 {
                    self.inflated_now.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
        /// Targets `id` was set to, in order.
        pub fn sets(&self, id: &str) -> Vec<u32> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .filter(|(i, _)| i == id)
                .map(|(_, a)| *a)
                .collect()
        }
        fn stats(&self, id: &str) -> Result<BalloonStats, BalloonErr> {
            self.stats_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_stats.load(Ordering::SeqCst) {
                // A fault body that mentions "no live VMM" is still just a fault (#554 M8).
                return Err(BalloonErr::Other(
                    "mock: balloon statistics unavailable (no live VMM, says the VMM)".into(),
                ));
            }
            self.vms
                .lock()
                .unwrap()
                .get(id)
                .map(|b| b.stats.clone())
                .ok_or(BalloonErr::NotLive)
        }
        fn set(&self, id: &str, amount: u32) -> Result<(), BalloonErr> {
            let mut vms = self.vms.lock().unwrap();
            let b = vms.get_mut(id).ok_or(BalloonErr::NotLive)?;
            self.log.lock().unwrap().push((id.to_string(), amount));
            b.sets.push(amount);
            if amount == 0 {
                let n = self.fail_deflates.load(Ordering::SeqCst);
                if n > 0 {
                    self.fail_deflates.store(n - 1, Ordering::SeqCst);
                    return Err(BalloonErr::Other(
                        "mock: deflate refused (no live VMM, says the VMM)".into(),
                    ));
                }
                if b.stats.target_mib > 0 {
                    self.inflated_now.fetch_sub(1, Ordering::SeqCst);
                }
                b.stats.target_mib = 0;
                b.stats.actual_mib = 0;
                return Ok(());
            }
            if self.fail_inflate.load(Ordering::SeqCst) {
                return Err(BalloonErr::Other("mock: inflate refused".into()));
            }
            if b.stats.target_mib == 0 {
                let now = self.inflated_now.fetch_add(1, Ordering::SeqCst) + 1;
                self.inflated_max.fetch_max(now, Ordering::SeqCst);
            }
            let actual =
                (u64::from(amount) * u64::from(self.inflate_pct.load(Ordering::SeqCst)) / 100) as u32;
            b.stats.target_mib = amount;
            b.stats.actual_mib = actual;
            // The guest gives the balloon its free pages first, then evicts clean cache for the rest.
            let mib = crate::config::MIB;
            let from_free = (u64::from(actual) * mib).min(b.stats.free_memory);
            let from_cache = (u64::from(actual) * mib - from_free).min(b.stats.disk_caches);
            b.stats.free_memory -= from_free;
            b.stats.disk_caches -= from_cache;
            if let Some(r) = b.rss_mib.as_mut() {
                *r = r.saturating_sub(u64::from(actual));
            }
            if self.oom_on_inflate.load(Ordering::SeqCst) {
                b.stats.oom_kill += 1;
            }
            if self.stall_on_inflate.load(Ordering::SeqCst) {
                b.stats.alloc_stall += 1;
            }
            Ok(())
        }
    }

    impl MockBackend {
        pub fn new(workspace: PathBuf) -> MockBackend {
            MockBackend {
                workspace,
                ..Default::default()
            }
        }
        pub fn live(&self) -> usize {
            self.vms.lock().unwrap().len()
        }
        /// The VMM dies of a signal from outside the daemon (systemd stopping the unit sends SIGTERM).
        pub fn die_of(&self, id: &str, signal: i32) {
            self.balloon.remove(id);
            if let Some((tx, task, sig)) = self.vms.lock().unwrap().remove(id) {
                sig.store(signal, AtomicOrdering::SeqCst);
                task.abort();
                if self.hold_exits.load(Ordering::SeqCst) {
                    self.unreaped.lock().unwrap().insert(id.to_string(), tx);
                } else {
                    let _ = tx.send(true);
                }
            }
        }
        /// `id`'s VMM died under `hold_exits` and was not reaped yet.
        pub fn is_unreaped(&self, id: &str) -> bool {
            self.unreaped.lock().unwrap().contains_key(id)
        }
        /// Reap the dead VMM of `id` that `hold_exits` held back.
        pub fn reap(&self, id: &str) {
            let tx = self.unreaped.lock().unwrap().remove(id);
            let _ = tx.expect("a dead, unreaped VMM").send(true);
        }
    }

    /// The tag of the connection's first frame when a `legacy_agent` does not know it. Peeks, reads nothing.
    fn newer_tag(s: &std::os::unix::net::UnixStream) -> Option<u8> {
        let mut b = [0u8; 5];
        // SAFETY: recv(2) into a valid local buffer of the length given.
        let n = unsafe {
            libc::recv(
                s.as_raw_fd(),
                b.as_mut_ptr().cast(),
                b.len(),
                libc::MSG_PEEK | libc::MSG_WAITALL,
            )
        };
        (n == 5 && matches!(b[4], 21 | 22 | 25..)).then_some(b[4])
    }

    /// Read one frame off `s` without decoding it.
    fn skip_frame(s: &mut std::os::unix::net::UnixStream) -> std::io::Result<()> {
        use std::io::Read;
        let mut len = [0u8; 4];
        s.read_exact(&mut len)?;
        let n = (u32::from_be_bytes(len) as usize).min(sbx_proto::MAX_FRAME);
        std::io::copy(&mut s.take(n as u64), &mut std::io::sink())?;
        Ok(())
    }

    /// The agent's end of a socket pair spliced to the host's connection like Firecracker's vsock muxer: bytes both
    /// ways, and the host's EOF only after every byte before it was written to the agent (see `fc_hangup`).
    fn fc_like_proxy(host: UnixStream) -> std::io::Result<std::os::unix::net::UnixStream> {
        let (guest, proxy) = std::os::unix::net::UnixStream::pair()?;
        // A small send buffer towards the agent, so the bytes held in between stay few (the kernel's minimum).
        let small: libc::c_int = 4096;
        // SAFETY: setsockopt with a valid int option value and its size.
        unsafe {
            libc::setsockopt(
                proxy.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        proxy.set_nonblocking(true)?;
        let proxy = UnixStream::from_std(proxy)?;
        let (mut hr, mut hw) = host.into_split();
        let (mut pr, mut pw) = proxy.into_split();
        tokio::spawn(async move {
            // Blocks in the write while the agent does not read: the host's EOF is not even read until then.
            let _ = tokio::io::copy(&mut hr, &mut pw).await;
            let _ = pw.shutdown().await;
        });
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut pr, &mut hw).await;
            let _ = hw.shutdown().await;
        });
        Ok(guest)
    }

    impl Backend for MockBackend {
        fn confinement(&self) -> Confinement {
            self.confinement.lock().unwrap().clone()
        }
        fn launch<'a>(&'a self, spec: &'a VmSpec) -> BoxFut<'a, Result<Launched, String>> {
            Box::pin(async move {
                if *self.fail_launch.lock().unwrap() {
                    return Err("mock launch failure".into());
                }
                self.launched.lock().unwrap().push(spec.clone());
                let hook = self.on_launch.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook(spec);
                }
                let uds = spec.vsock_uds();
                let _ = std::fs::remove_file(&uds);
                let delay = *self.boot_delay_ms.lock().unwrap();
                let l = UnixListener::bind(&uds).map_err(|e| e.to_string())?;
                let cfg = AgentConfig::simulated(&self.workspace);
                let (tx, rx) = watch::channel(false);
                let hostile = *self.hostile.lock().unwrap();
                let script = self.script.lock().unwrap().clone();
                let legacy = *self.legacy_agent.lock().unwrap();
                let fc_hangup = *self.fc_hangup.lock().unwrap();
                let rejected = self.legacy_rejected.clone();
                let task = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    while let Ok((mut s, _)) = l.accept().await {
                        let cfg = cfg.clone();
                        let rejected = rejected.clone();
                        let script = script.clone();
                        tokio::spawn(async move {
                            if sbx_proto::asyncio::accept_handshake(&mut s).await.is_err() {
                                return;
                            }
                            if let Some(script) = script {
                                use sbx_proto::asyncio::{read_msg, write_msg};
                                match read_msg(&mut s).await {
                                    Ok(sbx_proto::Message::Ping) => {
                                        let _ = write_msg(&mut s, &sbx_proto::Message::Pong).await;
                                    }
                                    Ok(m) => script(m, s).await,
                                    Err(_) => {}
                                }
                                return;
                            }
                            if hostile {
                                use sbx_proto::asyncio::{read_msg, write_msg};
                                if let Ok(sbx_proto::Message::Ping) = read_msg(&mut s).await {
                                    let _ = write_msg(&mut s, &sbx_proto::Message::Pong).await;
                                    return;
                                }
                                // Swallow everything, answer nothing, never close first.
                                let mut sink = [0u8; 64 * 1024];
                                while let Ok(n) = s.read(&mut sink).await {
                                    if n == 0 {
                                        break;
                                    }
                                }
                                tokio::time::sleep(Duration::from_secs(3600)).await;
                                return;
                            }
                            let ss = if fc_hangup {
                                match fc_like_proxy(s) {
                                    Ok(g) => g,
                                    Err(_) => return,
                                }
                            } else {
                                let ss = s.into_std().unwrap();
                                ss.set_nonblocking(false).unwrap();
                                ss
                            };
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Some(tag) = legacy.then(|| newer_tag(&ss)).flatten() {
                                    rejected.fetch_add(1, Ordering::SeqCst);
                                    // What an agent without that tag does: the frame does not decode, so it answers
                                    // `bad_frame` with the decoder's words and drops the connection.
                                    let mut ss = ss;
                                    let _ = skip_frame(&mut ss);
                                    let _ = sbx_proto::write_msg(
                                        &mut ss,
                                        &sbx_proto::Message::Error {
                                            code: "bad_frame".into(),
                                            message: format!("unknown frame tag {tag}"),
                                        },
                                    );
                                    return Ok(());
                                }
                                serve_conn(ss, &cfg)
                            })
                            .await;
                        });
                    }
                });
                let exit_signal = Arc::new(AtomicI32::new(0));
                self.vms
                    .lock()
                    .unwrap()
                    .insert(spec.id.clone(), (tx, task, exit_signal.clone()));
                let mib = crate::config::MIB;
                let total = u64::from(spec.mem_mib) * mib;
                self.balloon.insert(
                    &spec.id,
                    BalloonStats {
                        total_memory: total,
                        available_memory: total * 9 / 10,
                        free_memory: total * 9 / 10,
                        ..Default::default()
                    },
                    None,
                );
                Ok(Launched {
                    pid: None,
                    exited: rx,
                    exit_signal,
                })
            })
        }

        fn kill(&self, id: &str) {
            // The daemon's own kill is a SIGKILL, as the real backend's.
            self.die_of(id, libc::SIGKILL);
        }

        fn balloon_stats<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<BalloonStats, BalloonErr>> {
            Box::pin(async move { self.balloon.stats(id) })
        }

        fn balloon_set<'a>(&'a self, id: &'a str, amount_mib: u32) -> BoxFut<'a, Result<(), BalloonErr>> {
            Box::pin(async move { self.balloon.set(id, amount_mib) })
        }

        fn vm_rss_mib(&self, id: &str) -> Option<u64> {
            self.balloon.get(id).and_then(|b| b.rss_mib)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confinement::AbiProbe;

    fn spec() -> VmSpec {
        VmSpec {
            id: "sbx_0123456789abcdef".into(),
            vcpu: 4,
            mem_mib: 8192,
            kernel: "/srv/sandbox/@bases/kernel/vmlinux".into(),
            boot_args: boot_args("10.200.0.10".parse().unwrap(), &crate::config::Config::default()),
            rootfs: "/srv/sandbox/@bases/smoke-docker.erofs".into(),
            upper: "/srv/sandbox/@vms/sbx_0123456789abcdef/upper.ext4".into(),
            tap: "sbx-01234567".into(),
            mac: "06:00:0a:c8:00:0a".into(),
            cid: 3,
            run_dir: "/run/home-sandboxd/vms/sbx_0123456789abcdef".into(),
            uid: 1,
            gid: 1,
            kvm_gid: None,
            free_page_reporting: false,
        }
    }

    #[test]
    fn firecracker_config_matches_the_spec() {
        let s = spec();
        assert!(s.boot_args.contains(" init_on_free=0 "), "{}", s.boot_args);
        assert!(s
            .boot_args
            .contains("ip=10.200.0.10::10.200.0.1:255.255.0.0::eth0:off:10.64.0.1"));
        assert!(s.boot_args.contains("sbx.mtu=1380"));
        let calls = fc_calls(&s);
        let get = |p: &str| calls.iter().find(|(k, _)| k == p).unwrap().1.clone();
        assert_eq!(get("/drives/rootfs")["is_read_only"], true);
        assert_eq!(get("/drives/upper")["is_read_only"], false);
        assert_eq!(get("/drives/upper")["discard"], true);
        assert_eq!(get("/drives/upper")["io_engine"], "Sync");
        assert!(
            get("/drives/rootfs").get("discard").is_none(),
            "never discard on the RO root"
        );
        assert_eq!(get("/vsock")["guest_cid"], 3);
        assert_eq!(
            get("/vsock")["uds_path"],
            "/run/home-sandboxd/vms/sbx_0123456789abcdef/vsock.sock"
        );
        assert_eq!(get("/balloon")["stats_polling_interval_s"], 5);
        assert_eq!(
            get("/balloon"),
            json!({"amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 5}),
            "free_page_reporting is never sent unless enabled"
        );
        assert_eq!(calls.last().unwrap().1["action_type"], "InstanceStart");
        // SBX_BALLOON_FREE_PAGE_REPORTING=1: the same balloon, plus free page reporting, set before InstanceStart.
        let on = VmSpec {
            free_page_reporting: true,
            ..spec()
        };
        let calls = fc_calls(&on);
        let b = calls.iter().position(|(k, _)| k == "/balloon").unwrap();
        assert_eq!(
            calls[b].1,
            json!({"amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 5, "free_page_reporting": true})
        );
        assert!(b < calls.iter().position(|(k, _)| k == "/actions").unwrap());
        assert!(calls.iter().all(|(_, v)| v.get("free_page_hinting").is_none()));
    }

    #[test]
    fn boot_args_default_has_no_serial_console() {
        let mut cfg = crate::config::Config::default();
        let ip = "10.200.0.10".parse().unwrap();
        let prod = boot_args(ip, &cfg);
        assert!(prod.starts_with("8250.nr_uarts=0 quiet "), "{prod}");
        assert!(!prod.contains("console=ttyS0"));
        for want in [
            "reboot=k",
            "panic=1",
            "init=/sbin/sbx-init",
            "init_on_free=0",
            "rootfstype=erofs",
        ] {
            assert!(prod.contains(want), "{want}");
        }
        cfg.debug_console = true;
        let dbg = boot_args(ip, &cfg);
        assert!(
            dbg.starts_with("console=ttyS0 ") && !dbg.contains("nr_uarts"),
            "{dbg}"
        );
        // RAM-snapshot hosts opt back in to zeroing freed guest pages.
        let mut ram = crate::config::Config::default();
        ram.apply_env("SBX_GUEST_INIT_ON_FREE=1").unwrap();
        let with = boot_args(ip, &ram);
        assert!(
            with.contains(" init_on_free=1 ") && !with.contains("init_on_free=0"),
            "{with}"
        );
        let rest_prod = prod.strip_prefix("8250.nr_uarts=0 quiet ").unwrap();
        let rest_dbg = dbg.strip_prefix("console=ttyS0 ").unwrap();
        assert_eq!(rest_prod, rest_dbg, "only the console part may differ");
    }

    #[test]
    fn console_ring_is_bounded() {
        let mut r = Ring::new(CONSOLE_RING);
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..48 {
            r.push(&chunk); // 3 MiB in
        }
        r.push(b"\nlast line");
        assert_eq!(r.len(), CONSOLE_RING);
        assert_eq!(r.dropped, 3 * (1 << 20) + 10 - CONSOLE_RING as u64);
        assert!(r.tail(64).ends_with("\nlast line"));
        // One write larger than the ring keeps only its newest bytes.
        let mut small = Ring::new(8);
        small.push(b"0123456789abcdef");
        assert_eq!(
            (small.len(), small.tail(100).as_str(), small.dropped),
            (8, "89abcdef", 8)
        );
        assert!(Ring::new(4).is_empty());
    }

    /// Spawns `argv` with `hook` (if any) as its pre_exec and returns its output.
    #[cfg(target_os = "linux")]
    fn child_output(hook: Option<fn() -> std::io::Result<()>>, argv: &[&str]) -> std::process::Output {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(argv[0]);
        cmd.args(&argv[1..]).env("LC_ALL", "C");
        if let Some(hook) = hook {
            // SAFETY: the hooks only issue async-signal-safe syscalls (see raise_child_oom_score_adj).
            unsafe {
                cmd.pre_exec(hook);
            }
        }
        cmd.output().expect("spawn child")
    }

    /// What `cat /proc/self/oom_score_adj` reads in a child spawned with `hook`.
    #[cfg(target_os = "linux")]
    fn child_oom_score_adj(hook: Option<fn() -> std::io::Result<()>>) -> String {
        let out = child_output(hook, &["cat", "/proc/self/oom_score_adj"]);
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_children_are_raised_to_500_before_the_uid_drop() {
        let own = std::fs::read_to_string("/proc/self/oom_score_adj")
            .unwrap()
            .trim()
            .to_string();
        // Negative control: a child spawned without the hook keeps the runner's bias. On a default-bias runner (0,
        // as home-sandboxd is) the 500 after it comes from the hook and nothing else. A runner already at +500
        // (GitHub-hosted runners: actions/runner writes 500 unprivileged, so the floor stays 0) cannot tell a write
        // from inheritance here; the 501-stage proof below covers it.
        eprintln!("runner oom_score_adj={own}");
        assert_eq!(child_oom_score_adj(None), own);
        assert_eq!(child_oom_score_adj(Some(raise_child_oom_score_adj)), "500");
        // Write proof that holds on any runner with floor <= 500: a hook that stages the child at 501 (raising needs
        // no capability) and then calls raise_child_oom_score_adj execs at 500, so that function wrote it. The 501
        // stage alone reads 501, so write_own_oom_score_adj honors its argument (the stage is a real 501).
        fn stage_501() -> std::io::Result<()> {
            write_own_oom_score_adj(b"501\n")
        }
        fn stage_501_then_raise() -> std::io::Result<()> {
            stage_501()?;
            raise_child_oom_score_adj()
        }
        assert_eq!(child_oom_score_adj(Some(stage_501)), "501");
        assert_eq!(child_oom_score_adj(Some(stage_501_then_raise)), "500");
        // As root, drop_privileges does a real 0 -> 65534 uid/gid drop. The child still reads 500, which proves the
        // raise runs before setuid: moved after it, the write hits a non-dumpable, root-owned /proc/self, fails with
        // EACCES and the spawn fails. setgroups needs CAP_SETGID, so this runs only as root (Home Sandbox jobs do).
        // SAFETY: geteuid takes no arguments and never fails.
        if unsafe { libc::geteuid() } == 0 {
            fn drop_to_nobody() -> std::io::Result<()> {
                drop_privileges(65534, 65534, &[])
            }
            assert_eq!(child_oom_score_adj(Some(drop_to_nobody)), "500");
            // Same from a 501 stage, so the 500 is drop_privileges' own write even for a root runner at +500.
            fn stage_501_then_drop() -> std::io::Result<()> {
                stage_501()?;
                drop_to_nobody()
            }
            assert_eq!(child_oom_score_adj(Some(stage_501_then_drop)), "500");
            // P2-1 floor: the uid-65534 child can never lower itself below 0, which needs CAP_SYS_RESOURCE. (Its
            // inherited oom_score_adj_min is 0 under home-sandboxd, which lacks CAP_SYS_RESOURCE; here the root
            // runner holds it, so the raise also lifted the floor to 500. -1 is refused either way.) Positive
            // control: the same binary rewrites its current 500, so /proc/self is writable to it and the refusal is
            // the kernel's EACCES, not a missing binary.
            let write_own = |v: &str| {
                let script = format!("exec /usr/bin/printf '%s\\n' {v} >/proc/self/oom_score_adj");
                child_output(Some(drop_to_nobody), &["sh", "-c", &script])
            };
            let same = write_own("500");
            assert!(same.status.success(), "{same:?}");
            let below = write_own("-1");
            assert!(
                !below.status.success(),
                "uid 65534 lowered itself below 0: {below:?}"
            );
            assert!(
                String::from_utf8_lossy(&below.stderr).contains("Permission denied"),
                "{below:?}"
            );
        }
    }

    /// Call-site pin, on every platform and uid (the behavioral proof above needs root for drop_privileges): in the
    /// shipped source, drop_privileges raises the OOM bias before it changes uid. Moved after setuid, the write would
    /// fail with EACCES and no VMM would start.
    #[test]
    fn drop_privileges_raises_the_oom_bias_before_setuid_in_source() {
        const SRC: &str = include_str!("backend.rs");
        let start = SRC
            .find("\nfn drop_privileges(")
            .expect("fn drop_privileges( in backend.rs");
        let body = &SRC[start..];
        let body = &body[..body.find("\n}\n").expect("end of drop_privileges")];
        let raise = body
            .find("raise_child_oom_score_adj()?")
            .expect("drop_privileges raises the OOM bias");
        let setuid = body
            .find("libc::SYS_setuid")
            .expect("drop_privileges calls setuid");
        assert!(
            raise < setuid,
            "drop_privileges must raise the OOM bias before setuid"
        );
    }

    #[tokio::test]
    async fn drain_keeps_reading_past_the_cap() {
        let (mut w, rd) = tokio::io::duplex(4096);
        let ring = Arc::new(Mutex::new(Ring::new(1024)));
        let t = tokio::spawn(drain(rd, ring.clone()));
        for _ in 0..1000 {
            w.write_all(&[b'y'; 1000]).await.unwrap(); // 1 MB through a 4 KiB pipe: never blocks for good
        }
        w.write_all(b"END").await.unwrap();
        drop(w);
        t.await.unwrap();
        let r = ring.lock().unwrap();
        assert_eq!(r.len(), 1024);
        assert!(r.tail(3) == "END");
    }

    #[tokio::test]
    async fn fc_put_speaks_http_over_unix() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("fc.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            for answer in [
                "HTTP/1.1 204 No Content\r\n\r\n",
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 27\r\n\r\n{\"fault_message\":\"bad cid\"}",
            ] {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).await.unwrap();
                assert!(String::from_utf8_lossy(&b[..n]).starts_with("PUT /vsock HTTP/1.1\r\n"));
                s.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        fc_put(&sock, "/vsock", &json!({"guest_cid": 3})).await.unwrap();
        let e = fc_put(&sock, "/vsock", &json!({"guest_cid": 1}))
            .await
            .unwrap_err();
        assert!(e.contains("400") && e.contains("bad cid"), "{e}");
        srv.await.unwrap();
    }

    /// Phase 5f: `GET /balloon/statistics` and `PATCH /balloon` over the same client, every Firecracker field parsed
    /// (unknown ones ignored, missing ones 0), errors carry the status and fault, oversized and silent answers are
    /// bounded.
    #[tokio::test]
    async fn balloon_calls_speak_get_and_patch() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("fc.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        // Firecracker v1.18's answer (bytes for memory, plus fields the daemon does not read).
        let stats = r#"{"target_pages":0,"actual_pages":0,"target_mib":0,"actual_mib":0,"swap_in":0,"swap_out":0,"major_faults":12,"minor_faults":3456,"free_memory":325058560,"total_memory":2086666240,"available_memory":1784676352,"disk_caches":1549795328,"hugetlb_allocations":0,"hugetlb_failures":0,"oom_kill":0,"alloc_stall":2,"async_scan":0,"direct_scan":0}"#;
        let big = "x".repeat(FC_MAX_ANSWER);
        let answers = vec![
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{stats}",
                stats.len()
            ),
            "HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"actual_mib\":12}".to_string(),
            "HTTP/1.1 204 No Content\r\n\r\n".to_string(),
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 30\r\n\r\n{\"fault_message\":\"no balloon\"}"
                .to_string(),
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}", big.len()),
        ];
        let srv = tokio::spawn(async move {
            let mut seen = vec![];
            for answer in answers {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).await.unwrap();
                seen.push(String::from_utf8_lossy(&b[..n]).to_string());
                // The oversized one is cut off by the client mid-write.
                let _ = s.write_all(answer.as_bytes()).await;
            }
            // A VMM that accepts and never answers.
            let (_s, _) = l.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            seen
        });
        let st = fc_balloon_stats(&sock, SockCheck::Lstat).await.unwrap();
        assert_eq!(
            st,
            BalloonStats {
                target_mib: 0,
                actual_mib: 0,
                free_memory: 325_058_560,
                total_memory: 2_086_666_240,
                available_memory: 1_784_676_352,
                disk_caches: 1_549_795_328,
                oom_kill: 0,
                alloc_stall: 2,
            }
        );
        let partial = fc_balloon_stats(&sock, SockCheck::Lstat).await.unwrap();
        assert_eq!(
            partial,
            BalloonStats {
                actual_mib: 12,
                ..Default::default()
            },
            "missing fields default to 0"
        );
        fc_balloon_set(&sock, 983, SockCheck::Lstat).await.unwrap();
        let e = fc_balloon_set(&sock, 0, SockCheck::Lstat).await.unwrap_err();
        assert!(
            e.contains("PATCH /balloon -> 400") && e.contains("no balloon"),
            "{e}"
        );
        let e = fc_balloon_stats(&sock, SockCheck::Lstat).await.unwrap_err();
        assert!(e.contains("oversized"), "{e}");
        let t = std::time::Instant::now();
        let e = fc_request(
            &sock,
            "GET",
            "/balloon/statistics",
            None,
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert!(e.contains("no answer"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(2));
        let seen = srv.await.unwrap();
        assert!(
            seen[0].starts_with("GET /balloon/statistics HTTP/1.1\r\n"),
            "{}",
            seen[0]
        );
        assert!(!seen[0].contains("Content-Length"), "a GET sends no body");
        assert!(seen[2].starts_with("PATCH /balloon HTTP/1.1\r\n"), "{}", seen[2]);
        assert!(seen[2].ends_with("\r\n\r\n{\"amount_mib\":983}"), "{}", seen[2]);
        assert!(seen[3].ends_with("{\"amount_mib\":0}"), "{}", seen[3]);
    }

    /// A VM the real backend never launched (or whose VMM was reaped) gets no balloon call and no RSS read.
    #[tokio::test]
    async fn balloon_calls_need_a_live_vmm() {
        let b = FirecrackerBackend::new("/nonexistent/firecracker".into(), Confinement::default());
        let e = b.balloon_stats("sbx_0123456789abcdef").await.unwrap_err();
        assert_eq!(e, BalloonErr::NotLive);
        let e = b.balloon_set("sbx_0123456789abcdef", 0).await.unwrap_err();
        assert_eq!(e, BalloonErr::NotLive);
        assert_eq!(e.to_string(), "no live VMM");
        assert_eq!(b.vm_rss_mib("sbx_0123456789abcdef"), None);
        #[cfg(target_os = "linux")]
        assert!(rss_mib_of(std::process::id() as i32).is_some_and(|m| m > 0));
        assert_eq!(rss_mib_of(-1), None);
    }

    /// The API socket's file exists from bind(2) on, but only listen(2) makes it answer.
    #[tokio::test]
    async fn the_api_socket_is_ready_once_it_listens_not_once_it_exists() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("fc.sock");
        // SAFETY: a plain socket(2) whose descriptor is owned right away; sockaddr_un is valid when zeroed, and the
        // path fits it with its terminating NUL.
        let fd = unsafe {
            let fd = OwnedFd::from_raw_fd(libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
            ));
            let mut a: libc::sockaddr_un = std::mem::zeroed();
            a.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let path = sock.to_str().unwrap().as_bytes();
            assert!(path.len() < a.sun_path.len());
            for (to, from) in a.sun_path.iter_mut().zip(path) {
                *to = *from as libc::c_char;
            }
            let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            assert_eq!(
                libc::bind(fd.as_raw_fd(), (&a as *const libc::sockaddr_un).cast(), len),
                0
            );
            fd
        };
        let (tx, rx) = watch::channel(false);
        assert!(sock.exists());
        assert!(!api_sock_ready(&sock, &rx, Duration::from_millis(50)).await);
        let wait = tokio::spawn({
            let (sock, rx) = (sock.clone(), rx.clone());
            async move { api_sock_ready(&sock, &rx, Duration::from_secs(10)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!wait.is_finished());
        // SAFETY: listen(2) on a descriptor we own.
        assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 1) }, 0);
        assert!(wait.await.unwrap());
        // A VMM that exits ends the wait at once.
        tx.send(true).unwrap();
        let t = std::time::Instant::now();
        assert!(!api_sock_ready(&d.path().join("none.sock"), &rx, Duration::from_secs(10)).await);
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    /// A VMM whose confinement cannot be set up is never spawned, and the error names the path.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_launch_without_its_confinement_fails_closed() {
        let AbiProbe::Supported(abi) = confinement::detect_landlock_abi() else {
            return;
        };
        let d = tempfile::tempdir().unwrap();
        let (bin, ran) = (d.path().join("firecracker"), d.path().join("ran"));
        std::fs::write(&bin, format!("#!/bin/sh\n: >{}\n", ran.display())).unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let b = FirecrackerBackend::new(
            bin,
            Confinement {
                landlock: Landlock::Enforced { abi },
                cgroups: Cgroups::Off,
            },
        );
        let s = VmSpec {
            kernel: d.path().join("no-vmlinux"),
            run_dir: d.path().into(),
            ..spec()
        };
        let e = b.launch(&s).await.err().unwrap();
        assert!(e.contains("landlock") && e.contains("no-vmlinux"), "{e}");
        assert!(!ran.exists());
    }

    /// #554 P2-1: a Content-Length up to usize::MAX is refused as oversized, never added up (no overflow, no panic).
    #[tokio::test]
    async fn a_huge_content_length_is_refused_without_overflow() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("fc.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            for clen in [
                u64::MAX.to_string(),
                (usize::MAX - 10).to_string(),
                "65536".to_string(),
            ] {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await.unwrap();
                let _ = s
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {clen}\r\n\r\n{{}}").as_bytes())
                    .await;
            }
        });
        for _ in 0..3 {
            let e = fc_balloon_stats(&sock, SockCheck::Lstat).await.unwrap_err();
            assert!(e.contains("oversized answer"), "{e}");
        }
        srv.await.unwrap();
    }

    /// #554 M7: a balloon call never follows a symlinked `fc.sock` or run dir, never talks to a non-socket, and as root
    /// only to a socket owned by, and listened on by, the VM's own uid.
    #[tokio::test]
    async fn balloon_calls_refuse_symlinks_non_sockets_and_foreign_owners() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let other = d.path().join("neighbour");
        std::fs::create_dir(&other).unwrap();
        let real = other.join("fc.sock");
        let l = tokio::net::UnixListener::bind(&real).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        });
        let own = std::fs::metadata(&real).unwrap().uid();
        // A symlinked socket, and a socket under a symlinked run dir.
        let vm = d.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        std::os::unix::fs::symlink(&real, vm.join("fc.sock")).unwrap();
        let e = fc_balloon_set(&vm.join("fc.sock"), 0, SockCheck::Lstat)
            .await
            .unwrap_err();
        assert!(e.contains("is a symlink: refusing"), "{e}");
        let linked_dir = d.path().join("vm2");
        std::os::unix::fs::symlink(&other, &linked_dir).unwrap();
        let e = fc_balloon_set(&linked_dir.join("fc.sock"), 0, SockCheck::Lstat)
            .await
            .unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
        // A regular file where the socket should be.
        let file = vm.join("plain.sock");
        std::fs::write(&file, b"").unwrap();
        let e = fc_balloon_stats(&file, SockCheck::Lstat).await.unwrap_err();
        assert!(e.contains("not a Unix socket"), "{e}");
        // Another uid's socket.
        let e = fc_balloon_set(&real, 0, SockCheck::Owner(own.wrapping_add(1)))
            .await
            .unwrap_err();
        assert!(e.contains("not this VM's"), "{e}");
        assert!(
            check_api_sock(&vm.join("fc.sock"), SockCheck::None).is_ok(),
            "boot calls are unchecked"
        );
        // The real one, owned and listened on by the expected uid, is fine.
        fc_balloon_set(&real, 0, SockCheck::Owner(own)).await.unwrap();
        srv.await.unwrap();
        // Not root: the daemon only checks the type; root checks the VM's uid.
        let want = if unsafe { libc::geteuid() } == 0 {
            SockCheck::Owner(2_000_003)
        } else {
            SockCheck::Lstat
        };
        assert_eq!(SockCheck::for_vm(2_000_003), want);
        assert_eq!(SockCheck::for_vm(0), SockCheck::Lstat);
    }
}
