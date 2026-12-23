//! Pre-snapshot hygiene, `FITRIM` and the `FIFREEZE` quiesce of the upper file system (Phase 3).
//!
//! `PrepareSnapshot { freeze }`:
//! 1. hygiene: empties `/tmp` and `/var/tmp`, removes `/var/cache/apt/archives/*.deb` and `/var/log/journal/*`,
//!    truncates `/var/log/*.log` (writers such as dockerd keep their fds, the blocks are freed), and, when
//!    dockerd runs, `docker container prune -f` and `docker builder prune -af`, each bounded by a timeout;
//! 2. `sync()`, `FITRIM` on the upper mount (Firecracker's virtio-blk discard punches the freed blocks out of the
//!    host's sparse `upper.ext4`), `sync()`;
//! 3. with `freeze`, `FIFREEZE` on the upper mount, then `PrepareSnapshotDone { frozen: true }`.
//!
//! A frozen file system never outlives its request: it is thawed on `ThawSnapshot`, when the host's connection
//! drops (a `Drop` guard), and at the latest after `freeze_deadline` (10 s) by a watchdog thread, so a host that
//! crashes mid-snapshot can never wedge the guest. A watchdog thaw is reported (`auto_thawed: true`) and the
//! host discards its clone.

use sbx_proto::{read_msg, write_msg, Message, ProtoError, SnapshotPrep};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// `_IOWR('X', 119, int)`
const FIFREEZE: libc::c_ulong = 0xC004_5877;
/// `_IOWR('X', 120, int)`
const FITHAW: libc::c_ulong = 0xC004_5878;
/// `_IOWR('X', 121, struct fstrim_range)`
const FITRIM: libc::c_ulong = 0xC018_5879;

#[repr(C)]
struct FstrimRange {
    start: u64,
    len: u64,
    minlen: u64,
}

#[derive(Clone, Debug)]
pub struct SnapshotConfig {
    /// Mount point of the per-VM ext4 upper disk: what is trimmed and frozen.
    pub rw_mount: PathBuf,
    /// Root the hygiene paths are resolved under (`/` in a VM, a temp dir in tests).
    pub clean_root: PathBuf,
    /// Prune stopped containers and the build cache when dockerd is up.
    pub docker_prune: bool,
    /// Real `FITRIM`/`FIFREEZE`/`FITHAW` ioctls. Tests turn them off: freezing the test host's own file
    /// system would wedge it.
    pub real_ioctls: bool,
    /// Hard deadline of a freeze.
    pub freeze_deadline: Duration,
    /// Bound on each docker prune.
    pub command_timeout: Duration,
    /// One preparation at a time per agent (a second one while a freeze is held would only get `EBUSY`);
    /// shared by every clone of this config.
    busy: Arc<AtomicBool>,
}

impl SnapshotConfig {
    /// No ioctls and no docker: hygiene under `root`, a pretend freeze (tests and mock VMs).
    pub fn simulated(root: &Path) -> SnapshotConfig {
        SnapshotConfig {
            rw_mount: root.to_path_buf(),
            clean_root: root.to_path_buf(),
            docker_prune: false,
            real_ioctls: false,
            ..SnapshotConfig::default()
        }
    }
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        SnapshotConfig {
            rw_mount: PathBuf::from("/mnt/rw"),
            clean_root: PathBuf::from("/"),
            docker_prune: true,
            real_ioctls: true,
            freeze_deadline: Duration::from_secs(10),
            command_timeout: Duration::from_secs(120),
            busy: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct BusyGuard(Arc<AtomicBool>);
impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn ioctl_ptr<T>(f: &File, req: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // SAFETY: `req` is one of the FI* requests above and `arg` points to the struct it expects (or is null for
    // FIFREEZE/FITHAW, whose argument the kernel ignores).
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), req as _, arg) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn sync_all() {
    // SAFETY: no arguments.
    unsafe { libc::sync() };
}

/// Used bytes of the file system holding `p` (`(f_blocks - f_bfree) * f_frsize`).
pub fn used_bytes(p: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: statvfs fills a zeroed struct from a valid C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fr = if st.f_frsize > 0 { st.f_frsize } else { st.f_bsize };
    Ok(st.f_blocks.saturating_sub(st.f_bfree).saturating_mul(fr))
}

/// Remove every entry inside `dir` (never `dir` itself; symlinks are removed, never followed).
fn empty_dir(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0;
    for e in rd.flatten() {
        let p = e.path();
        let r = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
            Ok(_) => std::fs::remove_file(&p),
            Err(e) => Err(e),
        };
        if r.is_ok() {
            n += 1;
        }
    }
    n
}

/// Entries of `dir` whose name ends in `suffix` and that are regular files (not followed through symlinks).
fn files_with_suffix(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(suffix))
                .map(|e| e.path())
                .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
                .collect()
        })
        .unwrap_or_default()
}

/// Run `argv` in its own process group, killing the group after `t`. `Ok(true)` on exit 0.
pub fn run_bounded(argv: &[&str], t: Duration) -> io::Result<bool> {
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .env("PATH", crate::BASE_PATH)
        .env("HOME", "/root")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // P2-B; SAFETY: the hook is async-signal-safe (see `reset_oom_score_adj`).
    unsafe { cmd.pre_exec(crate::reset_oom_score_adj) };
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + t;
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st.success());
        }
        if Instant::now() >= deadline {
            // SAFETY: kill(2) on our own child's process group.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{} timed out", argv.join(" ")),
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// The hygiene pass. Returns how many entries it touched (for logs and tests).
pub fn hygiene(cfg: &SnapshotConfig) -> usize {
    let r = &cfg.clean_root;
    let mut n =
        empty_dir(&r.join("tmp")) + empty_dir(&r.join("var/tmp")) + empty_dir(&r.join("var/log/journal"));
    for p in files_with_suffix(&r.join("var/cache/apt/archives"), ".deb") {
        if std::fs::remove_file(&p).is_ok() {
            n += 1;
        }
    }
    // Truncate, never unlink: dockerd and friends keep writing to their open fds, and an unlinked file would
    // keep its blocks until they close it.
    for p in files_with_suffix(&r.join("var/log"), ".log") {
        if std::fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .and_then(|f| f.set_len(0))
            .is_ok()
        {
            n += 1;
        }
    }
    if cfg.docker_prune && r.join("var/run/docker.sock").exists() {
        for argv in [
            &["docker", "container", "prune", "-f"][..],
            &["docker", "builder", "prune", "-af"][..],
        ] {
            match run_bounded(argv, cfg.command_timeout) {
                Ok(true) => n += 1,
                Ok(false) => eprintln!("sbx-guest-agent: `{}` failed", argv.join(" ")),
                Err(e) => eprintln!("sbx-guest-agent: `{}`: {e}", argv.join(" ")),
            }
        }
    }
    n
}

/// `FITRIM` the whole file system at `mount`; the bytes the kernel reports trimmed. A device without discard
/// support reports 0.
pub fn trim(mount: &Path) -> io::Result<u64> {
    let f = File::open(mount)?;
    let mut r = FstrimRange {
        start: 0,
        len: u64::MAX,
        minlen: 0,
    };
    match ioctl_ptr(&f, FITRIM, &mut r) {
        Ok(()) => Ok(r.len),
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => Ok(0),
        Err(e) => Err(e),
    }
}

/// A frozen file system. Thawed exactly once: by the host, by the watchdog, or on drop.
pub struct Freeze {
    file: Option<File>,
    /// `(still_frozen, thawed_by_watchdog)`
    state: Mutex<(bool, bool)>,
}

impl Freeze {
    /// Freeze `mount` (`real == false`: pretend, for tests).
    pub fn new(mount: &Path, real: bool) -> io::Result<Freeze> {
        let file = if real {
            let f = File::open(mount)?;
            ioctl_ptr(&f, FIFREEZE, std::ptr::null_mut::<libc::c_int>())?;
            Some(f)
        } else {
            None
        };
        Ok(Freeze {
            file,
            state: Mutex::new((true, false)),
        })
    }

    fn thaw_inner(&self, by_watchdog: bool) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !st.0 {
            return;
        }
        if let Some(f) = &self.file {
            if let Err(e) = ioctl_ptr(f, FITHAW, std::ptr::null_mut::<libc::c_int>()) {
                eprintln!("sbx-guest-agent: FITHAW: {e}");
            }
        }
        *st = (false, by_watchdog);
    }

    /// Thaw on the host's request; true when the watchdog had already thawed it.
    pub fn thaw_by_host(&self) -> bool {
        self.thaw_inner(false);
        self.state.lock().unwrap_or_else(|p| p.into_inner()).1
    }

    pub fn is_frozen(&self) -> bool {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).0
    }
}

impl Drop for Freeze {
    fn drop(&mut self) {
        self.thaw_inner(false);
    }
}

/// The shutdown's last resort: `FIFREEZE` with nobody left to thaw it (the reboot follows). It flushes the file system
/// and blocks every later write. Never `sync()` after it.
pub(crate) fn freeze_for_good(mount: &Path) -> io::Result<()> {
    ioctl_ptr(&File::open(mount)?, FIFREEZE, std::ptr::null_mut::<libc::c_int>())
}

/// What [`thaw_inherited`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum InheritedFreeze {
    /// The upper was frozen (an earlier agent died inside a freeze window) and is thawed now.
    Thawed,
    /// Not frozen (`EINVAL`), or no upper mounted there (`ENOENT`): nothing to do.
    NotFrozen,
}

/// P2-3: `FIFREEZE` belongs to the superblock and outlives the agent that issued it (its watchdog thread dies with
/// it). An agent that starts while the upper is still frozen thaws it before serving anything, so a crash, OOM kill
/// or abort inside the freeze window can never leave writes hanging.
pub fn thaw_inherited(mount: &Path) -> io::Result<InheritedFreeze> {
    thaw_inherited_with(mount, |f| {
        ioctl_ptr(f, FITHAW, std::ptr::null_mut::<libc::c_int>())
    })
}

fn thaw_inherited_with(
    mount: &Path,
    thaw: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<InheritedFreeze> {
    let f = match File::open(mount) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(InheritedFreeze::NotFrozen),
        Err(e) => return Err(e),
    };
    match thaw(&f) {
        Ok(()) => Ok(InheritedFreeze::Thawed),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOENT)) => {
            Ok(InheritedFreeze::NotFrozen)
        }
        Err(e) => Err(e),
    }
}

fn send(w: &crate::Shared, m: &Message) -> Result<(), ProtoError> {
    let mut g = w.lock().unwrap_or_else(|p| p.into_inner());
    write_msg(&mut *g, m)
}

/// Serve `PrepareSnapshot { freeze }` on its connection (and, when frozen, the `ThawSnapshot` that follows).
pub fn prepare(
    freeze: bool,
    mut reader: UnixStream,
    w: &crate::Shared,
    cfg: &SnapshotConfig,
    shutting_down: &AtomicBool,
) -> Result<(), ProtoError> {
    if cfg.busy.swap(true, Ordering::SeqCst) {
        return send(
            w,
            &Message::Error {
                code: "busy".into(),
                message: "another snapshot preparation is in progress".into(),
            },
        );
    }
    let busy = BusyGuard(cfg.busy.clone());
    sync_all();
    let before = used_bytes(&cfg.rw_mount).unwrap_or(0);
    hygiene(cfg);
    sync_all();
    let after = used_bytes(&cfg.rw_mount).unwrap_or(before);
    let trimmed = if cfg.real_ioctls {
        match trim(&cfg.rw_mount) {
            Ok(n) => n,
            Err(e) => {
                return send(
                    w,
                    &Message::Error {
                        code: "trim_failed".into(),
                        message: format!("FITRIM {}: {e}", cfg.rw_mount.display()),
                    },
                )
            }
        }
    } else {
        0
    };
    sync_all();
    let mut prep = SnapshotPrep {
        cleaned_bytes: before.saturating_sub(after),
        trimmed_bytes: trimmed,
        frozen: false,
    };
    if !freeze {
        return send(w, &Message::PrepareSnapshotDone(prep));
    }
    // The guest began to go down during the hygiene pass: a freeze now would only hold its shutdown up.
    if shutting_down.load(Ordering::SeqCst) {
        crate::refuse_shutting_down(w);
        return Ok(());
    }
    let fz = match Freeze::new(&cfg.rw_mount, cfg.real_ioctls) {
        Ok(f) => Arc::new(f),
        Err(e) => {
            return send(
                w,
                &Message::Error {
                    code: "freeze_failed".into(),
                    message: format!("FIFREEZE {}: {e}", cfg.rw_mount.display()),
                },
            )
        }
    };
    // The watchdog thaws at the deadline unless the request ends first (its channel then disconnects).
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let wd = {
        let fz = fz.clone();
        let deadline = cfg.freeze_deadline;
        crate::spawn_thread("freeze-deadline", move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = stop_rx.recv_timeout(deadline) {
                eprintln!(
                    "sbx-guest-agent: freeze deadline ({} ms) passed: thawing",
                    deadline.as_millis()
                );
                fz.thaw_inner(true);
            }
        })
    };
    // No deadline thread: never hold a freeze unguarded.
    let Some(wd) = wd else {
        fz.thaw_by_host();
        drop(busy);
        return send(
            w,
            &Message::Error {
                code: "freeze_failed".into(),
                message: "the guest agent cannot start its freeze-deadline thread".into(),
            },
        );
    };
    prep.frozen = true;
    // Whatever comes next (ThawSnapshot, anything else, the host gone), thaw at once, then finish the request
    // (watchdog joined, busy cleared) before answering: a host may start the next preparation right after.
    let msg = send(w, &Message::PrepareSnapshotDone(prep)).and_then(|_| read_msg(&mut reader));
    let auto_thawed = fz.thaw_by_host();
    drop(stop_tx);
    let _ = wd.join();
    drop(busy);
    match msg {
        Ok(Message::ThawSnapshot) => send(w, &Message::ThawSnapshotDone { auto_thawed }),
        Ok(other) => send(
            w,
            &Message::Error {
                code: "bad_request".into(),
                message: format!("expected ThawSnapshot, got {other:?}"),
            },
        ),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hygiene_cleans_only_the_listed_paths() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        for p in [
            "tmp/a/b",
            "var/tmp/x",
            "var/log/journal/abc",
            "var/cache/apt/archives/partial",
            "keep",
        ] {
            std::fs::create_dir_all(r.join(p)).unwrap();
        }
        std::fs::write(r.join("tmp/a/b/f"), vec![1u8; 10_000]).unwrap();
        std::fs::write(r.join("tmp/top"), b"x").unwrap();
        std::os::unix::fs::symlink(r.join("keep"), r.join("tmp/link")).unwrap();
        std::fs::write(r.join("keep/precious"), b"p").unwrap();
        std::fs::write(r.join("var/log/journal/abc/system.journal"), b"j").unwrap();
        std::fs::write(r.join("var/cache/apt/archives/pkg.deb"), b"deb").unwrap();
        std::fs::write(r.join("var/cache/apt/archives/lock"), b"").unwrap();
        std::fs::write(r.join("var/log/dockerd.log"), vec![2u8; 5000]).unwrap();
        std::fs::write(r.join("var/log/other.txt"), b"keep").unwrap();
        let cfg = SnapshotConfig::simulated(r);
        assert!(hygiene(&cfg) >= 6);
        assert_eq!(std::fs::read_dir(r.join("tmp")).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(r.join("var/tmp")).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(r.join("var/log/journal")).unwrap().count(), 0);
        assert!(!r.join("var/cache/apt/archives/pkg.deb").exists());
        assert!(r.join("var/cache/apt/archives/lock").exists());
        assert!(r.join("var/cache/apt/archives/partial").is_dir());
        assert_eq!(std::fs::metadata(r.join("var/log/dockerd.log")).unwrap().len(), 0);
        assert_eq!(std::fs::read(r.join("var/log/other.txt")).unwrap(), b"keep");
        // The symlink in /tmp was removed, its target was not followed.
        assert_eq!(std::fs::read(r.join("keep/precious")).unwrap(), b"p");
        assert!(r.join("tmp").is_dir());
    }

    /// P2-B: hygiene commands do not inherit the agent's `oom_score_adj` either (the shell reads its own value).
    #[test]
    fn bounded_commands_reset_oom_score_adj_to_zero() {
        let parent = crate::testutil::raise_own_oom_score_adj();
        let check = |want: &str| format!("read v </proc/self/oom_score_adj; [ \"$v\" = {want} ]");
        assert!(run_bounded(&["sh", "-c", &check("0")], Duration::from_secs(5)).unwrap());
        // Control: the same shell without the hook sees the parent's value.
        let st = Command::new("sh")
            .args(["-c", &check(&parent.to_string())])
            .status()
            .unwrap();
        assert!(st.success(), "a plain child inherits {parent}");
    }

    #[test]
    fn bounded_commands_are_killed() {
        let t = Instant::now();
        let e = run_bounded(&["sh", "-c", "sleep 30"], Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(run_bounded(&["true"], Duration::from_secs(5)).unwrap());
        assert!(!run_bounded(&["false"], Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn startup_thaws_an_inherited_freeze_and_ignores_the_rest() {
        let d = tempfile::tempdir().unwrap();
        // Frozen by an agent that died: FITHAW succeeds, and that is reported.
        assert_eq!(
            thaw_inherited_with(d.path(), |_| Ok(())).unwrap(),
            InheritedFreeze::Thawed
        );
        // Not frozen: the kernel answers EINVAL.
        assert_eq!(
            thaw_inherited_with(d.path(), |_| Err(io::Error::from_raw_os_error(libc::EINVAL))).unwrap(),
            InheritedFreeze::NotFrozen
        );
        // No upper mounted there at all.
        let mut called = false;
        assert_eq!(
            thaw_inherited_with(&d.path().join("absent"), |_| {
                called = true;
                Ok(())
            })
            .unwrap(),
            InheritedFreeze::NotFrozen
        );
        assert!(!called);
        // Anything else is an error the caller logs (it never stops the agent).
        assert!(thaw_inherited_with(d.path(), |_| Err(io::Error::from_raw_os_error(libc::EPERM))).is_err());
        // The real ioctl on a file system that is not frozen is harmless: EINVAL, or EPERM without CAP_SYS_ADMIN,
        // or ENOTTY where the file system has no freeze support.
        match thaw_inherited(d.path()) {
            Ok(InheritedFreeze::NotFrozen) => {}
            Ok(InheritedFreeze::Thawed) => panic!("thawed a file system nobody froze"),
            Err(e) => assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM) | Some(libc::ENOTTY) | Some(libc::EOPNOTSUPP)
                ),
                "{e}"
            ),
        }
    }

    #[test]
    fn freeze_thaws_once_whoever_asks() {
        let d = tempfile::tempdir().unwrap();
        let f = Freeze::new(d.path(), false).unwrap();
        assert!(f.is_frozen());
        f.thaw_inner(true);
        assert!(!f.is_frozen());
        assert!(f.thaw_by_host(), "the watchdog thawed first");
        let g = Freeze::new(d.path(), false).unwrap();
        assert!(!g.thaw_by_host());
    }
}
