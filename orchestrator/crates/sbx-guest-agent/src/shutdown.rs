//! Clean, quiesced power-off: what [`crate::serve_conn`] runs on `Shutdown`.
//!
//! 1. every userspace process but the agent and its ancestors gets `SIGTERM` (at most [`TERM_DRAIN`]), then `SIGKILL`
//!    (at most [`KILL_DRAIN`]), so nothing writes to the upper any more;
//! 2. every `binfmt_misc` handler is removed. One registered with the `F` flag (`tonistiigi/binfmt --install`) keeps its
//!    interpreter open in the kernel, and with it the deleted overlay of the container that registered it. Ending the
//!    processes does not release that, and on an upper with ext4's `orphan_file` those deleted inodes make the
//!    read-only remount record a file system error;
//! 3. `sync()`, the Docker binds of the upper unmounted, `/` and the upper remounted read-only. OverlayFS keeps a
//!    private mount of the upper, so that remount may be refused (`EBUSY`): then sysrq `u` remounts every block-backed
//!    file system read-only at the superblock (at most [`RO_WAIT`]);
//! 4. a read-only upper is synced once more; one that is still writable is frozen instead (`FIFREEZE`);
//! 5. `RB_AUTOBOOT`, which ends the VMM.
//!
//! At most about 4.5 s of waiting, inside home-sandboxd's 10 s graceful-stop window. Two rules hold throughout:
//! * PID 1 (`tini`) and the agent's ancestors are never signalled. `tini` exits when its direct child (`sbx-init`)
//!   does, and PID 1 exiting panics the kernel before the upper is clean. When the ancestor chain cannot be followed
//!   to PID 1, nothing is signalled at all;
//! * `sync()` is never called on a frozen file system (it can block forever): a freeze a snapshot left is thawed
//!   first, and nothing syncs after our own `FIFREEZE`.

use crate::snapshot;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// How long processes have to end on `SIGTERM`, and how often that is checked.
const TERM_DRAIN: Duration = Duration::from_millis(1500);
const TERM_POLL: Duration = Duration::from_millis(25);
/// The same for `SIGKILL`.
const KILL_DRAIN: Duration = Duration::from_millis(1000);
const KILL_POLL: Duration = Duration::from_millis(20);
/// How long sysrq `u` (it runs on a kernel workqueue) has to turn the upper read-only.
const RO_WAIT: Duration = Duration::from_millis(2000);
const RO_POLL: Duration = Duration::from_millis(20);

/// `PF_KTHREAD` (`include/linux/sched.h`).
const PF_KTHREAD: u32 = 0x0020_0000;
/// `SYSRQ_ENABLE_REMOUNT`: the `kernel.sysrq` bit of sysrq `u`.
const SYSRQ_REMOUNT: u32 = 0x20;
/// Most parents followed from the agent up to PID 1.
const MAX_ANCESTORS: usize = 64;
/// Bind mounts of the upper made by `sbx-init`.
const UPPER_BINDS: [&str; 2] = ["/var/lib/docker", "/var/lib/containerd"];
/// `-1` written here removes every `binfmt_misc` handler. `sbx-init` mounts it; a kernel without it has no such file.
const BINFMT_STATUS: &str = "/proc/sys/fs/binfmt_misc/status";

/// What the shutdown reads from one `/proc/<pid>/stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcStat {
    pub pid: i32,
    pub state: char,
    pub ppid: i32,
    pub flags: u32,
    pub threads: u32,
}

impl ProcStat {
    fn is_kernel_thread(&self) -> bool {
        self.flags & PF_KTHREAD != 0
    }

    /// A zombie runs nothing any more, unless only its main thread ended and others still run.
    fn is_dead(&self) -> bool {
        matches!(self.state, 'Z' | 'X') && self.threads <= 1
    }
}

/// Parse `/proc/<pid>/stat`. The command name is in parentheses and may itself hold spaces, parentheses and newlines,
/// so the fields are counted from the last `)`.
pub(crate) fn parse_proc_stat(s: &str) -> Option<ProcStat> {
    let (head, rest) = s.rsplit_once(')')?;
    let pid = head.split_once('(')?.0.trim().parse().ok()?;
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    Some(ProcStat {
        pid,
        state: f.first()?.chars().next()?,
        ppid: f.get(1)?.parse().ok()?,
        flags: f.get(6)?.parse().ok()?,
        threads: f.get(17)?.parse().ok()?,
    })
}

/// `me` and its ancestors up to and including PID 1. `None` when the chain does not get there (a parent missing from
/// `procs`, a cycle, too deep): the caller then cannot tell what is safe to signal.
pub(crate) fn protected_pids(me: i32, procs: &[ProcStat]) -> Option<HashSet<i32>> {
    let parent: HashMap<i32, i32> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut chain = HashSet::from([me]);
    let mut pid = me;
    while pid != 1 {
        pid = *parent.get(&pid)?;
        if chain.len() >= MAX_ANCESTORS || !chain.insert(pid) {
            return None;
        }
    }
    Some(chain)
}

/// The processes the shutdown has to end: userspace, still running, and not protected.
fn victims(procs: &[ProcStat], protected: &HashSet<i32>) -> Vec<i32> {
    procs
        .iter()
        .filter(|p| p.pid > 1 && !protected.contains(&p.pid) && !p.is_kernel_thread() && !p.is_dead())
        .map(|p| p.pid)
        .collect()
}

/// Whether `target` is mounted read-only, from `/proc/mounts` text (`None`: not mounted). The last mount there wins.
pub(crate) fn is_mount_ro(mounts: &str, target: &str) -> Option<bool> {
    mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_ascii_whitespace();
            let (at, opts) = (f.nth(1)?, f.nth(1)?);
            (at == target).then(|| opts.split(',').any(|o| o == "ro"))
        })
        .next_back()
}

/// The `kernel.sysrq` value that allows sysrq `u` as well, when `cur` does not (`1` allows everything).
pub(crate) fn sysrq_allowing_remount(cur: u32) -> Option<u32> {
    (cur != 1 && cur & SYSRQ_REMOUNT == 0).then_some(cur | SYSRQ_REMOUNT)
}

/// What the shutdown does to the machine; tests replace it.
pub(crate) trait Machine {
    fn self_pid(&self) -> i32;
    fn processes(&self) -> Vec<ProcStat>;
    fn kill(&self, pid: i32, signal: i32);
    fn now(&self) -> Duration;
    fn sleep(&self, d: Duration);
    fn thaw(&self);
    /// Remove every `binfmt_misc` handler, best effort.
    fn clear_binfmt(&self);
    fn sync(&self);
    fn unmount(&self, target: &str);
    /// Remount `/`, then the upper, read-only; both best effort.
    fn remount_ro(&self);
    fn upper_is_ro(&self) -> bool;
    /// Ask for sysrq `u`. `false`: the kernel did not take it, so there is nothing to wait for.
    fn emergency_remount(&self) -> bool;
    fn freeze(&self) -> io::Result<()>;
    fn reboot(&self);
}

/// Signal every victim (once with `SIGTERM`, again on every look with `SIGKILL`, so one forked meanwhile goes too)
/// until none is left or `limit` passed. Returns how many are left.
fn drain(m: &dyn Machine, protected: &HashSet<i32>, signal: i32, limit: Duration, poll: Duration) -> usize {
    let start = m.now();
    let mut signalled = HashSet::new();
    loop {
        let left = victims(&m.processes(), protected);
        if left.is_empty() {
            return 0;
        }
        for &pid in &left {
            if signalled.insert(pid) || signal == libc::SIGKILL {
                m.kill(pid, signal);
            }
        }
        if m.now().saturating_sub(start) >= limit {
            return left.len();
        }
        m.sleep(poll);
    }
}

fn end_processes(m: &dyn Machine) {
    let Some(protected) = protected_pids(m.self_pid(), &m.processes()) else {
        eprintln!("sbx-guest-agent: shutdown: no parent chain up to PID 1: no process is signalled");
        return;
    };
    if drain(m, &protected, libc::SIGTERM, TERM_DRAIN, TERM_POLL) == 0 {
        return;
    }
    let left = drain(m, &protected, libc::SIGKILL, KILL_DRAIN, KILL_POLL);
    if left > 0 {
        eprintln!("sbx-guest-agent: shutdown: {left} processes survived SIGKILL");
    }
}

/// Make the upper clean on disk: read-only at its superblock, or at least flushed and frozen.
fn quiesce(m: &dyn Machine) {
    m.thaw();
    // After the processes, so none registers another; before the first sync, which then writes out what this frees.
    m.clear_binfmt();
    m.sync();
    for t in UPPER_BINDS {
        m.unmount(t);
    }
    m.remount_ro();
    if !m.upper_is_ro() && m.emergency_remount() {
        let start = m.now();
        while !m.upper_is_ro() && m.now().saturating_sub(start) < RO_WAIT {
            m.sleep(RO_POLL);
        }
    }
    if m.upper_is_ro() {
        // More than a flush: `/proc/mounts` says `ro` before ext4 has written its clean superblock, and the remount
        // holds the superblock's `s_umount` until it has. `sync()` takes that lock, so it returns only after.
        m.sync();
    } else {
        eprintln!("sbx-guest-agent: shutdown: the upper is still writable: freezing it");
        if let Err(e) = m.freeze() {
            eprintln!("sbx-guest-agent: shutdown: FIFREEZE: {e}");
        }
    }
}

/// The whole shutdown. Returns only if the reboot failed.
pub(crate) fn run(m: &dyn Machine) {
    // A write blocked by a snapshot's freeze cannot be killed: thaw before the processes are ended.
    m.thaw();
    end_processes(m);
    quiesce(m);
    m.reboot();
}

/// The guest itself.
pub(crate) struct Guest {
    /// Mount point of the upper disk (`/mnt/rw`).
    pub upper: PathBuf,
    pub started: Instant,
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).unwrap_or_default()
}

/// Remove every `binfmt_misc` handler through its `status` file at `path`. Not mounted: nothing to do. Any other failure
/// is only logged.
fn clear_binfmt_at(path: &Path) {
    // Never created: without the mount there is no such file.
    let cleared = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| f.write_all(b"-1"));
    match cleared {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            eprintln!("sbx-guest-agent: shutdown: binfmt_misc clear: {e}")
        }
        _ => {}
    }
}

fn remount_one_ro(target: &str) {
    let t = cstr(target);
    // SAFETY: mount(2) with a valid target; source, type and data are unused for a remount and may be null.
    unsafe {
        libc::mount(
            std::ptr::null(),
            t.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
}

impl Machine for Guest {
    fn self_pid(&self) -> i32 {
        std::process::id() as i32
    }

    fn processes(&self) -> Vec<ProcStat> {
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        rd.flatten()
            .filter(|e| e.file_name().as_encoded_bytes().iter().all(u8::is_ascii_digit))
            // Gone since the listing, or unreadable: nothing to signal. A name need not be UTF-8.
            .filter_map(|e| std::fs::read(e.path().join("stat")).ok())
            .filter_map(|b| parse_proc_stat(&String::from_utf8_lossy(&b)))
            .collect()
    }

    fn kill(&self, pid: i32, signal: i32) {
        // SAFETY: kill(2) on one positive pid; ESRCH and EPERM are fine.
        unsafe { libc::kill(pid, signal) };
    }

    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    fn sleep(&self, d: Duration) {
        thread::sleep(d);
    }

    fn thaw(&self) {
        match snapshot::thaw_inherited(&self.upper) {
            Ok(snapshot::InheritedFreeze::Thawed) => {
                eprintln!("sbx-guest-agent: shutdown: thawed a frozen upper")
            }
            Ok(snapshot::InheritedFreeze::NotFrozen) => {}
            Err(e) => eprintln!("sbx-guest-agent: shutdown: FITHAW: {e}"),
        }
    }

    fn clear_binfmt(&self) {
        clear_binfmt_at(Path::new(BINFMT_STATUS));
    }

    fn sync(&self) {
        // SAFETY: no arguments.
        unsafe { libc::sync() };
    }

    fn unmount(&self, target: &str) {
        let t = cstr(target);
        // SAFETY: umount2(2) with a valid path.
        unsafe { libc::umount2(t.as_ptr(), 0) };
    }

    fn remount_ro(&self) {
        remount_one_ro("/");
        remount_one_ro(&self.upper.to_string_lossy());
    }

    fn upper_is_ro(&self) -> bool {
        std::fs::read("/proc/mounts").is_ok_and(|b| {
            is_mount_ro(&String::from_utf8_lossy(&b), &self.upper.to_string_lossy()) == Some(true)
        })
    }

    fn emergency_remount(&self) -> bool {
        const MASK: &str = "/proc/sys/kernel/sysrq";
        let cur = std::fs::read_to_string(MASK)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        if let Some(v) = cur.and_then(sysrq_allowing_remount) {
            let _ = std::fs::write(MASK, v.to_string());
        }
        let asked = std::fs::write("/proc/sysrq-trigger", "u");
        if let Err(e) = &asked {
            eprintln!("sbx-guest-agent: shutdown: sysrq u: {e}");
        }
        asked.is_ok()
    }

    fn freeze(&self) -> io::Result<()> {
        snapshot::freeze_for_good(&self.upper)
    }

    fn reboot(&self) {
        eprintln!(
            "sbx-guest-agent: shutdown: upper {} after {} ms, rebooting",
            if self.upper_is_ro() {
                "read-only"
            } else {
                "not read-only"
            },
            self.started.elapsed().as_millis()
        );
        // SAFETY: plain syscall without pointers.
        unsafe { libc::reboot(libc::RB_AUTOBOOT) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn stat(pid: i32, comm: &str, state: char, ppid: i32, flags: u32) -> String {
        format!("{pid} ({comm}) {state} {ppid} 1 1 0 -1 {flags} 10 0 0 0 1 2 0 0 20 0 3 0 99 1000 5 18446744073709551615")
    }

    fn proc(pid: i32, ppid: i32) -> ProcStat {
        ProcStat {
            pid,
            state: 'S',
            ppid,
            flags: 0x40_0100,
            threads: 1,
        }
    }

    #[test]
    fn stat_is_parsed_from_the_last_parenthesis() {
        for comm in [
            "tini",
            "foo ) bar",
            "a (b) S 7",
            ") S 1 (",
            "new\nline",
            "",
            "\u{fffd}",
        ] {
            let p = parse_proc_stat(&stat(42, comm, 'R', 7, 0x40_0140)).unwrap();
            assert_eq!(
                (p.pid, p.state, p.ppid, p.flags, p.threads),
                (42, 'R', 7, 0x40_0140, 3),
                "{comm:?}"
            );
        }
        for bad in [
            "",
            "42",
            "42 (x",
            "42 (x)",
            "42 (x) S",
            "x (y) S 1 1 1 0 -1 0",
            "42 (x) S 1 1 1 0 -1",
        ] {
            assert_eq!(parse_proc_stat(bad), None, "{bad:?}");
        }
        // This very process, as the kernel writes it.
        let me = std::fs::read_to_string("/proc/self/stat").unwrap();
        let p = parse_proc_stat(&me).unwrap();
        assert_eq!(p.pid, std::process::id() as i32);
        // SAFETY: no preconditions.
        assert_eq!(p.ppid, unsafe { libc::getppid() });
        assert!(!p.is_kernel_thread() && !p.is_dead() && p.threads >= 1);
    }

    #[test]
    fn kernel_threads_zombies_and_the_protected_are_no_victims() {
        let mut kthread = proc(2, 0);
        kthread.flags = PF_KTHREAD | 0x8040;
        let mut zombie = proc(50, 1);
        zombie.state = 'Z';
        // Its main thread ended, the others still run (and write).
        let mut headless = proc(51, 1);
        (headless.state, headless.threads) = ('Z', 4);
        let procs = [
            proc(1, 0),
            kthread,
            proc(10, 1),
            proc(11, 10),
            zombie,
            headless,
            proc(60, 11),
        ];
        let protected = protected_pids(11, &procs).unwrap();
        assert_eq!(protected, HashSet::from([11, 10, 1]));
        assert_eq!(victims(&procs, &protected), [51, 60]);
    }

    #[test]
    fn the_ancestor_walk_is_bounded_and_fails_closed() {
        assert_eq!(protected_pids(1, &[proc(1, 0)]), Some(HashSet::from([1])));
        // A cycle, a missing parent, a chain that ends outside this PID namespace, and one that is too deep.
        assert_eq!(protected_pids(5, &[proc(5, 6), proc(6, 5)]), None);
        assert_eq!(protected_pids(5, &[proc(5, 6)]), None);
        assert_eq!(protected_pids(5, &[proc(5, 0)]), None);
        let deep: Vec<ProcStat> = (2..=200).map(|p| proc(p, p - 1)).collect();
        assert_eq!(protected_pids(200, &deep), None);
        assert_eq!(protected_pids(40, &deep).unwrap().len(), 40);
    }

    #[test]
    fn read_only_is_the_upper_mounts_own_option() {
        let m = |opts: &str| {
            format!(
                "overlay / overlay ro,relatime,lowerdir=/mnt/lower 0 0\n/dev/vdb /mnt/rw ext4 {opts} 0 0\n\
                 /dev/vdb /mnt/rw2 ext4 ro 0 0\n"
            )
        };
        assert_eq!(is_mount_ro(&m("rw,noatime"), "/mnt/rw"), Some(false));
        assert_eq!(is_mount_ro(&m("ro,noatime"), "/mnt/rw"), Some(true));
        assert_eq!(is_mount_ro(&m("rw,errors=remount-ro"), "/mnt/rw"), Some(false));
        assert_eq!(is_mount_ro("", "/mnt/rw"), None);
        assert_eq!(is_mount_ro("garbage\n/dev/vdb /mnt/rw\n", "/mnt/rw"), None);
        // Mounted over: the last one is what the path shows.
        let twice = m("ro,noatime") + "tmpfs /mnt/rw tmpfs rw 0 0\n";
        assert_eq!(is_mount_ro(&twice, "/mnt/rw"), Some(false));
    }

    #[test]
    fn sysrq_is_only_widened_when_remount_is_off() {
        assert_eq!(sysrq_allowing_remount(176), None);
        assert_eq!(sysrq_allowing_remount(1), None);
        assert_eq!(sysrq_allowing_remount(0), Some(0x20));
        assert_eq!(sysrq_allowing_remount(0x90), Some(0xb0));
    }

    /// How a fake process takes signals.
    #[derive(Clone, Copy, PartialEq)]
    enum Takes {
        Term,
        KillOnly,
        Nothing,
    }

    /// A guest with a clock of its own that logs what is done to it.
    struct Fake {
        procs: RefCell<Vec<(ProcStat, Takes)>>,
        clock: Cell<Duration>,
        log: RefCell<Vec<String>>,
        /// `remount_ro` works; else sysrq `u` does this long after it is asked for (`None`: never).
        direct_ro: bool,
        sysrq_after: Option<Duration>,
        /// `/proc/sysrq-trigger` cannot be written.
        sysrq_refused: bool,
        ro_at: Cell<Option<Duration>>,
        /// Forked once by the first process killed.
        forks: Cell<Option<ProcStat>>,
    }

    impl Fake {
        fn new(extra: &[(ProcStat, Takes)]) -> Fake {
            // tini, sbx-init, its supervise subshell, the agent (13), and a kernel thread.
            let mut kthread = proc(2, 0);
            kthread.flags = PF_KTHREAD;
            let mut procs: Vec<_> = [proc(1, 0), kthread, proc(11, 1), proc(12, 11), proc(13, 12)]
                .map(|p| (p, Takes::Term))
                .to_vec();
            procs.extend_from_slice(extra);
            Fake {
                procs: RefCell::new(procs),
                clock: Cell::default(),
                log: RefCell::default(),
                direct_ro: false,
                sysrq_after: Some(Duration::from_millis(60)),
                sysrq_refused: false,
                ro_at: Cell::new(None),
                forks: Cell::new(None),
            }
        }
        fn note(&self, s: impl Into<String>) {
            self.log.borrow_mut().push(s.into());
        }
        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }
    }

    impl Machine for Fake {
        fn self_pid(&self) -> i32 {
            13
        }
        fn processes(&self) -> Vec<ProcStat> {
            self.procs.borrow().iter().map(|p| p.0).collect()
        }
        fn kill(&self, pid: i32, signal: i32) {
            assert!(![1, 2, 11, 12, 13].contains(&pid), "signalled {pid}");
            self.note(format!("kill {pid} {signal}"));
            let takes = |t: Takes| match signal {
                libc::SIGKILL => t != Takes::Nothing,
                _ => t == Takes::Term,
            };
            self.procs
                .borrow_mut()
                .retain(|(p, t)| p.pid != pid || !takes(*t));
            if let Some(p) = self.forks.take() {
                self.procs.borrow_mut().push((p, Takes::Term));
            }
        }
        fn now(&self) -> Duration {
            self.clock.get()
        }
        fn sleep(&self, d: Duration) {
            self.clock.set(self.clock.get() + d);
        }
        fn thaw(&self) {
            self.note("thaw");
        }
        fn clear_binfmt(&self) {
            self.note("clear-binfmt");
        }
        fn sync(&self) {
            self.note("sync");
        }
        fn unmount(&self, target: &str) {
            self.note(format!("umount {target}"));
        }
        fn remount_ro(&self) {
            self.note("remount-ro");
            if self.direct_ro {
                self.ro_at.set(Some(self.now()));
            }
        }
        fn upper_is_ro(&self) -> bool {
            self.ro_at.get().is_some_and(|t| self.now() >= t)
        }
        fn emergency_remount(&self) -> bool {
            self.note("sysrq-u");
            if !self.sysrq_refused {
                self.ro_at.set(self.sysrq_after.map(|d| self.now() + d));
            }
            !self.sysrq_refused
        }
        fn freeze(&self) -> io::Result<()> {
            self.note("freeze");
            Ok(())
        }
        fn reboot(&self) {
            self.note("reboot");
        }
    }

    const QUIESCE: [&str; 6] = [
        "thaw",
        "clear-binfmt",
        "sync",
        "umount /var/lib/docker",
        "umount /var/lib/containerd",
        "remount-ro",
    ];

    #[test]
    fn an_idle_guest_goes_down_at_once() {
        let mut f = Fake::new(&[]);
        f.direct_ro = true;
        run(&f);
        let want: Vec<&str> = ["thaw"]
            .into_iter()
            .chain(QUIESCE)
            .chain(["sync", "reboot"])
            .collect();
        assert_eq!(f.log(), want);
        assert_eq!(f.now(), Duration::ZERO);
    }

    #[test]
    fn a_busy_upper_goes_read_only_through_sysrq() {
        let f = Fake::new(&[(proc(20, 11), Takes::Term), (proc(21, 1), Takes::Term)]);
        run(&f);
        let want: Vec<&str> = ["thaw", "kill 20 15", "kill 21 15"]
            .into_iter()
            .chain(QUIESCE)
            .chain(["sysrq-u", "sync", "reboot"])
            .collect();
        assert_eq!(f.log(), want);
        assert!(f.now() < Duration::from_millis(300), "{:?}", f.now());
    }

    /// A handler pins files of the upper until it is removed: once, when no process is left to register another, and
    /// before anything that writes the upper out or turns it read-only. Also when not every process could be ended.
    #[test]
    fn binfmt_handlers_go_after_the_processes_and_before_the_upper() {
        let mut stuck = Fake::new(&[(proc(20, 11), Takes::Nothing)]);
        stuck.sysrq_after = None;
        let no_chain = Fake::new(&[(proc(20, 11), Takes::Term)]);
        no_chain.procs.borrow_mut().retain(|(p, _)| p.pid != 12);
        for f in [
            Fake::new(&[(proc(20, 11), Takes::KillOnly), (proc(21, 1), Takes::Term)]),
            stuck,
            no_chain,
        ] {
            run(&f);
            let log = f.log();
            let at: Vec<usize> = (0..log.len()).filter(|&i| log[i] == "clear-binfmt").collect();
            assert_eq!(at.len(), 1, "{log:?}");
            let (before, after) = (&log[..at[0]], &log[at[0] + 1..]);
            assert_eq!(before.last().unwrap(), "thaw", "{log:?}");
            assert!(
                before.iter().all(|l| l == "thaw" || l.starts_with("kill ")),
                "{log:?}"
            );
            assert!(!after.iter().any(|l| l.starts_with("kill ")), "{log:?}");
            assert_eq!(
                after[..4],
                [
                    "sync",
                    "umount /var/lib/docker",
                    "umount /var/lib/containerd",
                    "remount-ro"
                ]
            );
        }
    }

    #[test]
    fn clearing_binfmt_writes_minus_one_and_never_fails() {
        let dir = std::env::temp_dir().join(format!("sbx-binfmt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        // Not mounted: a no-op that does not create the file.
        clear_binfmt_at(&status);
        assert!(!status.exists());
        std::fs::write(&status, "").unwrap();
        clear_binfmt_at(&status);
        assert_eq!(std::fs::read_to_string(&status).unwrap(), "-1");
        // It cannot be written (a directory): only logged.
        clear_binfmt_at(&dir);
        assert!(dir.is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_ignores_sigterm_is_killed_and_a_late_fork_goes_too() {
        let f = Fake::new(&[(proc(20, 11), Takes::KillOnly)]);
        f.forks.set(Some(proc(30, 20)));
        run(&f);
        let log = f.log();
        let n = |s: &str| log.iter().filter(|l| *l == s).count();
        assert_eq!(
            (n("kill 20 15"), n("kill 30 15"), n("kill 20 9")),
            (1, 1, 1),
            "{log:?}"
        );
        assert!(f.now() >= TERM_DRAIN && f.now() < TERM_DRAIN + Duration::from_millis(200));
        assert_eq!(log.last().unwrap(), "reboot");
    }

    /// Nothing helps: unkillable processes and an upper that stays writable. Still bounded, and never a `sync` after
    /// the freeze.
    #[test]
    fn the_worst_case_is_bounded_and_never_syncs_a_frozen_upper() {
        let mut f = Fake::new(&[(proc(20, 11), Takes::Nothing)]);
        f.sysrq_after = None;
        run(&f);
        let log = f.log();
        assert_eq!(log[log.len() - 3..], ["sysrq-u", "freeze", "reboot"]);
        assert!(f.now() <= Duration::from_millis(4600), "{:?}", f.now());
    }

    #[test]
    fn a_refused_sysrq_is_not_waited_for() {
        let mut f = Fake::new(&[]);
        f.sysrq_refused = true;
        run(&f);
        let log = f.log();
        assert_eq!(log[log.len() - 3..], ["sysrq-u", "freeze", "reboot"]);
        assert_eq!(f.now(), Duration::ZERO, "straight to the freeze");
    }

    #[test]
    fn without_a_chain_to_pid_1_nothing_is_signalled() {
        let f = Fake::new(&[(proc(20, 11), Takes::Term)]);
        f.procs.borrow_mut().retain(|(p, _)| p.pid != 12);
        run(&f);
        let log = f.log();
        assert!(!log.iter().any(|l| l.starts_with("kill")), "{log:?}");
        assert_eq!(log[log.len() - 2..], ["sync", "reboot"]);
    }
}
