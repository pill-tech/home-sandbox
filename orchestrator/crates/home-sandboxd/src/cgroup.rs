//! Per-VM cgroup v2 limits, inside the subtree systemd delegates to `home-sandboxd.service` (`Delegate=`).
//!
//! ```text
//! home-sandboxd.service/        no process of its own (cgroup v2: a cgroup with controllers for its children has none)
//!   daemon/                     home-sandboxd, and the helpers it runs (ip, nft, e2fsck): no limit
//!   vms/
//!     <sandbox id>/             one VMM: cpu.max, memory.high, memory.max, memory.swap.max, pids.max, io.max
//! ```
//!
//! [`Cgroups::setup`] builds the tree at startup. Each launch makes a leaf with its limits ([`Tree::create`]) and the
//! VMM's process is born in it ([`crate::spawn`]) or, where the kernel cannot do that, moves itself into it before it drops
//! root and execs ([`attach_self`]): either way a VMM never runs a single instruction outside its limits. The leaf goes when the VMM has been reaped ([`Leaf::finish`]) or, after a crash, at
//! the next start ([`Tree::remove_stale`]). A VM's uid cannot write any file here: cgroupfs belongs to root.
//!
//! The subtree must be the daemon's to manage. Under systemd that is what the unit's cgroup itself says: systemd marks a
//! delegated one with the extended attribute `user.delegate` = `1` (since version 251), and without it nothing here is
//! touched ([`systemd_delegated`]). That the files are writable proves nothing: to root they always are.
//!
//! `best-effort` (the default) runs without limits, with one warning, where there is no delegated cgroup v2 subtree.
//! Once the tree stands, a VMM whose leaf cannot be made is not started in either mode: `/v1/health` never says
//! `enforced` about a VMM without limits.

use crate::config::{Config, ConfineMode, MIB};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// A directory exactly when systemd is the init system (sd_booted(3)).
const SYSTEMD_BOOTED: &str = "/run/systemd/system";
const DAEMON: &str = "daemon";
const VMS: &str = "vms";
/// Never a sandbox id (those start with `sbx_`): the leaf that proves the limits at startup.
const PROBE: &str = "probe";
/// Controllers the limits need; `io` only for `SBX_CGROUP_IO_MAX`.
const REQUIRED: [&str; 3] = ["cpu", "memory", "pids"];
/// `memory.max` above `memory.high`. At `memory.high` the kernel reclaims the VMM's page cache and slows it down, which is
/// all a healthy one ever needs: usage went at most 187 MiB over it. The hard limit is for one that grows regardless.
const MEM_MAX_ABOVE_HIGH_MIB: u64 = 1024;
/// How long a killed process may take to leave its cgroup.
const EMPTY_TIMEOUT: Duration = Duration::from_secs(2);

/// The settings of one VMM's leaf (`SBX_CGROUP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpu_period_us: u64,
    /// Percent of the VM's vCPUs; 0: no CPU quota.
    pub cpu_quota_pct: u64,
    /// On top of that, in percent of one CPU: what Firecracker's own threads (virtio I/O, API) may use, so that a guest
    /// with every vCPU busy is not throttled for its disk and network I/O.
    pub cpu_overhead_pct: u64,
    /// On top of the guest's RAM and [`scaled_overhead_mib`].
    pub mem_overhead_mib: u64,
    pub pids_max: u32,
    /// The limits of one `io.max` line, validated ([`parse_io_max`]).
    pub io_max: Option<String>,
}

/// The part of a VMM's memory overhead that grows with its guest: 1/64 of the RAM. The page tables that map the guest
/// take up to 1/256 of it (62 MiB measured at 16 GiB), and the page cache of a big guest's disk writes needs room too.
fn scaled_overhead_mib(mem_mib: u32) -> u64 {
    u64::from(mem_mib).div_ceil(64)
}

impl Limits {
    pub fn of(cfg: &Config) -> Limits {
        Limits {
            cpu_period_us: cfg.cgroup_cpu_period_us,
            cpu_quota_pct: u64::from(cfg.cgroup_cpu_quota_pct),
            cpu_overhead_pct: u64::from(cfg.cgroup_cpu_overhead_pct),
            mem_overhead_mib: cfg.cgroup_mem_overhead_mib,
            pids_max: cfg.cgroup_pids_max,
            io_max: cfg.cgroup_io_max.clone(),
        }
    }

    /// `(file, value)` of every limit but `memory.swap.max` and `io.max`, for a VM of this size.
    pub fn files(&self, vcpu: u32, mem_mib: u32) -> Vec<(&'static str, String)> {
        let mut v = vec![];
        if self.cpu_quota_pct > 0 {
            let pct = u64::from(vcpu) * self.cpu_quota_pct + self.cpu_overhead_pct;
            let quota = pct * self.cpu_period_us / 100;
            v.push(("cpu.max", format!("{quota} {}", self.cpu_period_us)));
        }
        // A soft limit first. The host's page cache of the guest's disk writes counts here, and grows into RAM the guest
        // has not touched yet; when the guest then wants it, a hard limit alone OOM-kills a healthy VMM before that cache
        // is written back.
        let high = u64::from(mem_mib) + scaled_overhead_mib(mem_mib) + self.mem_overhead_mib;
        v.push(("memory.high", (high * MIB).to_string()));
        v.push(("memory.max", ((high + MEM_MAX_ABOVE_HIGH_MIB) * MIB).to_string()));
        v.push(("pids.max", self.pids_max.to_string()));
        v
    }
}

/// Validates `SBX_CGROUP_IO_MAX`: space-separated `rbps=` / `wbps=` / `riops=` / `wiops=`, each at most once, each a
/// positive number or `max`. Returns it with single spaces; empty means none.
pub fn parse_io_max(v: &str) -> Result<Option<String>, String> {
    let mut seen: Vec<&str> = vec![];
    let toks: Vec<&str> = v.split_whitespace().collect();
    for t in &toks {
        let (k, n) = t
            .split_once('=')
            .ok_or_else(|| format!("{t:?} is not KEY=VALUE"))?;
        if !["rbps", "wbps", "riops", "wiops"].contains(&k) {
            return Err(format!("unknown key {k:?} (rbps, wbps, riops, wiops)"));
        }
        if seen.contains(&k) {
            return Err(format!("{k} is set twice"));
        }
        if n != "max" && !n.parse::<u64>().is_ok_and(|n| n > 0) {
            return Err(format!("{k}={n:?} must be a positive number or max"));
        }
        seen.push(k);
    }
    Ok((!toks.is_empty()).then(|| toks.join(" ")))
}

/// Whether VMMs get their own limited cgroup, as `/v1/health` reports it.
#[derive(Clone, Debug, Default)]
pub enum Cgroups {
    /// `SBX_VMM_CGROUP=off`.
    #[default]
    Off,
    /// `best-effort` without a delegated cgroup v2 subtree.
    Unavailable,
    /// Every VMM starts in its own leaf, or not at all.
    Enforced(Arc<Tree>),
}

impl Cgroups {
    /// Builds the tree as `cfg` asks. Moves the daemon into `<unit>/daemon`, so it runs before anything is spawned.
    pub fn setup(cfg: &Config) -> Result<Cgroups, String> {
        if cfg.vmm_cgroup == ConfineMode::Off {
            return Ok(Cgroups::Off);
        }
        let own = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("/proc/self/cgroup: {e}"));
        let tree = own.and_then(|own| {
            Tree::setup(
                Path::new(CGROUP_ROOT),
                Path::new(SYSTEMD_BOOTED).is_dir(),
                &own,
                Limits::of(cfg),
                &cfg.vms_dir,
                cfg.vmm_cgroup,
            )
        });
        match tree {
            Ok(t) => Ok(Cgroups::Enforced(Arc::new(t))),
            Err(e) if cfg.vmm_cgroup == ConfineMode::BestEffort => {
                eprintln!(
                    "home-sandboxd: warning: no per-VM cgroup limits: {e} (home-sandboxd.service needs \
                     Delegate=cpu memory io pids; SBX_VMM_CGROUP=off silences this)"
                );
                Ok(Cgroups::Unavailable)
            }
            Err(e) => Err(format!("SBX_VMM_CGROUP=enforce: {e}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Cgroups::Off => "off",
            Cgroups::Unavailable => "unavailable",
            Cgroups::Enforced(_) => "enforced",
        }
    }

    /// Tests: enforced, as far as anyone who only asks can tell. No cgroup is behind it.
    #[cfg(test)]
    pub(crate) fn enforced_on_paper() -> Cgroups {
        Cgroups::Enforced(Arc::new(Tree {
            vms: PathBuf::new(),
            limits: Limits::of(&Config::default()),
            io_devs: vec![],
            lock: Mutex::new(()),
        }))
    }

    pub fn tree(&self) -> Option<&Arc<Tree>> {
        match self {
            Cgroups::Enforced(t) => Some(t),
            _ => None,
        }
    }
}

/// `<unit>/vms` and what its leaves get.
#[derive(Debug)]
pub struct Tree {
    vms: PathBuf,
    limits: Limits,
    /// `major:minor` of the whole disks behind the uppers; empty without an `io.max`.
    io_devs: Vec<String>,
    /// Held while a leaf is made or removed, so an old VMM's late clean-up never touches its successor's leaf.
    lock: Mutex<()>,
}

/// The unified (v2) path in a `/proc/<pid>/cgroup` body.
fn unified_path(body: &str) -> Result<&str, String> {
    let p = body
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 hierarchy")?;
    if !p.starts_with('/') || p.split('/').any(|c| c == "..") || p.ends_with(" (deleted)") {
        return Err(format!("unusable cgroup path {p:?}"));
    }
    Ok(p.trim_matches('/'))
}

/// Whether systemd delegated the cgroup at `unit` (`Delegate=`): its `user.delegate` extended attribute is `1`. systemd
/// sets it, before it starts the unit's process, since version 251, and removes it from a unit without `Delegate=`. The
/// older `trusted.delegate` says the same but takes CAP_SYS_ADMIN to read, which the daemon does not have.
fn systemd_delegated(unit: &Path) -> Result<(), String> {
    let path = CString::new(unit.as_os_str().as_bytes()).map_err(|e| format!("{}: {e}", unit.display()))?;
    let mut buf = [0u8; 8];
    // SAFETY: two NUL-terminated strings and a buffer of the length given.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"user.delegate".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let why = match usize::try_from(n) {
        Ok(n) if &buf[..n] == b"1" => return Ok(()),
        Ok(_) => "is not 1".to_string(),
        Err(_) => io::Error::last_os_error().to_string(),
    };
    Err(format!(
        "{}: systemd has not delegated this cgroup (its user.delegate attribute: {why}; needs Delegate= in the unit and \
         systemd 251 or later)",
        unit.display()
    ))
}

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// One write(2) to an existing cgroup file (never creates one).
fn write(p: &Path, v: &str) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .open(p)
        .and_then(|mut f| f.write_all(v.as_bytes()))
        .map_err(|e| format!("{} <- {v:?}: {e}", p.display()))
}

fn mkdir_if_missing(p: &Path) -> Result<(), String> {
    match std::fs::create_dir(p) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(format!("{}: {e}", p.display())),
        _ => Ok(()),
    }
}

impl Tree {
    /// See the module docs. `root` is the cgroup2 mount, `systemd` whether systemd runs this host, `own` this process's
    /// `/proc/self/cgroup`, `vms_dir` where the uppers live. Nothing is changed unless the subtree is the daemon's: systemd
    /// says it delegated it (where systemd runs), its controllers are there, its `cgroup.subtree_control` is writable, and
    /// no process but this one is in it.
    fn setup(
        root: &Path,
        systemd: bool,
        own: &str,
        limits: Limits,
        vms_dir: &Path,
        mode: ConfineMode,
    ) -> Result<Tree, String> {
        if !root.join("cgroup.controllers").exists() {
            return Err(format!("{} is not a cgroup v2 mount", root.display()));
        }
        let own = root.join(unified_path(own)?);
        // Already moved (a re-exec, or systemd's DelegateSubgroup=daemon): the unit is the parent.
        let unit = match own.parent() {
            Some(p) if own != root && own.ends_with(DAEMON) => p.to_path_buf(),
            _ => own,
        };
        if unit == root {
            return Err("the daemon runs in the root cgroup".into());
        }
        if systemd {
            systemd_delegated(&unit)?;
        }
        let avail = read(&unit.join("cgroup.controllers"))?;
        let has = |c: &str| avail.split_whitespace().any(|a| a == c);
        let missing: Vec<&str> = REQUIRED.into_iter().filter(|c| !has(c)).collect();
        if !missing.is_empty() {
            return Err(format!(
                "{}: controllers not delegated: {}",
                unit.display(),
                missing.join(" ")
            ));
        }
        let control = unit.join("cgroup.subtree_control");
        OpenOptions::new()
            .write(true)
            .open(&control)
            .map_err(|e| format!("{} is not writable: {e}", control.display()))?;
        let me = std::process::id().to_string();
        let procs = read(&unit.join("cgroup.procs"))?;
        if let Some(other) = procs.split_whitespace().find(|p| *p != me) {
            return Err(format!(
                "{} is shared with other processes (pid {other}): not a cgroup of the daemon's own",
                unit.display()
            ));
        }
        let (daemon, vms) = (unit.join(DAEMON), unit.join(VMS));
        mkdir_if_missing(&daemon)?;
        write(&daemon.join("cgroup.procs"), &me)?;
        let io = has("io");
        let mut enable: Vec<String> = REQUIRED.iter().map(|c| format!("+{c}")).collect();
        if io {
            enable.push("+io".into());
        }
        let enable = enable.join(" ");
        write(&control, &enable)?;
        mkdir_if_missing(&vms)?;
        write(&vms.join("cgroup.subtree_control"), &enable)?;
        let mut tree = Tree {
            vms,
            limits,
            io_devs: vec![],
            lock: Mutex::new(()),
        };
        // Every limit is written once now, so a refused setting stops the start and not the first sandbox.
        let (probe, ..) = tree.make_leaf(PROBE, 1, crate::config::MEM_MIB.0)?;
        if let Some(line) = tree.limits.io_max.clone() {
            let devs = if io {
                backing_disks(vms_dir)
            } else {
                Err("the io controller is not delegated".to_string())
            };
            let set = devs.and_then(|devs| {
                for d in &devs {
                    write(&probe.join("io.max"), &format!("{d} {line}"))?;
                }
                Ok(devs)
            });
            match set {
                Ok(devs) => tree.io_devs = devs,
                Err(e) if mode == ConfineMode::BestEffort => {
                    eprintln!("home-sandboxd: warning: SBX_CGROUP_IO_MAX is not applied: {e}");
                }
                Err(e) => {
                    let _ = remove_leaf(&probe);
                    return Err(format!("SBX_CGROUP_IO_MAX: {e}"));
                }
            }
        }
        remove_leaf(&probe).map_err(|e| format!("{}: {e}", probe.display()))?;
        Ok(tree)
    }

    /// The disks `io.max` limits (`major:minor`).
    pub fn io_devs(&self) -> &[String] {
        &self.io_devs
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Makes `vms/<id>` with its limits, and opens it for [`crate::spawn`] and its `cgroup.procs` for [`attach_self`]. A leaf of that name that is
    /// still there belongs to an earlier VMM of the same sandbox: whatever is left in it is killed first (two VMMs on
    /// one upper would destroy it). Blocks, normally for well under a millisecond, at most [`EMPTY_TIMEOUT`].
    pub fn create(self: &Arc<Tree>, id: &str, vcpu: u32, mem_mib: u32) -> Result<Leaf, String> {
        let (path, ino, dir, procs) = {
            let _g = self.locked();
            self.make_leaf(id, vcpu, mem_mib)?
        };
        Ok(Leaf {
            tree: self.clone(),
            path,
            ino,
            open: Some((dir, procs)),
        })
    }

    /// The leaf's path, its inode, its directory and its `cgroup.procs`, both open.
    fn make_leaf(&self, id: &str, vcpu: u32, mem_mib: u32) -> Result<(PathBuf, u64, File, File), String> {
        let path = self.vms.join(id);
        if path.exists() {
            remove_leaf(&path).map_err(|e| format!("stale cgroup {}: {e}", path.display()))?;
        }
        std::fs::create_dir(&path).map_err(|e| format!("cgroup {}: {e}", path.display()))?;
        match self.fill_leaf(&path, vcpu, mem_mib) {
            Ok((ino, dir, procs)) => Ok((path, ino, dir, procs)),
            Err(e) => {
                let _ = std::fs::remove_dir(&path);
                Err(e)
            }
        }
    }

    fn fill_leaf(&self, path: &Path, vcpu: u32, mem_mib: u32) -> Result<(u64, File, File), String> {
        for (file, v) in self.limits.files(vcpu, mem_mib) {
            write(&path.join(file), &v)?;
        }
        // Absent when the kernel has no swap accounting.
        let swap = path.join("memory.swap.max");
        if swap.exists() {
            write(&swap, "0")?;
        }
        if let Some(line) = &self.limits.io_max {
            for d in &self.io_devs {
                write(&path.join("io.max"), &format!("{d} {line}"))?;
            }
        }
        // std opens with O_CLOEXEC: Firecracker never inherits either.
        let dir = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let ino = dir
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .ino();
        let p = path.join("cgroup.procs");
        let procs = OpenOptions::new()
            .write(true)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        Ok((ino, dir, procs))
    }

    /// Startup: kills whatever still runs in a sandbox's leaf (even a VMM that hid its command line from the `/proc`
    /// scan of [`crate::reconcile`]) and removes the leaf. Returns how many were removed.
    pub fn remove_stale(&self) -> usize {
        let _g = self.locked();
        let Ok(rd) = std::fs::read_dir(&self.vms) else {
            return 0;
        };
        let mut n = 0;
        for e in rd.flatten() {
            let name = e.file_name();
            let ours = name
                .to_str()
                .is_some_and(|n| n == PROBE || crate::storage::valid_id(n));
            if !ours || !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            match remove_leaf(&e.path()) {
                Ok(()) => n += 1,
                Err(err) => eprintln!("home-sandboxd: stale cgroup {}: {err}", e.path().display()),
            }
        }
        n
    }
}

/// Removes a leaf, killing what is in it, within [`EMPTY_TIMEOUT`]. The caller holds the tree's lock.
fn remove_leaf(path: &Path) -> io::Result<()> {
    let t = Instant::now();
    loop {
        match std::fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && t.elapsed() < EMPTY_TIMEOUT => {}
            Err(e) => return Err(e),
        }
        kill_all(path);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// SIGKILLs every process in the cgroup at `path`: `cgroup.kill` (Linux >= 5.14), else each pid it lists.
fn kill_all(path: &Path) {
    if write(&path.join("cgroup.kill"), "1").is_ok() {
        return;
    }
    let me = std::process::id() as i32;
    for pid in std::fs::read_to_string(path.join("cgroup.procs"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse::<i32>().ok())
        .filter(|p| *p > 1 && *p != me)
    {
        // SAFETY: SIGKILL to a process the kernel just listed in this VM's own cgroup.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

/// One VMM's cgroup.
#[derive(Debug)]
pub struct Leaf {
    tree: Arc<Tree>,
    path: PathBuf,
    /// The directory's inode (its cgroup id): a later leaf of the same name has another one.
    ino: u64,
    /// The directory and its `cgroup.procs`, until the VMM has been started.
    open: Option<(File, File)>,
}

impl Leaf {
    /// The open directory, for a child to be born in (valid until [`Leaf::spawned`]).
    pub fn dir_fd(&self) -> Option<RawFd> {
        self.open.as_ref().map(|(d, _)| d.as_raw_fd())
    }

    /// The open `cgroup.procs` for [`attach_self`] (valid until [`Leaf::spawned`]).
    pub fn procs_fd(&self) -> Option<RawFd> {
        self.open.as_ref().map(|(_, p)| p.as_raw_fd())
    }

    /// The child is running: the descriptors are no longer needed.
    pub fn spawned(&mut self) {
        self.open = None;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the directory at `path` is still this leaf. The caller holds the tree's lock.
    fn is_current(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|m| m.ino() == self.ino)
    }

    /// The VMM has been reaped: kills anything it left behind and removes the leaf. Blocks (see [`Tree::create`]).
    pub fn finish(self) {
        let tree = self.tree.clone();
        let _g = tree.locked();
        if self.is_current() {
            if let Err(e) = remove_leaf(&self.path) {
                eprintln!("home-sandboxd: cgroup {}: {e}", self.path.display());
            }
        }
        // Released before `self` drops: Drop takes the lock itself (and finds nothing left to do).
        drop(_g);
    }
}

impl Drop for Leaf {
    /// A launch given up before its VMM ran leaves an empty leaf. Never kills: a leaf with a live VMM in it (the daemon
    /// exits) stays for systemd or the next start.
    fn drop(&mut self) {
        let _g = self.tree.locked();
        if self.is_current() {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// Moves the calling process into the cgroup whose `cgroup.procs` is open as `fd`. For the forked child, while still
/// root. Async-signal-safe: one write(2) of a static buffer, again if a signal interrupted it.
pub fn attach_self(fd: RawFd) -> io::Result<()> {
    const SELF: &[u8] = b"0\n";
    loop {
        // SAFETY: SELF is a valid buffer of the length given.
        let n = unsafe { libc::write(fd, SELF.as_ptr().cast(), SELF.len()) };
        return match usize::try_from(n) {
            Ok(n) if n == SELF.len() => Ok(()),
            Ok(_) => Err(io::Error::from_raw_os_error(libc::EIO)),
            // Neither last_os_error() nor kind() allocates.
            Err(_) => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e => Err(e),
            },
        };
    }
}

/// The whole disks behind `dir`'s file system, as `major:minor` for `io.max` (which refuses partitions): every member of
/// a multi-device Btrfs, the md or device-mapper device itself of those.
fn backing_disks(dir: &Path) -> Result<Vec<String>, String> {
    let md = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let dev = (libc::major(md.dev()), libc::minor(md.dev()));
    let sys = Path::new("/sys");
    let mut disks = if dev.0 != 0 {
        vec![whole_disk(sys, &format!("{}:{}", dev.0, dev.1))?]
    } else {
        // An anonymous device number (Btrfs, overlayfs, tmpfs): the mount says what is behind it.
        let real = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let (fstype, source) = mount_of(&read(Path::new("/proc/self/mountinfo"))?, &real)
            .ok_or_else(|| format!("{}: no mount found", dir.display()))?;
        if fstype != "btrfs" {
            return Err(format!("{}: {fstype} has no block device", dir.display()));
        }
        let rdev = std::fs::metadata(&source)
            .map_err(|e| format!("{source}: {e}"))?
            .rdev();
        btrfs_disks(sys, &format!("{}:{}", libc::major(rdev), libc::minor(rdev)))?
    };
    disks.sort();
    disks.dedup();
    Ok(disks)
}

/// The disk of partition `dev`; any other device is its own.
fn whole_disk(sys: &Path, dev: &str) -> Result<String, String> {
    let link = sys.join("dev/block").join(dev);
    let node = std::fs::canonicalize(&link).map_err(|e| format!("{}: {e}", link.display()))?;
    if !node.join("partition").exists() {
        return Ok(dev.to_string());
    }
    let disk = node
        .parent()
        .ok_or_else(|| format!("{}: no parent", node.display()))?;
    Ok(read(&disk.join("dev"))?.trim().to_string())
}

/// The disks of every device of the Btrfs that `dev` is a member of (`/sys/fs/btrfs/<uuid>/devices`).
fn btrfs_disks(sys: &Path, dev: &str) -> Result<Vec<String>, String> {
    let list = |p: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(p)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    };
    for fs in list(&sys.join("fs/btrfs")) {
        let devs: Vec<String> = list(&fs.join("devices"))
            .iter()
            .filter_map(|d| std::fs::read_to_string(d.join("dev")).ok())
            .map(|d| d.trim().to_string())
            .collect();
        if devs.iter().any(|d| d == dev) {
            return devs.iter().map(|d| whole_disk(sys, d)).collect();
        }
    }
    Err(format!("no Btrfs in {}/fs/btrfs has device {dev}", sys.display()))
}

/// `(file system type, source)` of the mount that holds the absolute path `p`: the longest mount point that is a prefix
/// of it, the last of equals (it covers the others).
fn mount_of(mountinfo: &str, p: &Path) -> Option<(String, String)> {
    let mut best: Option<(usize, String, String)> = None;
    for l in mountinfo.lines() {
        let Some((left, right)) = l.split_once(" - ") else {
            continue;
        };
        let Some(point) = left.split(' ').nth(4).map(unescape) else {
            continue;
        };
        let mut r = right.split(' ');
        let (Some(fstype), Some(source)) = (r.next(), r.next()) else {
            continue;
        };
        let depth = Path::new(&point).components().count();
        if p.starts_with(&point) && best.as_ref().map_or(true, |b| depth >= b.0) {
            best = Some((depth, fstype.to_string(), unescape(source)));
        }
    }
    best.map(|(_, f, s)| (f, s))
}

/// mountinfo's `\ooo` escapes (space, tab, newline, backslash, `#`), each decoded once: `\134040` is `\040`, not a space.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let digits = rest.get(i + 1..i + 4).unwrap_or("");
        // The kernel only escapes ASCII.
        match u8::from_str_radix(digits, 8) {
            Ok(b) if b.is_ascii() && digits.bytes().all(|d| d.is_ascii_digit()) => {
                out.push(char::from(b));
                rest = &rest[i + 4..];
            }
            _ => {
                out.push('\\');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits::of(&Config::default())
    }

    #[test]
    fn leaf_limits_follow_the_vm_size() {
        assert_eq!(
            limits().files(2, 2048),
            vec![
                ("cpu.max", "300000 100000".to_string()),
                ("memory.high", ((2048u64 + 32 + 256) << 20).to_string()),
                ("memory.max", ((2048u64 + 32 + 256 + 1024) << 20).to_string()),
                ("pids.max", "128".to_string()),
            ]
        );
        let l = Limits {
            cpu_quota_pct: 150,
            cpu_overhead_pct: 50,
            cpu_period_us: 50_000,
            mem_overhead_mib: 512,
            pids_max: 64,
            io_max: None,
        };
        assert_eq!(
            l.files(16, 32768),
            vec![
                ("cpu.max", "1225000 50000".to_string()),
                ("memory.high", ((32768u64 + 512 + 512) << 20).to_string()),
                ("memory.max", ((32768u64 + 512 + 512 + 1024) << 20).to_string()),
                ("pids.max", "64".to_string()),
            ]
        );
        let none = Limits {
            cpu_quota_pct: 0,
            ..limits()
        };
        assert!(none.files(2, 2048).iter().all(|(f, _)| *f != "cpu.max"));
    }

    #[test]
    fn the_memory_overhead_grows_with_the_guest() {
        let over = |l: &Limits, file: &str, mem_mib: u32| {
            let files = l.files(2, mem_mib);
            let v = files.iter().find(|(f, _)| *f == file).unwrap();
            v.1.parse::<u64>().unwrap() / MIB - u64::from(mem_mib)
        };
        let overhead = |mem_mib: u32| over(&limits(), "memory.high", mem_mib);
        assert_eq!(
            [1024, 2048, 16_384, 32_768].map(overhead),
            [16 + 256, 32 + 256, 256 + 256, 512 + 256]
        );
        // Rounded up, never down.
        assert_eq!(overhead(1000), 16 + 256);
        assert_eq!(overhead(crate::config::MEM_MIB.0), 8 + 256);
        // The hard limit is always 1 GiB above, up to the largest settings config.rs accepts.
        let most = Limits {
            mem_overhead_mib: 16_384,
            ..limits()
        };
        for l in [limits(), most] {
            for mem_mib in [512, 1024, 2048, 16_384, crate::config::MEM_MIB.1] {
                assert_eq!(
                    over(&l, "memory.max", mem_mib),
                    over(&l, "memory.high", mem_mib) + 1024
                );
            }
        }
    }

    #[test]
    fn the_vmms_own_threads_get_a_fixed_cpu_allowance() {
        let quota = |l: &Limits, vcpu: u32| l.files(vcpu, 1024)[0].1.clone();
        let l = limits();
        assert_eq!(quota(&l, 1), "200000 100000");
        assert_eq!(quota(&l, 8), "900000 100000");
        assert_eq!(quota(&l, 16), "1700000 100000");
        // Without it: exactly the vCPUs.
        let bare = Limits {
            cpu_overhead_pct: 0,
            ..limits()
        };
        assert_eq!(quota(&bare, 2), "200000 100000");
        // The largest settings config.rs accepts, on the largest VM.
        let most = Limits {
            cpu_quota_pct: 1000,
            cpu_overhead_pct: 400,
            cpu_period_us: 1_000_000,
            ..limits()
        };
        assert_eq!(quota(&most, crate::config::VCPU.1), "164000000 1000000");
        // The allowance alone never makes a quota.
        let off = Limits {
            cpu_quota_pct: 0,
            cpu_overhead_pct: 400,
            ..limits()
        };
        assert!(off.files(2, 1024).iter().all(|(f, _)| *f != "cpu.max"));
    }

    #[test]
    fn io_max_is_validated() {
        assert_eq!(parse_io_max("").unwrap(), None);
        assert_eq!(
            parse_io_max(" rbps=524288000  wbps=max riops=50000 wiops=1 ")
                .unwrap()
                .unwrap(),
            "rbps=524288000 wbps=max riops=50000 wiops=1"
        );
        for bad in [
            "rbps",
            "rbps=",
            "rbps=0",
            "rbps=-1",
            "rbps=1M",
            "bps=1",
            "rbps=1 rbps=2",
            "8:0 rbps=1",
        ] {
            assert!(parse_io_max(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn own_cgroup_path() {
        let p = |s| unified_path(s).map(str::to_string);
        assert_eq!(
            p("0::/system.slice/home-sandboxd.service\n").unwrap(),
            "system.slice/home-sandboxd.service"
        );
        assert_eq!(p("1:cpu:/x\n0::/y\n").unwrap(), "y");
        assert_eq!(p("0::/\n").unwrap(), "");
        assert!(p("1:cpu:/x\n").is_err());
        assert!(p("0::/../../x\n").is_err());
        assert!(p("0::/a (deleted)\n").is_err());
    }

    /// A directory that looks like a delegated unit cgroup (plain files: the kernel's side is proven by
    /// `real_cgroup_limits_and_cleanup`).
    fn fake_unit(root: &Path, unit: &str, controllers: &str, procs: &str) -> PathBuf {
        std::fs::write(root.join("cgroup.controllers"), "").unwrap();
        let u = root.join(unit);
        std::fs::create_dir_all(&u).unwrap();
        std::fs::write(u.join("cgroup.controllers"), controllers).unwrap();
        std::fs::write(u.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(u.join("cgroup.procs"), procs).unwrap();
        u
    }

    #[test]
    fn a_cgroup_that_is_not_the_daemons_own_is_left_alone() {
        let me = std::process::id().to_string();
        let t = tempfile::tempdir().unwrap();
        let setup = |own: &str| {
            Tree::setup(
                t.path(),
                false,
                own,
                limits(),
                Path::new("/"),
                ConfineMode::Enforce,
            )
            .map(|_| ())
        };
        assert!(setup("0::/a.service\n")
            .unwrap_err()
            .contains("not a cgroup v2 mount"));
        let u = fake_unit(t.path(), "a.service", "cpu memory", &me);
        assert!(setup("0::/a.service\n")
            .unwrap_err()
            .ends_with("not delegated: pids"));
        fake_unit(t.path(), "b.service", "cpu io memory pids", &format!("{me}\n1\n"));
        assert!(setup("0::/b.service\n")
            .unwrap_err()
            .contains("shared with other processes (pid 1)"));
        assert!(setup("0::/\n").unwrap_err().contains("root cgroup"));
        assert!(setup("0::/daemon\n").unwrap_err().contains("root cgroup"));
        // Nothing was made or moved.
        assert!(!u.join(DAEMON).exists() && !t.path().join("b.service").join(DAEMON).exists());
    }

    fn set_delegate(unit: &Path, v: &[u8]) -> io::Result<()> {
        let p = CString::new(unit.as_os_str().as_bytes()).unwrap();
        // SAFETY: two NUL-terminated strings and a buffer of the length given.
        let r = unsafe {
            libc::setxattr(
                p.as_ptr(),
                c"user.delegate".as_ptr(),
                v.as_ptr().cast(),
                v.len(),
                0,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Every file system object below `dir` and what the plain files hold.
    fn snapshot(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut v = vec![];
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                v.extend(snapshot(&p));
                v.push((p, String::new()));
            } else {
                let body = std::fs::read_to_string(&p).unwrap();
                v.push((p, body));
            }
        }
        v.sort();
        v
    }

    #[test]
    fn under_systemd_only_a_delegated_unit_is_used() {
        let me = std::process::id().to_string();
        // Not /tmp: a tmpfs has user.* attributes only since Linux 6.6.
        let t = tempfile::tempdir_in("/var/tmp").unwrap();
        let u = fake_unit(t.path(), "a.service", "cpu io memory pids", &me);
        let setup = |systemd: bool, own: &str| {
            let mode = ConfineMode::Enforce;
            Tree::setup(t.path(), systemd, own, limits(), Path::new("/"), mode).map(|_| ())
        };
        let before = snapshot(t.path());
        let refused = |own: &str| {
            let e = setup(true, own).unwrap_err();
            assert!(e.contains("systemd has not delegated this cgroup"), "{e}");
            assert_eq!(snapshot(t.path()), before);
        };
        // Everything the daemon could test by itself is fine here; only the attribute is missing.
        refused("0::/a.service\n");
        if let Err(e) = set_delegate(&u, b"0") {
            assert_eq!(e.raw_os_error(), Some(libc::EOPNOTSUPP), "{e}");
            eprintln!("skipped: no user.* attributes on this file system");
            return;
        }
        refused("0::/a.service\n");
        for v in [&b""[..], b"11", b"1\n", b"yes", b"123456789"] {
            set_delegate(&u, v).unwrap();
            refused("0::/a.service\n");
        }
        // Delegated: gets past the check, up to what only a real cgroupfs has (daemon/cgroup.procs).
        set_delegate(&u, b"1").unwrap();
        let e = setup(true, "0::/a.service\n").unwrap_err();
        assert!(e.contains("daemon/cgroup.procs"), "{e}");
        assert!(u.join(DAEMON).is_dir());
    }

    #[test]
    fn mountinfo_escapes_are_decoded_once() {
        assert_eq!(unescape("/a\\040b\\011c\\012d\\134e\\043f"), "/a b\tc\nd\\e#f");
        assert_eq!(unescape("/a\\134040b"), "/a\\040b");
        assert_eq!(unescape("/a\\134134"), "/a\\134");
        // Not an escape of the kernel's: kept.
        assert_eq!(unescape("/\\x\\04"), "/\\x\\04");
        assert_eq!(unescape("/\\+40\\777é\\é"), "/\\+40\\777é\\é");
    }

    #[test]
    fn disabled_is_off_and_touches_nothing() {
        let cfg = Config {
            vmm_cgroup: ConfineMode::Off,
            ..Config::default()
        };
        let c = Cgroups::setup(&cfg).unwrap();
        assert_eq!((c.as_str(), c.tree().is_none()), ("off", true));
    }

    #[test]
    fn mounts_and_disks() {
        let mi = "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n\
                  30 22 0:26 / /srv/sandbox rw shared:1 - btrfs /dev/md0 rw\n\
                  31 30 0:40 / /srv/sandbox/a\\040b rw - tmpfs tmpfs rw\n";
        let m = |p: &str| mount_of(mi, Path::new(p)).unwrap();
        assert_eq!(m("/srv/sandbox/@vms"), ("btrfs".into(), "/dev/md0".into()));
        assert_eq!(m("/srv/sandbox/a b/x").0, "tmpfs");
        assert_eq!(m("/srv/sandboxes").0, "ext4");

        // sysfs: a disk with a partition, an md device, and a Btrfs over both.
        let t = tempfile::tempdir().unwrap();
        let sys = std::fs::canonicalize(t.path()).unwrap();
        let mk = |p: &str, dev: &str| {
            std::fs::create_dir_all(sys.join(p)).unwrap();
            std::fs::write(sys.join(p).join("dev"), format!("{dev}\n")).unwrap();
        };
        mk("devices/nvme0n1", "259:0");
        mk("devices/nvme0n1/nvme0n1p2", "259:2");
        std::fs::write(sys.join("devices/nvme0n1/nvme0n1p2/partition"), "2\n").unwrap();
        mk("devices/md0", "9:0");
        std::fs::create_dir_all(sys.join("dev/block")).unwrap();
        std::fs::create_dir_all(sys.join("fs/btrfs/uuid/devices")).unwrap();
        std::fs::create_dir_all(sys.join("fs/btrfs/features")).unwrap();
        for (dev, p) in [
            ("259:0", "devices/nvme0n1"),
            ("259:2", "devices/nvme0n1/nvme0n1p2"),
            ("9:0", "devices/md0"),
        ] {
            std::os::unix::fs::symlink(sys.join(p), sys.join("dev/block").join(dev)).unwrap();
        }
        for (n, p) in [("nvme0n1p2", "devices/nvme0n1/nvme0n1p2"), ("md0", "devices/md0")] {
            std::os::unix::fs::symlink(sys.join(p), sys.join("fs/btrfs/uuid/devices").join(n)).unwrap();
        }
        assert_eq!(whole_disk(&sys, "259:2").unwrap(), "259:0");
        assert_eq!(whole_disk(&sys, "9:0").unwrap(), "9:0");
        assert!(whole_disk(&sys, "8:0").is_err());
        let mut d = btrfs_disks(&sys, "259:2").unwrap();
        d.sort();
        assert_eq!(d, ["259:0", "9:0"]);
        assert!(btrfs_disks(&sys, "259:0").is_err());
    }

    /// The other half of the delegation check, on a real unit. Needs root and a unit without `Delegate=`:
    /// `systemd-run -p Delegate=no --pipe --wait <test binary> --ignored --exact <this>`.
    #[test]
    #[ignore = "needs root and a systemd unit without Delegate="]
    fn a_real_unit_without_delegate_is_left_alone() {
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let unit = Path::new(CGROUP_ROOT).join(unified_path(&own).unwrap());
        let state = || {
            let mut dirs: Vec<_> = std::fs::read_dir(&unit)
                .unwrap()
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name())
                .collect();
            dirs.sort();
            let f = |n: &str| std::fs::read_to_string(unit.join(n)).unwrap();
            (dirs, f("cgroup.subtree_control"), f("cgroup.procs"))
        };
        let before = state();
        // The files alone look exactly like a delegated unit's: root may write them.
        OpenOptions::new()
            .write(true)
            .open(unit.join("cgroup.subtree_control"))
            .unwrap();
        let cfg = |vmm_cgroup| Config {
            vmm_cgroup,
            ..Config::default()
        };
        let e = Cgroups::setup(&cfg(ConfineMode::Enforce)).unwrap_err();
        assert!(e.starts_with("SBX_VMM_CGROUP=enforce: "), "{e}");
        assert!(e.contains("systemd has not delegated this cgroup"), "{e}");
        assert_eq!(state(), before);
        let c = Cgroups::setup(&cfg(ConfineMode::BestEffort)).unwrap();
        assert_eq!((c.as_str(), c.tree().is_none()), ("unavailable", true));
        assert_eq!(state(), before);
        assert_eq!(std::fs::read_to_string("/proc/self/cgroup").unwrap(), own);
    }

    /// The kernel's side. Needs root and a cgroup of its own with every controller delegated:
    /// `systemd-run -p "Delegate=cpu memory io pids" --pipe --wait <test binary> --ignored --exact <this>`.
    #[tokio::test]
    #[ignore = "needs root and a delegated cgroup v2 subtree"]
    async fn real_cgroup_limits_and_cleanup() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let cfg = Config {
            vmm_cgroup: ConfineMode::Enforce,
            cgroup_pids_max: 32,
            cgroup_cpu_overhead_pct: 0,
            vms_dir: "/var/tmp".into(),
            cgroup_io_max: Some("wbps=104857600 riops=5000".into()),
            ..Config::default()
        };
        let c = Cgroups::setup(&cfg).unwrap();
        let tree = c.tree().unwrap().clone();
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        assert!(own.trim_end().ends_with("/daemon"), "{own}");
        assert!(!tree.vms.join(PROBE).exists());
        // A disk limit that cannot be applied stops the start, and leaves no probe leaf behind.
        let no_disk = Config {
            vms_dir: "/proc".into(),
            ..cfg.clone()
        };
        let e = Cgroups::setup(&no_disk).unwrap_err();
        assert!(e.contains("SBX_CGROUP_IO_MAX: "), "{e}");
        assert!(!tree.vms.join(PROBE).exists());
        // A second start in the same unit finds itself in daemon/ and changes nothing.
        let again = Cgroups::setup(&cfg).unwrap();
        assert_eq!(again.tree().unwrap().vms, tree.vms);

        let id = "sbx_0123456789abcdef";
        let get = |l: &Leaf, f: &str| {
            std::fs::read_to_string(l.path().join(f))
                .unwrap()
                .trim()
                .to_string()
        };
        let spawn = |l: &Leaf, script: &str| {
            let fd = l.procs_fd().unwrap();
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script])
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            // SAFETY: attach_self is one write(2).
            unsafe { cmd.pre_exec(move || attach_self(fd)) };
            cmd.spawn().unwrap()
        };

        let leaf = tree.create(id, 1, 512).unwrap();
        assert_eq!(get(&leaf, "cpu.max"), "100000 100000");
        assert_eq!(get(&leaf, "memory.high"), ((512u64 + 8 + 256) << 20).to_string());
        assert_eq!(
            get(&leaf, "memory.max"),
            ((512u64 + 8 + 256 + 1024) << 20).to_string()
        );
        assert_eq!(get(&leaf, "memory.swap.max"), "0");
        assert_eq!(get(&leaf, "pids.max"), "32");
        let io = get(&leaf, "io.max");
        for d in tree.io_devs() {
            assert!(
                io.contains(&format!("{d} rbps=max wbps=104857600 riops=5000 wiops=max")),
                "{io}"
            );
        }
        assert!(!tree.io_devs().is_empty());

        // The child execs inside its leaf, and pids.max stops a fork bomb there.
        let mut leaf = leaf;
        let child = spawn(
            &leaf,
            "cat /proc/self/cgroup; for i in $(seq 100); do sleep 5 & done; wait",
        );
        leaf.spawned();
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(get(&leaf, "pids.current"), "32");
        let denied = get(&leaf, "pids.events");
        assert!(denied.starts_with("max ") && denied != "max 0", "{denied}");
        // Reaping only the leader leaves strays: finish() kills them and removes the leaf.
        // SAFETY: our own child.
        unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
        let out = child
            .wait_with_output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let path = leaf.path().to_path_buf();
        leaf.finish();
        assert!(!path.exists());
        // Its stdout closed only once every stray was gone, or it was already read.
        assert!(out.unwrap().trim_end().ends_with(&format!("/vms/{id}")));

        // The way a VMM starts: born in its leaf, so that even its setup hook already runs there.
        let mut leaf = tree.create(id, 1, 512).unwrap();
        // One process and no helper of its own: any other pid in the leaf below is one that was left behind.
        let argv = ["/bin/sleep", "60"].map(std::ffi::OsStr::new);
        let program = crate::spawn::Program::new(&argv, &[]).unwrap();
        // Runs in the child. SAFETY: open/read/close of static buffers, nothing allocated.
        let in_leaf = || unsafe {
            let mut b = [0u8; 512];
            let fd = libc::open(c"/proc/self/cgroup".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            let n = libc::read(fd, b.as_mut_ptr().cast(), b.len());
            libc::close(fd);
            let tail = b"/vms/sbx_0123456789abcdef\n";
            match usize::try_from(n).ok().and_then(|n| b.get(..n)) {
                Some(s) if s.ends_with(tail) => Ok(()),
                _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
            }
        };
        let mut born = crate::spawn::spawn(&program, leaf.dir_fd(), &in_leaf).unwrap();
        leaf.spawned();
        assert_eq!(get(&leaf, "cgroup.procs"), born.pid().to_string());
        // A second VMM in it, refused in its setup: reaped, and the first one is untouched.
        let dir = File::open(leaf.path()).unwrap();
        let no = || -> io::Result<()> { Err(io::Error::from_raw_os_error(libc::EACCES)) };
        assert!(crate::spawn::spawn(&program, Some(dir.as_raw_fd()), &no).is_err());
        assert_eq!(get(&leaf, "cgroup.procs"), born.pid().to_string());
        born.start_kill().unwrap();
        assert_eq!(born.wait().await.unwrap(), Some(libc::SIGKILL));
        let path = leaf.path().to_path_buf();
        leaf.finish();
        assert!(!path.exists());
        // A leaf that is gone: no child, and no process outside its limits.
        assert!(crate::spawn::spawn(&program, Some(dir.as_raw_fd()), &|| Ok(())).is_err());

        // cpu.max: two busy loops on one vCPU's quota use about one CPU.
        let mut leaf = tree.create(id, 1, 512).unwrap();
        let mut busy = spawn(&leaf, "while :; do :; done & while :; do :; done");
        leaf.spawned();
        std::thread::sleep(Duration::from_millis(2000));
        let stat = get(&leaf, "cpu.stat");
        let field = |k: &str| -> u64 {
            stat.lines()
                .find_map(|l| l.strip_prefix(k)?.trim().parse().ok())
                .unwrap()
        };
        assert!(field("nr_throttled ") > 5, "{stat}");
        assert!((1_500_000..2_400_000).contains(&field("usage_usec ")), "{stat}");

        // The late clean-up of an older VMM of the same sandbox spares its successor's leaf...
        let old = Leaf {
            tree: tree.clone(),
            path: leaf.path().to_path_buf(),
            ino: leaf.ino + 1,
            open: None,
        };
        old.finish();
        assert_eq!(busy.try_wait().unwrap(), None);
        // ...and a new launch replaces a leaf whose VMM is still there.
        let next = tree.create(id, 1, 512).unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(busy.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_ne!(next.ino, leaf.ino);
        leaf.finish();
        assert!(next.path().exists());

        // memory.max: a process that outgrows it is OOM-killed, the daemon's cgroup untouched.
        let mut next = next;
        write(&next.path().join("memory.max"), "33554432").unwrap();
        let mut hog = spawn(&next, "exec tail /dev/zero");
        next.spawned();
        assert_eq!(hog.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(get(&next, "memory.events").contains("oom_kill 1"));
        // Given up before a spawn: the empty leaf goes with it.
        let p = next.path().to_path_buf();
        drop(next);
        assert!(!p.exists());

        // Reconcile: a leaf (and its process) an earlier daemon left behind.
        let mut left = tree.create(id, 1, 512).unwrap();
        let mut stray = spawn(&left, "exec sleep 60");
        left.spawned();
        std::fs::create_dir(tree.vms.join("not-a-sandbox")).unwrap();
        assert_eq!(tree.remove_stale(), 1);
        assert_eq!(stray.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(!left.path().exists() && tree.vms.join("not-a-sandbox").exists());
        std::fs::remove_dir(tree.vms.join("not-a-sandbox")).unwrap();
    }
}
