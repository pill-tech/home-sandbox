//! Per-VM Landlock confinement of the Firecracker VMM.
//!
//! A VMM already runs as its own uid with an empty capability set. Landlock takes away what that uid could still reach:
//! every world-readable host file, every world-writable directory, the other VMs' files whatever their modes. The parent
//! builds one ruleset per launch ([`VmRuleset::build`]), before the fork, and the child only applies the finished file
//! descriptor ([`restrict_self`]: two system calls, no allocation), so nothing in the `pre_exec` hook of this
//! multi-threaded daemon can deadlock on an allocator lock.
//!
//! What a VMM may open ([`VmRuleset::build`] is the exact list):
//!
//! | Path | Rights |
//! |---|---|
//! | the Firecracker binary | read, execute |
//! | the guest kernel, the EROFS base (its resolved file) | read |
//! | `/dev/null`, `/dev/zero`, `/dev/urandom` | read |
//! | `/dev/kvm`, `/dev/net/tun` | read, write, device ioctls |
//! | the VM's own `upper.ext4` (the file, never its directory) | read, write |
//! | the VM's own run directory | read, write, truncate, list, create and remove regular files and sockets |
//!
//! Opening, executing, listing, creating, removing or renaming any other file is refused with `EACCES`, and nothing is
//! granted to create symlinks, directories or device nodes, or to move a file into or out of the run directory. A
//! Firecracker that is dynamically linked (a development build; the pinned release is a static binary) also gets the system
//! library directories, read and execute, and `/etc/ld.so.cache`.
//!
//! What this does not cover: Landlock's file system rights are about the operations above and nothing else. A VMM can still
//! `connect` to a UNIX socket, by path or in the abstract namespace (no ABI up to 5 restricts either), and use `stat`,
//! `chmod`, `chown` or `utime` on any path. There its uid and the files' modes are what holds.
//!
//! Only file descriptors opened after the restriction are affected: the stdio pipes and `/dev/null` a VMM inherits keep
//! working.

use crate::backend::VmSpec;
use crate::config::ConfineMode;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

/// `LANDLOCK_ACCESS_FS_*` (`linux/landlock.h`).
pub mod access {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    /// ABI 2.
    pub const REFER: u64 = 1 << 13;
    /// ABI 3.
    pub const TRUNCATE: u64 = 1 << 14;
    /// ABI 5.
    pub const IOCTL_DEV: u64 = 1 << 15;
}

use access::*;

const RO: u64 = READ_FILE;
const RX: u64 = READ_FILE | EXECUTE;
const RW: u64 = READ_FILE | WRITE_FILE;
const DEVICE: u64 = RW | IOCTL_DEV;
const RUN_DIR: u64 = RW | TRUNCATE | READ_DIR | REMOVE_FILE | MAKE_REG | MAKE_SOCK;
const LIB_DIR: u64 = RX | READ_DIR;

/// Every file system right this kernel's ABI knows: all of them are handled, so whatever no rule grants is refused. An
/// unknown bit would make `landlock_create_ruleset` fail with `EINVAL`; an ABI newer than 5 adds none we handle.
pub fn handled_access(abi: u32) -> u64 {
    let mut a = (1 << 13) - 1;
    if abi >= 2 {
        a |= REFER;
    }
    if abi >= 3 {
        a |= TRUNCATE;
    }
    if abi >= 5 {
        a |= IOCTL_DEV;
    }
    a
}

const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

/// `struct landlock_ruleset_attr` of ABI 1: its size tells the kernel that no later field is set.
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: RawFd,
}

/// What the running kernel answers to the Landlock version probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiProbe {
    Supported(u32),
    /// Not built in (`ENOSYS`) or not enabled at boot (`EOPNOTSUPP`).
    Unavailable(i32),
    /// Any other answer (e.g. `EPERM` from a seccomp filter around the daemon).
    Error(i32),
}

/// Asks the kernel for its Landlock ABI version. Called once, at startup.
pub fn detect_landlock_abi() -> AbiProbe {
    // SAFETY: a NULL attribute of size 0 with the VERSION flag is the documented version query.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    match u32::try_from(r) {
        Ok(v) if v >= 1 => AbiProbe::Supported(v),
        _ => match errno() {
            e @ (libc::ENOSYS | libc::EOPNOTSUPP) => AbiProbe::Unavailable(e),
            e => AbiProbe::Error(e),
        },
    }
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Whether VMMs are confined, as `/v1/health` reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Landlock {
    /// `SBX_VMM_LANDLOCK=off`.
    #[default]
    Off,
    /// `best-effort` on a kernel without Landlock.
    Unavailable,
    /// Every VMM is confined, or not started.
    Enforced { abi: u32 },
}

impl Landlock {
    /// What `mode` comes to on a kernel that answered `probe`. Only `best-effort` accepts a kernel without Landlock, and
    /// only when the kernel says so itself.
    pub fn resolve(mode: ConfineMode, probe: AbiProbe) -> Result<Landlock, String> {
        let os = |e: i32| io::Error::from_raw_os_error(e);
        match (mode, probe) {
            (ConfineMode::Off, _) => Ok(Landlock::Off),
            (_, AbiProbe::Supported(abi)) => Ok(Landlock::Enforced { abi }),
            (ConfineMode::BestEffort, AbiProbe::Unavailable(_)) => Ok(Landlock::Unavailable),
            (ConfineMode::Enforce, AbiProbe::Unavailable(e)) => Err(format!(
                "SBX_VMM_LANDLOCK=enforce: this kernel has no Landlock ({}); it needs Linux >= 5.13 with `landlock` in \
                 CONFIG_LSM or the lsm= boot parameter. SBX_VMM_LANDLOCK=best-effort runs without it",
                os(e)
            )),
            (_, AbiProbe::Error(e)) => Err(format!("probing the kernel's Landlock ABI: {}", os(e))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Landlock::Off => "off",
            Landlock::Unavailable => "unavailable",
            Landlock::Enforced { .. } => "enforced",
        }
    }

    pub fn abi(&self) -> Option<u32> {
        match self {
            Landlock::Enforced { abi } => Some(*abi),
            _ => None,
        }
    }
}

/// What kind of file a rule expects. Checked on the opened descriptor, so a path that was swapped is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    CharDev,
}

/// A Landlock ruleset for one VMM, and the paths Firecracker must be given for it to match.
#[derive(Debug)]
pub struct VmRuleset {
    fd: OwnedFd,
    /// The guest kernel and the EROFS base with every symlink resolved: the VMM opens exactly the files the rules name.
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
}

impl VmRuleset {
    /// Builds the allow-list of `spec`'s VMM. Any path that is missing, of the wrong kind or (for the VM's own files) a
    /// symlink fails the launch: there is no partial confinement.
    pub fn build(abi: u32, bin: &Path, spec: &VmSpec) -> Result<VmRuleset, String> {
        let canon =
            |p: &Path| std::fs::canonicalize(p).map_err(|e| format!("landlock: {}: {e}", p.display()));
        let (bin, kernel, rootfs) = (canon(bin)?, canon(&spec.kernel)?, canon(&spec.rootfs)?);
        let rs = Ruleset::new(abi)?;
        rs.allow(&bin, Kind::File, RX)?;
        if is_dynamic_elf(&bin)? {
            for d in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
                // Merged-/usr systems have symlinks here, other ones only some of them.
                if let Ok(d) = std::fs::canonicalize(d) {
                    rs.allow(&d, Kind::Dir, LIB_DIR)?;
                }
            }
            if let Ok(c) = std::fs::canonicalize("/etc/ld.so.cache") {
                rs.allow(&c, Kind::File, RO)?;
            }
        }
        rs.allow(&kernel, Kind::File, RO)?;
        rs.allow(&rootfs, Kind::File, RO)?;
        for d in ["/dev/null", "/dev/urandom", "/dev/zero"] {
            rs.allow(Path::new(d), Kind::CharDev, RO)?;
        }
        for d in ["/dev/kvm", "/dev/net/tun"] {
            rs.allow(Path::new(d), Kind::CharDev, DEVICE)?;
        }
        // The VM's uid owns these two: a symlink left there by an earlier, compromised VMM must not widen the rules.
        rs.allow(&spec.upper, Kind::File, RW)?;
        rs.allow(&spec.run_dir, Kind::Dir, RUN_DIR)?;
        Ok(VmRuleset {
            fd: rs.fd,
            kernel,
            rootfs,
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

struct Ruleset {
    fd: OwnedFd,
    handled: u64,
}

impl Ruleset {
    fn new(abi: u32) -> Result<Ruleset, String> {
        let handled = handled_access(abi);
        let attr = RulesetAttr {
            handled_access_fs: handled,
        };
        // SAFETY: attr is a valid struct of the size given; flags 0.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0 as libc::c_uint,
            )
        };
        let fd = RawFd::try_from(r)
            .ok()
            .filter(|fd| *fd >= 0)
            .ok_or_else(|| format!("landlock_create_ruleset: {}", io::Error::last_os_error()))?;
        // SAFETY: a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // The kernel already sets it; Firecracker must never inherit the ruleset, so it is not left to that.
        // SAFETY: fcntl on a descriptor we own.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(format!(
                "landlock ruleset FD_CLOEXEC: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Ruleset { fd, handled })
    }

    /// Grants `rights` (those this ABI handles) on `path`, which must be of `kind` and is never followed when its last
    /// component is a symlink.
    fn allow(&self, path: &Path, kind: Kind, rights: u64) -> Result<(), String> {
        let ctx = |e: &dyn std::fmt::Display| format!("landlock: {}: {e}", path.display());
        let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| ctx(&e))?;
        // SAFETY: c is NUL-terminated.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(ctx(&io::Error::last_os_error()));
        }
        // SAFETY: a fresh descriptor nothing else owns; closed when `f` drops.
        let f = unsafe { File::from_raw_fd(fd) };
        let ft = f.metadata().map_err(|e| ctx(&e))?.file_type();
        let ok = match kind {
            Kind::File => ft.is_file(),
            Kind::Dir => ft.is_dir(),
            Kind::CharDev => ft.is_char_device(),
        };
        if !ok {
            return Err(ctx(&format!("not the expected {kind:?}: refusing")));
        }
        let attr = PathBeneathAttr {
            allowed_access: rights & self.handled,
            parent_fd: f.as_raw_fd(),
        };
        // SAFETY: attr is a valid struct landlock_path_beneath_attr; both descriptors are open.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0 as libc::c_uint,
            )
        };
        if r != 0 {
            return Err(ctx(&format!("landlock_add_rule: {}", io::Error::last_os_error())));
        }
        Ok(())
    }
}

/// Confines the calling thread, for good, to the ruleset `fd`. For the forked child, after its last privileged step:
/// `no_new_privs` is what lets an unprivileged process do this. Async-signal-safe: two system calls, no allocation.
pub fn restrict_self(fd: RawFd) -> io::Result<()> {
    // SAFETY: prctl and landlock_restrict_self take plain integers.
    unsafe {
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
            || libc::syscall(libc::SYS_landlock_restrict_self, fd, 0 as libc::c_uint) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether `bin` is an ELF with a program interpreter (`PT_INTERP`), i.e. needs the system's loader and libraries. A
/// file that is not a 64-bit little-endian ELF is not: it gets no extra rule.
fn is_dynamic_elf(bin: &Path) -> Result<bool, String> {
    use std::os::unix::fs::FileExt;
    const PT_INTERP: u32 = 3;
    let f = File::open(bin).map_err(|e| format!("landlock: {}: {e}", bin.display()))?;
    let mut h = [0u8; 64];
    if f.read_exact_at(&mut h, 0).is_err() || h[..6] != *b"\x7fELF\x02\x01" {
        return Ok(false);
    }
    let phoff = u64::from_le_bytes(h[32..40].try_into().expect("8 bytes"));
    let phentsize = u64::from(u16::from_le_bytes([h[54], h[55]]));
    let phnum = u64::from(u16::from_le_bytes([h[56], h[57]]));
    for i in 0..phnum {
        let mut t = [0u8; 4];
        let off = phoff.saturating_add(i * phentsize);
        f.read_exact_at(&mut t, off)
            .map_err(|e| format!("landlock: {}: program header {i}: {e}", bin.display()))?;
        if u32::from_le_bytes(t) == PT_INTERP {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn handled_rights_never_exceed_the_abi() {
        assert_eq!(handled_access(1), 0x1fff);
        assert_eq!(handled_access(2), 0x3fff);
        assert_eq!(handled_access(3), 0x7fff);
        assert_eq!(handled_access(4), 0x7fff);
        assert_eq!(handled_access(5), 0xffff);
        assert_eq!(handled_access(99), 0xffff);
    }

    #[test]
    fn modes_resolve_against_the_kernel() {
        use ConfineMode::*;
        let r = Landlock::resolve;
        assert_eq!(
            r(Enforce, AbiProbe::Supported(4)),
            Ok(Landlock::Enforced { abi: 4 })
        );
        assert_eq!(
            r(BestEffort, AbiProbe::Supported(1)),
            Ok(Landlock::Enforced { abi: 1 })
        );
        for e in [libc::ENOSYS, libc::EOPNOTSUPP] {
            assert!(r(Enforce, AbiProbe::Unavailable(e))
                .unwrap_err()
                .contains("SBX_VMM_LANDLOCK=enforce"));
            assert_eq!(r(BestEffort, AbiProbe::Unavailable(e)), Ok(Landlock::Unavailable));
        }
        // Best effort accepts "no Landlock", never "something is wrong".
        assert!(r(BestEffort, AbiProbe::Error(libc::EPERM)).is_err());
        assert_eq!(r(Off, AbiProbe::Error(libc::EPERM)), Ok(Landlock::Off));
        assert_eq!(Landlock::Enforced { abi: 4 }.abi(), Some(4));
        assert_eq!(
            (Landlock::Unavailable.as_str(), Landlock::Off.as_str()),
            ("unavailable", "off")
        );
    }

    /// The kernel's ABI; `None` skips a test on a kernel without Landlock, unless `SBX_TEST_REQUIRE_LANDLOCK` is set.
    fn abi() -> Option<u32> {
        match detect_landlock_abi() {
            AbiProbe::Supported(v) => Some(v),
            other => {
                assert!(
                    std::env::var_os("SBX_TEST_REQUIRE_LANDLOCK").is_none(),
                    "{other:?}"
                );
                eprintln!("skipped: no Landlock on this kernel ({other:?})");
                None
            }
        }
    }

    /// Two VMs' files under one pool, as storage.rs lays them out.
    struct Pool {
        _t: tempfile::TempDir,
        root: PathBuf,
        spec: VmSpec,
    }

    fn pool() -> Pool {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        for d in ["@vms/a", "@vms/b", "run/a", "run/b", "@bases/.store"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "@vms/a/upper.ext4",
            "@vms/b/upper.ext4",
            "run/b/fc.sock",
            "vmlinux",
            "@bases/.store/1.erofs",
            "@bases/.store/2.erofs",
        ] {
            std::fs::write(root.join(f), "data").unwrap();
        }
        symlink(".store/1.erofs", root.join("@bases/base.erofs")).unwrap();
        let spec = VmSpec {
            id: "sbx_a".into(),
            vcpu: 1,
            mem_mib: 512,
            kernel: root.join("vmlinux"),
            boot_args: String::new(),
            rootfs: root.join("@bases/base.erofs"),
            upper: root.join("@vms/a/upper.ext4"),
            tap: "sbx-a".into(),
            mac: String::new(),
            cid: 3,
            run_dir: root.join("run/a"),
            uid: 1,
            gid: 1,
            kvm_gid: None,
            free_page_reporting: false,
        };
        Pool { _t: t, root, spec }
    }

    /// [`VmRuleset::build`] where `/dev/kvm` or `/dev/net/tun` may be missing (CI containers): the same rules without
    /// those two.
    fn ruleset(abi: u32, bin: &Path, spec: &VmSpec) -> Option<VmRuleset> {
        if !(Path::new("/dev/kvm").exists() && Path::new("/dev/net/tun").exists()) {
            assert!(
                std::env::var_os("SBX_TEST_REQUIRE_LANDLOCK").is_none(),
                "no /dev/kvm or /dev/net/tun"
            );
            eprintln!("skipped: no /dev/kvm or /dev/net/tun here");
            return None;
        }
        Some(VmRuleset::build(abi, bin, spec).unwrap())
    }

    const OPS: &str = "SBX_TEST_CONFINED_OPS";

    /// Not a test of its own: what the confined child of [`confined`] runs, one `op=path` per line.
    #[test]
    #[ignore = "helper: runs inside the confined child"]
    fn confined_child() {
        use std::fs;
        let Ok(ops) = std::env::var(OPS) else { return };
        for l in ops.lines() {
            let (op, path) = l.split_once('=').unwrap();
            let opt = |w: bool| OpenOptions::new().read(true).write(w).open(path).map(|_| ());
            use std::fs::OpenOptions;
            let r = match op {
                "read" => fs::read(path).map(|_| ()),
                "rw" => opt(true),
                "opendev" => opt(false),
                "create" => fs::write(path, "x"),
                "append" => OpenOptions::new()
                    .append(true)
                    .open(path)
                    .and_then(|mut f| io::Write::write_all(&mut f, b"x")),
                "truncate" => OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(path)
                    .map(|_| ()),
                "list" => fs::read_dir(path).map(|_| ()),
                "unlink" => fs::remove_file(path),
                "mkdir" => fs::create_dir(path),
                "symlink" => symlink("/etc/passwd", path),
                "socket" => std::os::unix::net::UnixListener::bind(path).map(|_| ()),
                "rename" => {
                    let (a, b) = path.split_once(':').unwrap();
                    fs::rename(a, b)
                }
                "exec" => Command::new(path).status().map(|_| ()),
                "nofd" => match fs::read_link(format!("/proc/self/fd/{path}")) {
                    // Landlock does not cover readlink: a descriptor that leaked would be named here.
                    Ok(t) if t.to_string_lossy().contains("landlock") => {
                        Err(io::Error::from_raw_os_error(libc::EEXIST))
                    }
                    _ => Ok(()),
                },
                _ => panic!("{op}"),
            };
            println!(
                "\nRESULT {l} {}",
                r.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
            );
        }
    }

    /// Runs `ops` in a child confined to `rs` exactly as a VMM is (`restrict_self` in `pre_exec`, then exec of the one
    /// binary the rules allow, here this test binary). Returns each op's errno, 0 for success.
    fn confined(rs: &VmRuleset, ops: &[String]) -> HashMap<String, i32> {
        let fd = rs.as_raw_fd();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            "confinement::tests::confined_child",
        ])
        .env(OPS, ops.join("\n"))
        .stdin(Stdio::null());
        // SAFETY: restrict_self is two system calls.
        unsafe { cmd.pre_exec(move || restrict_self(fd)) };
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let res: HashMap<String, i32> = text
            .lines()
            .filter_map(|l| l.strip_prefix("RESULT ")?.rsplit_once(' '))
            .map(|(k, v)| (k.to_string(), v.parse().unwrap()))
            .collect();
        assert_eq!(
            res.len(),
            ops.len(),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        res
    }

    #[test]
    fn a_vmm_reaches_its_own_files_and_nothing_else() {
        let Some(abi) = abi() else { return };
        let p = pool();
        let exe = std::env::current_exe().unwrap();
        let Some(rs) = ruleset(abi, &exe, &p.spec) else {
            return;
        };
        assert_eq!(
            rs.rootfs,
            p.root.join("@bases/.store/1.erofs"),
            "the base is resolved"
        );
        // SAFETY: fcntl on an open descriptor.
        let flags = unsafe { libc::fcntl(rs.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);

        let at = |f: &str| p.root.join(f).display().to_string();
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(tmp.path(), std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        let world = tmp.path().join("x").display().to_string();
        let ok = [
            format!("read={}", at("vmlinux")),
            format!("read={}", at("@bases/.store/1.erofs")),
            format!("rw={}", at("@vms/a/upper.ext4")),
            format!("append={}", at("@vms/a/upper.ext4")),
            format!("create={}", at("run/a/f")),
            format!("truncate={}", at("run/a/f")),
            format!("list={}", at("run/a")),
            format!("rename={}:{}", at("run/a/f"), at("run/a/g")),
            format!("unlink={}", at("run/a/g")),
            format!("socket={}", at("run/a/v.sock")),
            format!("unlink={}", at("run/a/v.sock")),
            "opendev=/dev/null".into(),
            "opendev=/dev/zero".into(),
            "opendev=/dev/urandom".into(),
            format!("nofd={}", rs.as_raw_fd()),
        ];
        let mut denied = vec![
            // A sibling VM.
            format!("read={}", at("@vms/b/upper.ext4")),
            format!("rw={}", at("@vms/b/upper.ext4")),
            format!("list={}", at("run/b")),
            format!("read={}", at("run/b/fc.sock")),
            format!("create={}", at("run/b/f")),
            format!("unlink={}", at("run/b/fc.sock")),
            // The pool around its own files.
            format!("list={}", at("@vms")),
            format!("create={}", at("@vms/f")),
            format!("create={}", at("@vms/a/f")),
            format!("unlink={}", at("@vms/a/upper.ext4")),
            format!("list={}", at("@bases")),
            format!("read={}", at("@bases/.store/2.erofs")),
            // Read-only stays read-only.
            format!("rw={}", at("@bases/.store/1.erofs")),
            format!("rw={}", at("vmlinux")),
            "rw=/dev/null".into(),
            // The host.
            "read=/etc/passwd".into(),
            "read=/etc/hostname".into(),
            "read=/proc/self/environ".into(),
            "read=/proc/1/cmdline".into(),
            "list=/".into(),
            "list=/etc".into(),
            "list=/tmp".into(),
            format!("create={world}"),
            "exec=/bin/sh".into(),
            // What its run dir does not give it.
            format!("mkdir={}", at("run/a/d")),
            format!("symlink={}", at("run/a/l")),
        ];
        if abi >= 3 {
            denied.push(format!("truncate={}", at("@vms/a/upper.ext4")));
        }
        let ops: Vec<String> = ok.iter().chain(&denied).cloned().collect();
        let res = confined(&rs, &ops);
        for o in &ok {
            assert_eq!(res[o], 0, "{o}");
        }
        for o in &denied {
            assert_eq!(res[o], libc::EACCES, "{o}");
        }
        // Moving a file out of (or into) the run dir: EXDEV, as across mounts, or EACCES.
        std::fs::write(p.root.join("run/a/h"), "x").unwrap();
        let mv = format!("rename={}:{}", at("run/a/h"), at("run/b/h"));
        let e = confined(&rs, std::slice::from_ref(&mv))[&mv];
        assert!([libc::EACCES, libc::EXDEV].contains(&e), "{mv}: {e}");
        // The parent itself is not confined.
        std::fs::read("/etc/passwd").unwrap();
    }

    #[test]
    fn a_path_that_is_missing_or_swapped_fails_closed() {
        let Some(abi) = abi() else { return };
        let exe = std::env::current_exe().unwrap();
        let p = pool();
        if ruleset(abi, &exe, &p.spec).is_none() {
            return;
        }
        let refused = |change: &dyn Fn(&Pool)| {
            let p = pool();
            change(&p);
            VmRuleset::build(abi, &exe, &p.spec).unwrap_err()
        };
        for f in ["vmlinux", "@bases/.store/1.erofs", "@vms/a/upper.ext4"] {
            let e = refused(&|p| std::fs::remove_file(p.root.join(f)).unwrap());
            assert!(e.contains("No such file"), "{f}: {e}");
        }
        let e = refused(&|p| std::fs::remove_dir(p.root.join("run/a")).unwrap());
        assert!(e.contains("No such file"), "{e}");
        // The VM's uid owns its upper and run dir: a symlink there never widens the rules.
        let e = refused(&|p| {
            std::fs::remove_file(p.root.join("@vms/a/upper.ext4")).unwrap();
            symlink(p.root.join("@vms/b/upper.ext4"), p.root.join("@vms/a/upper.ext4")).unwrap();
        });
        assert!(e.contains("not the expected File"), "{e}");
        let e = refused(&|p| {
            std::fs::remove_dir(p.root.join("run/a")).unwrap();
            symlink(p.root.join("run/b"), p.root.join("run/a")).unwrap();
        });
        assert!(e.contains("not the expected Dir"), "{e}");
        assert!(VmRuleset::build(abi, Path::new("/nonexistent/firecracker"), &p.spec).is_err());
    }

    #[test]
    fn dynamic_binaries_are_recognised() {
        assert!(is_dynamic_elf(&std::env::current_exe().unwrap()).unwrap());
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        assert!(!is_dynamic_elf(&f).unwrap());
        // A static ELF: one PT_LOAD header.
        let mut b = vec![0u8; 64 + 56];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        b[32] = 64;
        b[54] = 56;
        b[56] = 1;
        b[64] = 1;
        std::fs::write(&f, &b).unwrap();
        assert!(!is_dynamic_elf(&f).unwrap());
        b[64] = 3;
        std::fs::write(&f, &b).unwrap();
        assert!(is_dynamic_elf(&f).unwrap());
        // A truncated header table is an error, not "static".
        b[64] = 1;
        b[56] = 9;
        std::fs::write(&f, &b).unwrap();
        assert!(is_dynamic_elf(&f).is_err());
    }
}
