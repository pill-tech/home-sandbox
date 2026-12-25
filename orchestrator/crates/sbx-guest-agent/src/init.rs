//! PID 1 of a base built from an OCI image: what `guest/rootfs/sbin/sbx-init` does in the stock bases, without needing
//! a shell, `mount`, `ip`, `sysctl` or `tini` in the image (a distroless or `scratch` one has none of them). The agent's
//! binary runs as it when it is started as `sbx-init` (the base's `/sbin/sbx-init` is a hard link to it) or with
//! `--init`. The two must keep giving a guest the same environment.
//!
//! Stage 1, on the read-only EROFS root: `/dev`, `/proc`, what the image says about running it ([`OciRuntime`], read
//! here because nothing can have changed it here), `/sys`, the per-VM ext4 disk `/dev/vdb` at `/mnt/rw`, an OverlayFS
//! root over it, `pivot_root` into that. Stage 2: the other mounts, `/etc/hosts`, `eth0` from the kernel's
//! `ip=` argument, `/etc/sysctl.d`, the file limit. Stage 3: supervise the agent and reap every orphan.
//!
//! The agent is started from this process's own executable, the base's read-only copy, never from the overlay: a user who
//! may write to its directory cannot put another program in its place.
//!
//! A failure in stage 1 (an unusable `oci-runtime.json` included) or of a mount stage 2 cannot do without ends the VM;
//! everything else is only logged.

use crate::oci_runtime::{OciRuntime, RUNTIME_PATH};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const AGENT: &str = "/usr/local/bin/sbx-guest-agent";
const DEFAULT_MTU: u32 = 1380;
const NOFILE: u64 = 65536;

/// Whether this invocation is PID 1's: started as `sbx-init`, or `--init` as the first argument.
pub fn wanted(argv0: Option<&str>, first: Option<&str>) -> bool {
    argv0.and_then(|a| a.rsplit('/').next()) == Some("sbx-init") || first == Some("--init")
}

fn log(m: impl std::fmt::Display) {
    // Never `eprintln!`: it panics when stderr is gone, and PID 1 must not.
    let _ = writeln!(io::stderr(), "sbx-init: {m}");
}

type Res<T> = Result<T, String>;

fn cs(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

fn os<T>(what: &str, r: io::Result<T>) -> Res<T> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn mount(src: &str, dst: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    let (s, d, t, o) = (cs(src), cs(dst), cs(fstype), cs(data));
    // SAFETY: mount(2) with NUL-terminated strings.
    check(unsafe { libc::mount(s.as_ptr(), d.as_ptr(), t.as_ptr(), flags, o.as_ptr().cast()) })
}

/// [`mount`], where being mounted there already is fine.
fn mount_once(src: &str, dst: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    match mount(src, dst, fstype, flags, data) {
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        r => r,
    }
}

fn mkdir_p(p: &str) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o755).create(p)
}

/// Whether something is mounted on `p` (its device differs from its parent's).
fn is_mountpoint(p: &str) -> bool {
    let parent = Path::new(p).parent().unwrap_or(Path::new("/"));
    matches!((fs::metadata(p), fs::metadata(parent)), (Ok(a), Ok(b)) if a.dev() != b.dev())
}

/// Point fds 0, 1 and 2 at `path`.
fn pin_stdio(path: &str) -> io::Result<()> {
    let f = fs::OpenOptions::new().read(true).write(true).open(path)?;
    for fd in 0..3 {
        // SAFETY: dup2 on valid fds.
        if unsafe { libc::dup2(f.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if f.as_raw_fd() < 3 {
        // It is one of them now: closing it would undo that.
        std::mem::forget(f);
    }
    Ok(())
}

/// What the base says about running commands in it: `Ok(None)` only when it has no such file.
fn runtime(path: &Path) -> Res<Option<OciRuntime>> {
    OciRuntime::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn stage1() -> Res<Option<OciRuntime>> {
    let _ = mount("devtmpfs", "/dev", "devtmpfs", 0, "");
    os("mount /proc", mount_once("proc", "/proc", "proc", 0, ""))?;
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    // Without a console the kernel starts init with fds 0 to 2 closed: the next files opened would take their place and
    // get stray log lines.
    let console = cmdline
        .split_ascii_whitespace()
        .any(|a| a.starts_with("console="));
    if !(console && pin_stdio("/dev/console").is_ok()) {
        os("open /dev/null", pin_stdio("/dev/null"))?;
    }
    // `/` is still the read-only base.
    let rt = runtime(Path::new(RUNTIME_PATH))?;
    os("mount /sys", mount_once("sysfs", "/sys", "sysfs", 0, ""))?;
    os(
        "mount the upper disk /dev/vdb",
        mount("/dev/vdb", "/mnt/rw", "ext4", libc::MS_NOATIME, ""),
    )?;
    for d in ["upper", "work", "docker", "containerd"] {
        os("upper layout", mkdir_p(&format!("/mnt/rw/{d}")))?;
    }
    os("bind lower", mount("/", "/mnt/lower", "", libc::MS_BIND, ""))?;
    os(
        "mount the overlay root",
        mount(
            "overlay",
            "/mnt/root",
            "overlay",
            0,
            "lowerdir=/mnt/lower,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work",
        ),
    )?;
    for d in ["/mnt/root/.oldroot", "/mnt/root/mnt/rw"] {
        os(d, mkdir_p(d))?;
    }
    for m in ["/dev", "/proc", "/sys", "/mnt/rw"] {
        os(m, mount(m, &format!("/mnt/root{m}"), "", libc::MS_MOVE, ""))?;
    }
    os("chdir", std::env::set_current_dir("/mnt/root"))?;
    // SAFETY: pivot_root, chroot and umount2 with NUL-terminated paths.
    unsafe {
        let r = libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".oldroot".as_ptr());
        os("pivot_root", check(r as libc::c_int))?;
        os("chroot", check(libc::chroot(c".".as_ptr())))?;
        os("chdir", std::env::set_current_dir("/"))?;
        if let Err(e) = check(libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH)) {
            log(format!("unmounting the old root: {e}"));
        }
    }
    Ok(rt)
}

fn stage2(rt: Option<&OciRuntime>) -> Res<()> {
    const NSDEV: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if !is_mountpoint("/run") {
        os("mount /run", mount("tmpfs", "/run", "tmpfs", NSDEV, "mode=0755"))?;
    }
    for d in ["/dev/pts", "/dev/shm", "/sys/fs/cgroup"] {
        let _ = mkdir_p(d);
    }
    if !is_mountpoint("/dev/pts") {
        os(
            "mount /dev/pts",
            mount("devpts", "/dev/pts", "devpts", 0, "gid=5,mode=620,ptmxmode=666"),
        )?;
    }
    if !is_mountpoint("/dev/shm") {
        os(
            "mount /dev/shm",
            mount("tmpfs", "/dev/shm", "tmpfs", NSDEV, "mode=1777"),
        )?;
    }
    dev_links(Path::new("/dev"));
    if !is_mountpoint("/sys/fs/cgroup") {
        os(
            "mount cgroup2",
            mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, "nsdelegate"),
        )?;
    }
    // A kernel without it has no such directory.
    let binfmt = "/proc/sys/fs/binfmt_misc";
    if Path::new(binfmt).is_dir() {
        let r = mount_once("binfmt_misc", binfmt, "binfmt_misc", NSDEV | libc::MS_NOEXEC, "");
        if let Err(e) = r {
            log(format!("binfmt_misc: {e}"));
        }
    }
    for d in ["docker", "containerd"] {
        let at = format!("/var/lib/{d}");
        os(&at, mkdir_p(&at))?;
        os(&at, mount(&format!("/mnt/rw/{d}"), &at, "", libc::MS_BIND, ""))?;
    }
    let fresh = !Path::new("/workspace").exists();
    os("/workspace", mkdir_p("/workspace"))?;
    if let Some(rt) = rt {
        give_dirs(rt, Path::new("/workspace"), fresh);
    }
    // SAFETY: sethostname reads 3 bytes.
    if let Err(e) = check(unsafe { libc::sethostname(c"sbx".as_ptr(), 3) }) {
        log(format!("hostname: {e}"));
    }
    let _ = mkdir_p("/etc");
    if let Err(e) = hosts(Path::new("/etc/hosts")) {
        log(format!("/etc/hosts: {e}"));
    }
    if let Err(e) = network(&NetArgs::parse(&cmdline)) {
        log(format!("network: {e}"));
    }
    sysctls(Path::new("/etc/sysctl.d"), Path::new("/proc/sys"));
    nofile(NOFILE);
    Ok(())
}

/// Let the image's user write where its commands start: `workspace` when nobody has claimed it yet, and the working
/// directory when it had to be made.
fn give_dirs(rt: &OciRuntime, workspace: &Path, fresh: bool) {
    let Some(user) = rt.drop_to() else { return };
    let give = |p: &Path| {
        if let Err(e) = std::os::unix::fs::lchown(p, Some(user.uid), Some(user.gid)) {
            log(format!("chown {}: {e}", p.display()));
        }
    };
    if fresh || is_unclaimed(workspace) {
        give(workspace);
    }
    let wd = Path::new(&rt.working_dir);
    if wd.is_absolute() && !wd.exists() {
        match mkdir_p(&rt.working_dir) {
            Ok(()) => give(wd),
            Err(e) => log(format!("{}: {e}", wd.display())),
        }
    }
}

/// An empty `0755` directory of root's.
fn is_unclaimed(p: &Path) -> bool {
    let plain = fs::symlink_metadata(p).is_ok_and(|m| {
        m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.permissions().mode() & 0o7777 == 0o755
    });
    plain && fs::read_dir(p).is_ok_and(|mut d| d.next().is_none())
}

/// `/dev/fd` and `/dev/std{in,out,err}`, which udev would make. A device node or directory there is left alone.
fn dev_links(dev: &Path) {
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let p = dev.join(name);
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.is_symlink() && fs::read_link(&p).is_ok_and(|t| t == Path::new(target)) {
                continue;
            }
            if !m.is_symlink() && !m.is_file() {
                continue;
            }
            let _ = fs::remove_file(&p);
        }
        if let Err(e) = std::os::unix::fs::symlink(target, &p) {
            log(format!("{}: {e}", p.display()));
        }
    }
}

/// Whether a line of an `/etc/hosts` maps `127.0.0.1` to `localhost`.
fn maps_localhost(line: &str) -> bool {
    let mut f = line.split('#').next().unwrap_or("").split_ascii_whitespace();
    f.next() == Some("127.0.0.1") && f.any(|n| n == "localhost")
}

/// Give `path` the localhost lines unless it maps localhost already; what it has is kept.
fn hosts(path: &Path) -> io::Result<()> {
    const LINES: &str = "127.0.0.1 localhost sbx\n::1 localhost ip6-localhost ip6-loopback\n";
    let have = fs::read(path).unwrap_or_default();
    if String::from_utf8_lossy(&have).lines().any(maps_localhost) {
        return Ok(());
    }
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o644)
        .open(path)?;
    if have.is_empty() {
        f.set_permissions(fs::Permissions::from_mode(0o644))?;
    } else if have.last() != Some(&b'\n') {
        f.write_all(b"\n")?;
    }
    f.write_all(LINES.as_bytes())
}

/// The network the kernel command line describes.
#[derive(Debug, PartialEq, Eq)]
struct NetArgs {
    /// `(address, gateway, netmask, DNS server)`.
    ip: Option<(Ipv4Addr, Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>)>,
    mtu: u32,
}

impl NetArgs {
    /// `ip=<client>::<gateway>:<netmask>::eth0:off:<dns>` and `sbx.mtu=<mtu>`; the last of each counts.
    fn parse(cmdline: &str) -> NetArgs {
        let mut n = NetArgs {
            ip: None,
            mtu: DEFAULT_MTU,
        };
        for a in cmdline.split_ascii_whitespace() {
            if let Some(v) = a.strip_prefix("ip=") {
                let f: Vec<&str> = v.split(':').collect();
                let at = |i: usize| f.get(i).and_then(|s| s.parse::<Ipv4Addr>().ok());
                n.ip = match (at(0), at(2), at(3)) {
                    (Some(ip), Some(gw), Some(mask)) => Some((ip, gw, mask, at(7))),
                    _ => None,
                };
            } else if let Some(m) = a.strip_prefix("sbx.mtu=").and_then(|v| v.parse().ok()) {
                n.mtu = m;
            }
        }
        n
    }
}

/// `struct ifreq`: a name and a 24-byte union.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    data: [u8; 24],
}

/// `struct rtentry` (64-bit), the fields an added default route needs named.
#[repr(C)]
struct RtEntry {
    pad1: libc::c_ulong,
    dst: [u8; 16],
    gateway: [u8; 16],
    genmask: [u8; 16],
    flags: libc::c_ushort,
    pad2: libc::c_short,
    pad3: libc::c_ulong,
    pad4: usize,
    metric: libc::c_short,
    dev: *const libc::c_char,
    mtu: libc::c_ulong,
    window: libc::c_ulong,
    irtt: libc::c_ushort,
}

const SIOCADDRT: u32 = 0x890B;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCSIFNETMASK: u32 = 0x891C;
const SIOCSIFMTU: u32 = 0x8922;

/// An IPv4 `struct sockaddr`.
fn sockaddr(ip: Ipv4Addr) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&ip.octets());
    b
}

fn if_ioctl(sock: &std::net::UdpSocket, iface: &str, req: u32, data: &[u8]) -> io::Result<[u8; 24]> {
    let mut r = IfReq {
        name: [0; 16],
        data: [0; 24],
    };
    r.name[..iface.len()].copy_from_slice(iface.as_bytes());
    r.data[..data.len()].copy_from_slice(data);
    // SAFETY: every request used here reads or writes one ifreq.
    check(unsafe { libc::ioctl(sock.as_raw_fd(), req as _, &mut r) })?;
    Ok(r.data)
}

fn link_up(sock: &std::net::UdpSocket, iface: &str) -> io::Result<()> {
    let d = if_ioctl(sock, iface, SIOCGIFFLAGS, &[])?;
    let flags = i16::from_ne_bytes([d[0], d[1]]) | (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    if_ioctl(sock, iface, SIOCSIFFLAGS, &flags.to_ne_bytes()).map(|_| ())
}

fn network(n: &NetArgs) -> Res<()> {
    // Any IPv4 socket carries these requests; unbound, so it needs no interface yet.
    // SAFETY: a plain socket call; the fd is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", io::Error::last_os_error()));
    }
    // SAFETY: see above.
    let sock: std::net::UdpSocket = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
    if let Err(e) = link_up(&sock, "lo") {
        log(format!("lo: {e}"));
    }
    let Some((ip, gw, mask, dns)) = n.ip else {
        log("no ip=: eth0 left down");
        return Ok(());
    };
    const IF: &str = "eth0";
    os("eth0", if_ioctl(&sock, IF, SIOCGIFFLAGS, &[]))?;
    if let Err(e) = if_ioctl(&sock, IF, SIOCSIFMTU, &(n.mtu as i32).to_ne_bytes()) {
        log(format!("eth0 mtu {}: {e}", n.mtu));
    }
    os("eth0 address", if_ioctl(&sock, IF, SIOCSIFADDR, &sockaddr(ip)))?;
    os(
        "eth0 netmask",
        if_ioctl(&sock, IF, SIOCSIFNETMASK, &sockaddr(mask)),
    )?;
    os("eth0 up", link_up(&sock, IF))?;
    let any = sockaddr(Ipv4Addr::UNSPECIFIED);
    let mut rt = RtEntry {
        pad1: 0,
        dst: any,
        gateway: sockaddr(gw),
        genmask: any,
        flags: (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort,
        pad2: 0,
        pad3: 0,
        pad4: 0,
        metric: 0,
        dev: c"eth0".as_ptr(),
        mtu: 0,
        window: 0,
        irtt: 0,
    };
    // SAFETY: SIOCADDRT reads one rtentry; its device name is a static string.
    match check(unsafe { libc::ioctl(sock.as_raw_fd(), SIOCADDRT as _, &mut rt) }) {
        Err(e) if e.raw_os_error() != Some(libc::EEXIST) => return Err(format!("default route: {e}")),
        _ => {}
    }
    // The image's own may be a link to a resolver that does not run here.
    let _ = fs::remove_file("/etc/resolv.conf");
    if let Some(d) = dns {
        os(
            "/etc/resolv.conf",
            fs::write("/etc/resolv.conf", format!("nameserver {d}\noptions edns0\n")),
        )?;
    }
    log(format!("eth0 {ip}/{mask} gw {gw} mtu {}", n.mtu));
    Ok(())
}

/// `key = value` lines of one `sysctl.d` file, each key as its path under `/proc/sys`.
fn parse_sysctl(body: &str) -> Vec<(String, String)> {
    body.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with(['#', ';']) {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            let k = k.trim().trim_start_matches('-').trim();
            // `net.ipv4.x`, or `net/ipv4/x` where a name holds a dot.
            let sep = k.find(['.', '/']).map(|i| k.as_bytes()[i]);
            let path: String = match sep {
                Some(b'.') => k
                    .chars()
                    .map(|c| match c {
                        '.' => '/',
                        '/' => '.',
                        c => c,
                    })
                    .collect(),
                _ => k.to_string(),
            };
            let ok = !path.is_empty()
                && !path.starts_with('/')
                && path.split('/').all(|c| !matches!(c, "" | "." | ".."));
            ok.then(|| (path, v.trim().to_string()))
        })
        .collect()
}

/// Apply `dir/*.conf` in name order.
fn sysctls(dir: &Path, proc_sys: &Path) {
    let mut files: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "conf"))
        .collect();
    files.sort();
    for f in files {
        let body = fs::read(&f).unwrap_or_default();
        for (k, v) in parse_sysctl(&String::from_utf8_lossy(&body)) {
            let set = fs::OpenOptions::new()
                .write(true)
                .open(proc_sys.join(&k))
                .and_then(|mut w| w.write_all(v.as_bytes()));
            if let Err(e) = set {
                log(format!("sysctl {k} ({}): {e}", f.display()));
            }
        }
    }
}

/// Raise the open-file limits to `want`; never lower either.
fn nofile(want: u64) {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit with a valid rlimit.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
            return;
        }
        r.rlim_max = r.rlim_max.max(want as libc::rlim_t);
        r.rlim_cur = r.rlim_cur.max(want as libc::rlim_t);
        if let Err(e) = check(libc::setrlimit(libc::RLIMIT_NOFILE, &r)) {
            log(format!("nofile {want}: {e}"));
        }
    }
}

fn spawn_agent(rt: Option<&OciRuntime>) -> io::Result<i32> {
    // Resolved in the child, whose executable is still this one.
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0(AGENT)
        .args(["--sync-root", "/workspace"])
        .env_clear()
        .env("PATH", crate::BASE_PATH);
    if let Some(rt) = rt {
        cmd.arg("--oci-runtime-stdin").stdin(Stdio::from(rt.to_memfd()?));
    }
    // SAFETY: open, write and close between fork and exec, on static data.
    unsafe {
        cmd.pre_exec(|| {
            // The agent may hold a freeze of the disk: never the OOM killer's pick.
            let fd = libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                let _ = libc::write(fd, b"-1000".as_ptr().cast(), 5);
                libc::close(fd);
            }
            Ok(())
        })
    };
    // The handle is dropped, not waited on: `supervise` reaps every child, this one too.
    cmd.spawn().map(|c| c.id() as i32)
}

/// Keep the agent running and reap everything that ends, forever.
fn supervise(rt: Option<&OciRuntime>) -> ! {
    let pause = Duration::from_secs(1);
    loop {
        let agent = match spawn_agent(rt) {
            Ok(p) => p,
            Err(e) => {
                log(format!("{AGENT}: {e}"));
                std::thread::sleep(pause);
                continue;
            }
        };
        log("ready");
        loop {
            let mut st = 0;
            // SAFETY: waitpid with a valid status pointer.
            let p = unsafe { libc::waitpid(-1, &mut st, 0) };
            if p == agent {
                log(format!("sbx-guest-agent exited ({st:#x}); restarting"));
                break;
            }
            if p < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                // No child left at all: the agent is gone too.
                break;
            }
        }
        std::thread::sleep(pause);
    }
}

fn fatal(m: String) -> ! {
    log(format!("FATAL: {m}"));
    std::thread::sleep(Duration::from_secs(2));
    let _ = fs::write("/proc/sysrq-trigger", "b");
    // SAFETY: reboot(2) without pointers.
    unsafe { libc::reboot(libc::RB_AUTOBOOT) };
    std::process::exit(1)
}

/// Run as PID 1; never returns there. Refused anywhere else: it would remount the machine it is started on.
pub fn main() -> u8 {
    if std::process::id() != 1 {
        log("only runs as PID 1 of a sandbox VM");
        return 2;
    }
    match stage1().and_then(|rt| stage2(rt.as_ref()).map(|()| rt)) {
        Ok(rt) => supervise(rt.as_ref()),
        Err(e) => fatal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_init_only_when_started_as_it() {
        for (a, f, want) in [
            (Some("/sbin/sbx-init"), None, true),
            (Some("sbx-init"), Some("x"), true),
            (Some("/usr/local/bin/sbx-guest-agent"), Some("--init"), true),
            (Some("/usr/local/bin/sbx-guest-agent"), Some("--sync-root"), false),
            (Some("/sbx-init/agent"), None, false),
            (None, None, false),
        ] {
            assert_eq!(wanted(a, f), want, "{a:?} {f:?}");
        }
        assert_eq!(main(), 2, "not PID 1");
    }

    #[test]
    fn only_a_missing_runtime_file_means_no_image() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("oci-runtime.json");
        assert_eq!(runtime(&p), Ok(None));
        let rt = OciRuntime {
            schema_version: crate::oci_runtime::SCHEMA_VERSION,
            uid: 65532,
            ..Default::default()
        };
        fs::write(&p, serde_json::to_vec(&rt).unwrap()).unwrap();
        assert_eq!(runtime(&p), Ok(Some(rt)));
        for bad in ["", "{", "{}", "null"] {
            fs::write(&p, bad).unwrap();
            let e = runtime(&p).expect_err(bad);
            assert!(e.contains("oci-runtime.json"), "{e}");
        }
    }

    #[test]
    fn the_command_line_gives_the_network() {
        // As home-sandboxd's `boot_args` writes it.
        let n = NetArgs::parse(
            "8250.nr_uarts=0 quiet reboot=k init=/sbin/sbx-init init_on_free=0 \
             ip=10.200.0.10::10.200.0.1:255.255.0.0::eth0:off:10.64.0.1 sbx.mtu=1400\n",
        );
        let a = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            n,
            NetArgs {
                ip: Some((
                    a("10.200.0.10"),
                    a("10.200.0.1"),
                    a("255.255.0.0"),
                    Some(a("10.64.0.1"))
                )),
                mtu: 1400,
            }
        );
        let n = NetArgs::parse("ip=10.0.0.2::10.0.0.1:255.0.0.0::eth0:off sbx.mtu=x");
        assert_eq!((n.mtu, n.ip.unwrap().3), (DEFAULT_MTU, None));
        for none in ["", "quiet", "ip=dhcp", "ip=", "ip=10.0.0.2"] {
            assert_eq!(NetArgs::parse(none).ip, None, "{none:?}");
        }
    }

    #[test]
    fn kernel_structs_have_the_kernels_layout() {
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
        assert_eq!(std::mem::size_of::<RtEntry>(), 120);
        assert_eq!(std::mem::offset_of!(RtEntry, flags), 56);
        assert_eq!(std::mem::offset_of!(RtEntry, dev), 88);
        let s = sockaddr("10.200.0.1".parse().unwrap());
        assert_eq!((&s[2..8], &s[8..]), (&[0, 0, 10, 200, 0, 1][..], &[0u8; 8][..]));
    }

    /// The same cases `guest/build-oss-bases.sh` runs the shell init's `hosts` on.
    #[test]
    fn hosts_gets_localhost_once() {
        let want = "127.0.0.1 localhost sbx\n::1 localhost ip6-localhost ip6-loopback\n";
        let d = tempfile::tempdir().unwrap();
        for (body, after) in [
            (None, want.to_string()),
            (Some(""), want.to_string()),
            (
                Some("10.0.0.9 db\n127.0.0.1\tmybox localhost # mine\n"),
                "10.0.0.9 db\n127.0.0.1\tmybox localhost # mine\n".into(),
            ),
            (
                Some("#127.0.0.1 localhost\n127.0.0.1 localhost.example\n10.0.0.9 db"),
                format!("#127.0.0.1 localhost\n127.0.0.1 localhost.example\n10.0.0.9 db\n{want}"),
            ),
        ] {
            let p = d.path().join("hosts");
            let _ = fs::remove_file(&p);
            if let Some(b) = body {
                fs::write(&p, b).unwrap();
            }
            hosts(&p).unwrap();
            hosts(&p).unwrap();
            assert_eq!(fs::read_to_string(&p).unwrap(), after);
        }
        assert!(hosts(&d.path().join("none/hosts")).is_err());
    }

    #[test]
    fn sysctl_files_parse_and_apply_in_order() {
        let p = parse_sysctl(
            "# c\n; c\n\nnet.ipv4.ip_local_reserved_ports = 41932\n-vm.max_map_count=1\nnet/ipv4/conf/eth0.1/x = 2\n\
             net.ipv4.conf.eth0/1.x=3\nbad\n../x=1\na..b=1\n/abs=1\n=1\n",
        );
        let got: Vec<_> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            got,
            [
                ("net/ipv4/ip_local_reserved_ports", "41932"),
                ("vm/max_map_count", "1"),
                ("net/ipv4/conf/eth0.1/x", "2"),
                ("net/ipv4/conf/eth0.1/x", "3"),
            ]
        );
        let d = tempfile::tempdir().unwrap();
        let (conf, sys) = (d.path().join("d"), d.path().join("sys"));
        fs::create_dir_all(&conf).unwrap();
        fs::create_dir_all(sys.join("vm")).unwrap();
        fs::write(sys.join("vm/a"), "0").unwrap();
        fs::write(conf.join("20-b.conf"), "vm.a = 2\nvm.none = 1\n").unwrap();
        fs::write(conf.join("10-a.conf"), "vm.a = 1\n").unwrap();
        fs::write(conf.join("30-c.txt"), "vm.a = 3\n").unwrap();
        sysctls(&conf, &sys);
        assert_eq!(fs::read_to_string(sys.join("vm/a")).unwrap(), "2");
        assert!(!sys.join("vm/none").exists(), "a key is never created");
        sysctls(&d.path().join("missing"), &sys);
    }

    #[test]
    fn dev_links_are_made_and_repaired() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("stdout"), "junk").unwrap();
        fs::create_dir(d.path().join("stderr")).unwrap();
        std::os::unix::fs::symlink("/nowhere", d.path().join("stdin")).unwrap();
        dev_links(d.path());
        dev_links(d.path());
        let to = |n: &str| fs::read_link(d.path().join(n)).unwrap();
        assert_eq!(to("fd"), Path::new("/proc/self/fd"));
        assert_eq!(to("stdin"), Path::new("/proc/self/fd/0"));
        assert_eq!(to("stdout"), Path::new("/proc/self/fd/1"));
        assert!(d.path().join("stderr").is_dir(), "left alone");
    }

    #[test]
    fn only_an_untouched_workspace_is_given_away() {
        let d = tempfile::tempdir().unwrap();
        let w = d.path().join("w");
        fs::create_dir(&w).unwrap();
        fs::set_permissions(&w, fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        assert_eq!(is_unclaimed(&w), root);
        fs::write(w.join("f"), "").unwrap();
        assert!(!is_unclaimed(&w));
        let rt = OciRuntime {
            uid: 1234,
            gid: 1234,
            working_dir: d.path().join("app/src").to_str().unwrap().into(),
            ..Default::default()
        };
        give_dirs(&rt, &w, false);
        let app = fs::metadata(d.path().join("app/src")).unwrap();
        if root {
            assert_eq!(app.uid(), 1234);
            assert_eq!(
                fs::metadata(&w).unwrap().uid(),
                0,
                "a used workspace keeps its owner"
            );
        }
    }
}
