//! Starts a VMM directly inside its cgroup: `clone3(CLONE_INTO_CGROUP)` (Linux 5.7), then the same steps a
//! `Command::pre_exec` hook takes, then `execve`.
//!
//! Why not `Command` and a write to `cgroup.procs`: moving a process between cgroups takes a system-wide lock for writing
//! and first waits for an RCU grace period, about 8 ms per launch. A child that is born in its cgroup needs neither.
//!
//! The child is a copy of one thread of a multi-threaded process, and it is made behind libc's back, so not even libc's own
//! `fork` clean-up has run in it. Until it execs, [`child_main`] keeps to these rules:
//!
//! * No allocation, no lock, no panic, nothing dropped. Every string, array and descriptor is made by the parent.
//! * No libc function that knows about threads. `setuid`, `setgid` and `setgroups` are the trap: with other threads around
//!   they signal each one and take a lock that a thread missing from the child may hold. The setup hook uses the plain
//!   system calls (`drop_privileges` in backend.rs).
//! * No handler of the daemon's runs: the parent blocks every signal around the clone, and the kernel resets the child's
//!   handlers (`CLONE_CLEAR_SIGHAND`) before it unblocks them.
//! * It ends in `execve` or `_exit(127)`, after it has told the parent on a close-on-exec pipe what failed.
//!
//! The parent holds a pidfd, so a kill never reaches a reused pid, and [`Cloned::wait`] is the only place that reaps.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::unix::pipe;

// libc declares some of these as `c_int`, which they do not fit.
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// `struct clone_args` up to its `cgroup` field (CLONE_ARGS_SIZE_VER2).
#[repr(C, align(8))]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// What to exec. All of it is made before the clone.
pub struct Program {
    /// Kept alive for `argv` and `envp`, which point into them.
    _strings: Vec<CString>,
    /// NULL-terminated; `argv[0]` is the path.
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
}

impl Program {
    /// `argv[0]` is the file to run (no `PATH` search). The environment is this process's, with `env` set over it.
    pub fn new(argv: &[&OsStr], env: &[(&str, &str)]) -> io::Result<Program> {
        let c = |b: Vec<u8>| CString::new(b).map_err(io::Error::from);
        let mut strings = vec![];
        for a in argv {
            strings.push(c(a.as_bytes().to_vec())?);
        }
        for (k, v) in std::env::vars_os() {
            if !env.iter().any(|(e, _)| k == *e) {
                strings.push(c([k.as_bytes(), b"=", v.as_bytes()].concat())?);
            }
        }
        for (k, v) in env {
            strings.push(c(format!("{k}={v}").into_bytes())?);
        }
        // A CString's buffer does not move with the CString.
        let ptrs = |s: &[CString]| -> Vec<*const libc::c_char> {
            s.iter().map(|s| s.as_ptr()).chain([std::ptr::null()]).collect()
        };
        Ok(Program {
            argv: ptrs(&strings[..argv.len()]),
            envp: ptrs(&strings[argv.len()..]),
            _strings: strings,
        })
    }
}

#[derive(Debug)]
pub enum SpawnError {
    /// This kernel, or a system call filter around the daemon, has no `clone3` into a cgroup. Nothing was started.
    Unsupported(io::Error),
    /// Nothing runs: a child that got as far as failing has been reaped.
    Failed(String),
}

/// Which step of the child failed, as it tells the parent.
const STAGE_STDIO: u8 = 1;
const STAGE_SETUP: u8 = 2;
const STAGE_EXEC: u8 = 3;

/// A process this module started. Dropping it neither kills nor reaps the process.
#[derive(Debug)]
pub struct Cloned {
    pid: i32,
    pidfd: AsyncFd<OwnedFd>,
    pub stdout: Option<pipe::Receiver>,
    pub stderr: Option<pipe::Receiver>,
}

/// Starts `program` in the cgroup whose directory is open as `cgroup` (`None`: in the caller's), with stdin from
/// `/dev/null` and stdout and stderr on pipes. `setup` runs in the child before the exec, under the rules of this module.
/// Blocks until the exec has happened or failed. Needs a Tokio runtime with I/O.
pub fn spawn(
    program: &Program,
    cgroup: Option<RawFd>,
    setup: &dyn Fn() -> io::Result<()>,
) -> Result<Cloned, SpawnError> {
    let failed = |what: &str, e: io::Error| SpawnError::Failed(format!("{what}: {e}"));
    let prep = |e| failed("preparing the spawn", e);
    let null = above_stdio(std::fs::File::open("/dev/null").map_err(prep)?.into()).map_err(prep)?;
    let (out_r, out_w) = pipe_pair().map_err(prep)?;
    let (err_r, err_w) = pipe_pair().map_err(prep)?;
    let (report_r, report_w) = pipe_pair().map_err(prep)?;
    let stdio = [null.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()];
    let report = report_w.as_raw_fd();

    let mut pidfd: libc::c_int = -1;
    let args = CloneArgs {
        flags: CLONE_PIDFD | CLONE_CLEAR_SIGHAND | cgroup.map_or(0, |_| CLONE_INTO_CGROUP),
        pidfd: &mut pidfd as *mut libc::c_int as u64,
        exit_signal: libc::SIGCHLD as u64,
        cgroup: cgroup.map_or(0, |fd| fd as u64),
        ..CloneArgs::default()
    };
    let (pid, clone_err) = {
        let _blocked = SignalsBlocked::new();
        // SAFETY: args is a valid clone_args of the size given. Without CLONE_VM and with no stack the child goes on right
        // here in its own copy of this address space, as after fork(2), and never returns from child_main.
        let r = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                &args as *const CloneArgs,
                std::mem::size_of::<CloneArgs>(),
            )
        };
        if r == 0 {
            child_main(program, stdio, report, setup);
        }
        (r, io::Error::last_os_error())
    };
    if pid < 0 {
        return Err(match clone_err.raw_os_error() {
            // Not in this kernel; refused by a seccomp filter (some answer EPERM); a clone3 older than the cgroup field.
            Some(libc::ENOSYS | libc::EPERM | libc::E2BIG) => SpawnError::Unsupported(clone_err),
            _ => failed("clone3", clone_err),
        });
    }
    let pid = pid as i32;
    // SAFETY: the kernel stored a new descriptor (close-on-exec) that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    // The child has its own copies. The report pipe must have no other writer, or the read below never ends.
    drop((null, out_w, err_w, report_w));

    let mut msg = [0u8; 5];
    let started = match read_report(&report_r, &mut msg) {
        Ok(0) => Ok(()),
        Ok(5) => {
            let e = io::Error::from_raw_os_error(i32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]));
            Err(failed(
                match msg[4] {
                    STAGE_STDIO => "stdio of the child",
                    STAGE_SETUP => "setting up the child",
                    _ => "exec",
                },
                e,
            ))
        }
        Ok(_) => Err(SpawnError::Failed("the child died before its exec".into())),
        Err(e) => Err(failed("waiting for the exec", e)),
    };
    let child = started.and_then(|()| {
        // SAFETY: an open descriptor that the AsyncFd owns until it is dropped; nothing here replaces or closes it before.
        let watch = |fd: OwnedFd| unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) };
        Ok((
            pipe::Receiver::from_owned_fd(out_r).map_err(prep)?,
            pipe::Receiver::from_owned_fd(err_r).map_err(prep)?,
            watch(pidfd.try_clone().map_err(prep)?).map_err(|e| prep(e.into()))?,
        ))
    });
    match child {
        Ok((stdout, stderr, pidfd)) => Ok(Cloned {
            pid,
            pidfd,
            stdout: Some(stdout),
            stderr: Some(stderr),
        }),
        Err(e) => {
            // It is exiting already, or it runs and cannot be watched: never leave it, nor its zombie, behind.
            let _ = send_kill(&pidfd);
            let _ = reap(pid, 0);
            Err(e)
        }
    }
}

impl Cloned {
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// SIGKILLs the process, unless it has been reaped.
    pub fn start_kill(&self) -> io::Result<()> {
        send_kill(self.pidfd.get_ref())
    }

    /// Waits for the process to end and reaps it. Returns the signal that ended it, if one did. Cancel safe; not to be
    /// called again once it has returned `Ok`.
    pub async fn wait(&mut self) -> io::Result<Option<i32>> {
        loop {
            // A pidfd is readable once its process has ended.
            let mut ready = self.pidfd.readable().await?;
            if let Some(signal) = reap(self.pid, libc::WNOHANG)? {
                return Ok(signal);
            }
            ready.clear_ready();
        }
    }
}

/// Reaps `pid`, our own child that nothing else waits for: `Some(signal that ended it)`, or `None` if it still runs
/// (`WNOHANG`).
fn reap(pid: i32, flags: libc::c_int) -> io::Result<Option<Option<i32>>> {
    loop {
        // SAFETY: waitid on our own child into a zeroed siginfo_t.
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut si, libc::WEXITED | flags) };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // SAFETY: the kernel filled `si` for a child that ended, or left it zeroed.
        let (ended, status) = unsafe { (si.si_pid() != 0, si.si_status()) };
        return Ok(ended.then(|| (si.si_code != libc::CLD_EXITED).then_some(status)));
    }
}

fn send_kill(pidfd: &OwnedFd) -> io::Result<()> {
    // SAFETY: pidfd_send_signal with an open pidfd, no siginfo and no flags.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `fd` itself, or a copy above the standard descriptors: the child's dup2 calls must neither overwrite one of them nor
/// meet one that is in place already (dup2 onto itself keeps close-on-exec).
fn above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    // SAFETY: F_DUPFD_CLOEXEC on an open descriptor returns a new one.
    let n = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

/// A close-on-exec pipe, `(read end, write end)`, both above the standard descriptors.
fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: fds holds two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: two new descriptors that nothing else owns.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((above_stdio(r)?, above_stdio(w)?))
}

/// Reads the child's report: 0 bytes once its exec has closed the pipe.
fn read_report(fd: &OwnedFd, buf: &mut [u8; 5]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is valid for its length. The child writes all 5 bytes at once (less than PIPE_BUF).
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        match usize::try_from(n) {
            Ok(n) => return Ok(n),
            Err(_) => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

/// Every signal blocked in this thread, until it is dropped.
struct SignalsBlocked(libc::sigset_t);

impl SignalsBlocked {
    fn new() -> SignalsBlocked {
        // SAFETY: both sets are valid; the calls cannot fail with these arguments.
        unsafe {
            let (mut all, mut old) = (std::mem::zeroed(), std::mem::zeroed());
            libc::sigfillset(&mut all);
            libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old);
            SignalsBlocked(old)
        }
    }
}

impl Drop for SignalsBlocked {
    fn drop(&mut self) {
        // SAFETY: the mask this thread had.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

/// The child, from the clone to its exec. See the module's rules.
fn child_main(program: &Program, stdio: [RawFd; 3], report: RawFd, setup: &dyn Fn() -> io::Result<()>) -> ! {
    // SAFETY: async-signal-safe calls with descriptors, sets and NULL-terminated arrays the parent made. The sources are
    // all above 2 (above_stdio), so no dup2 overwrites a later one's.
    unsafe {
        // What Command gives a child: no signal blocked, SIGPIPE back to its default (Rust ignores it).
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGPIPE, &dfl, std::ptr::null_mut());
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        let [stdin, stdout, stderr] = stdio;
        if libc::dup2(stdin, 0) < 0 || libc::dup2(stdout, 1) < 0 || libc::dup2(stderr, 2) < 0 {
            child_failed(report, STAGE_STDIO, &io::Error::last_os_error());
        }
        if let Err(e) = setup() {
            child_failed(report, STAGE_SETUP, &e);
        }
        let argv = program.argv.as_ptr();
        libc::execve(*argv, argv, program.envp.as_ptr());
        child_failed(report, STAGE_EXEC, &io::Error::last_os_error());
    }
}

/// Tells the parent and ends the child.
fn child_failed(report: RawFd, stage: u8, e: &io::Error) -> ! {
    let [a, b, c, d] = e.raw_os_error().unwrap_or(libc::EIO).to_ne_bytes();
    let msg = [a, b, c, d, stage];
    // SAFETY: a valid buffer; _exit runs no destructor and no atexit handler.
    unsafe {
        libc::write(report, msg.as_ptr().cast(), msg.len());
        libc::_exit(127)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    fn sh(script: &str) -> Program {
        let argv = ["/bin/sh", "-c", script].map(OsStr::new);
        Program::new(&argv, &[("TZ", "UTC0")]).unwrap()
    }

    /// `None` (skipped) where this environment has no clone3, e.g. under a container's seccomp filter.
    fn start(p: &Program, setup: &dyn Fn() -> io::Result<()>) -> Option<Result<Cloned, String>> {
        match spawn(p, None, setup) {
            Ok(c) => Some(Ok(c)),
            Err(SpawnError::Failed(e)) => Some(Err(e)),
            Err(SpawnError::Unsupported(e)) => {
                assert!(std::env::var_os("SBX_TEST_REQUIRE_LANDLOCK").is_none(), "{e}");
                eprintln!("skipped: no clone3 here ({e})");
                None
            }
        }
    }

    async fn output(mut c: Cloned) -> (Option<i32>, String, String) {
        let (mut out, mut err) = (String::new(), String::new());
        c.stdout.take().unwrap().read_to_string(&mut out).await.unwrap();
        c.stderr.take().unwrap().read_to_string(&mut err).await.unwrap();
        (c.wait().await.unwrap(), out, err)
    }

    fn no_child(pid: i32) {
        assert_eq!(
            reap(pid, libc::WNOHANG).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[tokio::test]
    async fn the_program_runs_like_one_from_command() {
        // Which descriptors, signals and variables a program sees.
        let script = "ls -l /proc/self/fd | sed -n 's/.* \\([0-9]*\\) -> \\(.*\\)/\\1 \\2/p' | \
                      sed -e 's/pipe:.*/pipe/' -e 's,/proc/[0-9]*,/proc/PID,'; \
                      grep -E '^Sig(Blk|Ign|Cgt)' /proc/self/status; echo \"TZ=$TZ PATH=$PATH\"; echo oops >&2";
        // A signal blocked here must not stay blocked there, and this thread keeps its own mask.
        // SAFETY: plain signal set calls on valid sets.
        let mask = || unsafe {
            let mut m: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut m);
            (1..32)
                .filter(|s| libc::sigismember(&m, *s) == 1)
                .collect::<Vec<_>>()
        };
        // SAFETY: as above.
        unsafe {
            let mut m: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut m);
            libc::sigaddset(&mut m, libc::SIGUSR2);
            libc::pthread_sigmask(libc::SIG_BLOCK, &m, std::ptr::null_mut());
        }
        let before = mask();
        assert!(before.contains(&libc::SIGUSR2));
        let Some(c) = start(&sh(script), &|| Ok(())) else {
            return;
        };
        let ours = c.unwrap();
        assert_eq!(mask(), before);
        let pid = ours.pid();
        let (signal, out, err) = output(ours).await;
        assert_eq!((signal, err.as_str()), (None, "oops\n"));
        no_child(pid);
        let std = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .env("TZ", "UTC0")
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .unwrap();
        assert_eq!(out, String::from_utf8(std.stdout).unwrap());
        assert!(
            out.contains("0 /dev/null\n1 pipe\n") && out.contains("TZ=UTC0 PATH=/"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn a_failed_start_says_why() {
        let Some(warm) = start(&sh("exit 3"), &|| Ok(())) else {
            return;
        };
        assert_eq!(output(warm.unwrap()).await.0, None);
        let eperm = || -> io::Result<()> { Err(io::Error::from_raw_os_error(libc::EPERM)) };
        let e = start(&sh("exit 0"), &eperm).unwrap().unwrap_err();
        assert!(
            e.starts_with("setting up the child: Operation not permitted"),
            "{e}"
        );
        let none = Program::new(&[OsStr::new("/no/such/vmm")], &[]).unwrap();
        let e = start(&none, &|| Ok(())).unwrap().unwrap_err();
        assert!(e.starts_with("exec: No such file or directory"), "{e}");
        // SAFETY: the child leaves without a report, as if it had been killed.
        let dies = || -> io::Result<()> { unsafe { libc::_exit(9) } };
        let e = start(&sh("exit 0"), &dies).unwrap();
        // The pipe just closes, exactly as at an exec: the exit is what tells.
        assert_eq!(output(e.unwrap()).await.0, None);
        // A descriptor that is no cgroup directory: refused by the kernel, nothing made.
        let f = std::fs::File::open("/dev/null").unwrap();
        let e = spawn(&sh("exit 0"), Some(f.as_raw_fd()), &|| Ok(())).unwrap_err();
        assert!(
            matches!(&e, SpawnError::Failed(m) if m.starts_with("clone3: ")),
            "{e:?}"
        );
        assert!(Program::new(&[OsStr::new("a\0b")], &[]).is_err());
    }

    /// Runs one of the ignored tests here in a process of its own. Descriptors belong to a whole process: beside other tests
    /// they cannot be counted, and a child forked here would inherit the ones those tests have open just then.
    fn alone(test: &str) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--test-threads=1"])
            .arg(format!("spawn::tests::{test}"))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    #[test]
    fn no_start_keeps_a_descriptor() {
        alone("descriptors_after_many_starts");
    }

    #[test]
    fn many_starts_from_a_busy_multi_threaded_process() {
        alone("starts_beside_busy_threads");
    }

    #[tokio::test]
    #[ignore = "helper: runs in a process of its own"]
    async fn descriptors_after_many_starts() {
        let fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let none = Program::new(&[OsStr::new("/no/such/vmm")], &[]).unwrap();
        let eperm = || -> io::Result<()> { Err(io::Error::from_raw_os_error(libc::EPERM)) };
        let null = std::fs::File::open("/dev/null").unwrap();
        let mut before = None;
        for _ in 0..50 {
            let Some(ran) = start(&sh("exit 0"), &|| Ok(())) else {
                return;
            };
            let ran = ran.unwrap();
            let pid = ran.pid();
            output(ran).await;
            no_child(pid);
            start(&none, &|| Ok(())).unwrap().unwrap_err();
            start(&sh("exit 0"), &eperm).unwrap().unwrap_err();
            spawn(&none, Some(null.as_raw_fd()), &|| Ok(())).unwrap_err();
            // Exactly as many after every round as after the first.
            assert_eq!(fds(), *before.get_or_insert_with(fds));
        }
        // Nor a zombie of any of them: this process has no child left at all.
        // SAFETY: waitid into a zeroed siginfo_t.
        let r = unsafe {
            let mut si: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_ALL, 0, &mut si, libc::WEXITED | libc::WNOHANG)
        };
        assert_eq!(
            (r, io::Error::last_os_error().raw_os_error()),
            (-1, Some(libc::ECHILD))
        );
    }

    #[tokio::test]
    async fn kill_and_wait() {
        let Some(c) = start(&sh("exec sleep 600"), &|| Ok(())) else {
            return;
        };
        let mut c = c.unwrap();
        let pid = c.pid();
        // Cancelled waits lose nothing.
        for _ in 0..3 {
            assert!(tokio::time::timeout(Duration::from_millis(20), c.wait())
                .await
                .is_err());
        }
        c.start_kill().unwrap();
        assert_eq!(c.wait().await.unwrap(), Some(libc::SIGKILL));
        no_child(pid);
        assert_eq!(c.start_kill().unwrap_err().raw_os_error(), Some(libc::ESRCH));
        // One that ended by itself before anyone waited.
        let mut c = start(&sh("kill -TERM $$"), &|| Ok(())).unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(c.wait().await.unwrap(), Some(libc::SIGTERM));
    }

    /// The case the module's rules are for: other threads allocate, and take libc's locks, while children are made. A child
    /// that needed such a lock would hang, and spawn() with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "helper: runs in a process of its own"]
    async fn starts_beside_busy_threads() {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let busy: Vec<_> = (0..4)
            .map(|i| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let v: Vec<String> = (0..50).map(|n| format!("{n}{}", "x".repeat(i * 100))).collect();
                        std::hint::black_box(&v);
                        // Thread stacks: the list, and the lock, that libc's setuid walks.
                        std::thread::spawn(|| ()).join().unwrap();
                    }
                })
            })
            .collect();
        let all = async {
            let tasks: Vec<_> = (0..8)
                .map(|t| {
                    tokio::spawn(async move {
                        // SAFETY: the calls of drop_privileges, with values that change nothing.
                        let setup = || unsafe {
                            libc::syscall(libc::SYS_setgid, libc::getgid());
                            libc::syscall(libc::SYS_setuid, libc::getuid());
                            Ok(())
                        };
                        for n in 0..40 {
                            let Some(c) = start(&sh(&format!("echo {t} {n}")), &setup) else {
                                return;
                            };
                            let (signal, out, _) = output(c.unwrap()).await;
                            assert_eq!((signal, out), (None, format!("{t} {n}\n")));
                        }
                    })
                })
                .collect();
            for t in tasks {
                t.await.unwrap();
            }
        };
        let done = tokio::time::timeout(Duration::from_secs(60), all).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for b in busy {
            b.join().unwrap();
        }
        done.expect("a child hung before its exec");
    }
}
