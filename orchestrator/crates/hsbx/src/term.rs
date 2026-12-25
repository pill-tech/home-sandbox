//! The local terminal and signals: raw mode with a guaranteed restore, the window size, and a self-pipe that turns
//! caught signals into readable bytes for a `poll(2)` loop.
//!
//! Raw mode is restored on every way out of `hsbx shell` (spec §3 item 8): the [`RawMode`] guard's `Drop` (a normal
//! end, an error, an unwinding panic), a panic hook installed with it (a panic that does not unwind past the guard,
//! or one on another thread), and SIGINT / SIGTERM / SIGHUP / SIGQUIT, which the session loop receives through
//! [`SigPipe`] and answers by returning, so the guard drops before the process exits (SIGQUIT's default action would
//! dump core with the terminal still raw, #664 M9). (In raw mode the terminal itself raises no SIGINT or SIGQUIT:
//! Ctrl-C and Ctrl-\ are bytes, passed on to the guest's PTY; a SIGQUIT here comes from `kill`.)
//!
//! A stalled stdout (#670 M5: a terminal paused with Ctrl-S, a pager or a PTY nobody reads) blocks the session loop
//! inside write(2), which `SA_RESTART` resumes after every signal, so the loop would never see SIGTERM / SIGHUP /
//! SIGQUIT; and a `TCSADRAIN` restore would wait for that same output forever. [`FatalWatchdog`] covers it: once a
//! terminating signal is pending for [`FATAL_GRACE`] without the process ending, a watchdog thread puts the terminal
//! back with `TCSANOW` (no waiting for output) and exits `128 + n` at once.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, Once};

pub fn isatty(fd: RawFd) -> bool {
    // SAFETY: isatty(3) only inspects the descriptor.
    unsafe { libc::isatty(fd) == 1 }
}

/// `(cols, rows)` of the terminal on `fd`, when it is one and reports a size.
pub fn winsize(fd: RawFd) -> Option<(u16, u16)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one `winsize` into the struct we own.
    let r = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    (r == 0 && ws.ws_col > 0 && ws.ws_row > 0).then_some((ws.ws_col, ws.ws_row))
}

/// The terminal settings raw mode replaced, for whoever restores first (the guard or the panic hook).
static SAVED: Mutex<Option<(RawFd, libc::termios)>> = Mutex::new(None);
static HOOK: Once = Once::new();

/// Puts the saved settings back, once. Never blocks on the lock: a panic hook that finds it held leaves it to the
/// guard. The lock is not held across `tcsetattr(TCSADRAIN)`, which waits for pending output (forever on a stalled
/// stdout), and the saved settings are only cleared once it returns, so [`FatalWatchdog`]'s [`restore_saved_now`]
/// still finds them and restores with `TCSANOW` meanwhile (#691 M1).
fn restore_saved() {
    let saved = match SAVED.try_lock() {
        Ok(g) => *g,
        Err(std::sync::TryLockError::Poisoned(p)) => *p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let Some((fd, t)) = saved else { return };
    // SAFETY: tcsetattr(3) with a termios read from this same descriptor by tcgetattr.
    unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &t) };
    let mut g = match SAVED.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        // Whoever holds it (restore_saved_now) takes the settings itself.
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    if matches!(*g, Some((f, _)) if f == fd) {
        *g = None;
    }
}

/// Like [`restore_saved`], but `TCSANOW`: never waits for pending output (which may never drain).
fn restore_saved_now() {
    let mut g = match SAVED.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    if let Some((fd, t)) = g.take() {
        // SAFETY: tcsetattr(3) with a termios read from this same descriptor by tcgetattr.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) };
    }
}

/// How long a terminating signal may stay unanswered by the session loop before [`FatalWatchdog`] ends the process.
pub const FATAL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// The first terminating signal (SIGTERM / SIGHUP / SIGQUIT) caught while a [`FatalWatchdog`] is armed; 0: none.
static FATAL: AtomicI32 = AtomicI32::new(0);
/// Whether a [`FatalWatchdog`] is armed (the handler records terminating signals only then).
static FATAL_ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `sig` ends a session (what the watchdog guards).
pub fn is_terminating(sig: libc::c_int) -> bool {
    matches!(sig, libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT)
}

/// While it lives, a terminating signal the main thread has not acted on within `grace` restores the terminal
/// (`TCSANOW`) and ends the process with `128 + n` (`_exit`: no destructor may block on the stalled output).
pub struct FatalWatchdog {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FatalWatchdog {
    pub fn arm(grace: std::time::Duration) -> FatalWatchdog {
        FATAL.store(0, Ordering::SeqCst);
        FATAL_ARMED.store(true, Ordering::SeqCst);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut since: Option<std::time::Instant> = None;
            while !stop2.load(Ordering::SeqCst) {
                let sig = FATAL.load(Ordering::SeqCst);
                if sig != 0 {
                    let t = *since.get_or_insert_with(std::time::Instant::now);
                    if t.elapsed() >= grace && !stop2.load(Ordering::SeqCst) {
                        restore_saved_now();
                        // SAFETY: _exit(2) ends the process without running anything else.
                        unsafe { libc::_exit(128 + sig) };
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        });
        FatalWatchdog {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for FatalWatchdog {
    fn drop(&mut self) {
        FATAL_ARMED.store(false, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        FATAL.store(0, Ordering::SeqCst);
    }
}

/// The terminal on `fd` in raw mode until this drops.
pub struct RawMode {
    _private: (),
}

impl RawMode {
    pub fn enter(fd: RawFd) -> io::Result<RawMode> {
        // SAFETY: termios is plain data; tcgetattr fills it in.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr(3) writes into the struct we own.
        if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        *SAVED.lock().unwrap_or_else(|p| p.into_inner()) = Some((fd, t));
        HOOK.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_saved();
                prev(info);
            }));
        });
        let mut raw = t;
        // SAFETY: cfmakeraw(3) edits the struct we own; tcsetattr(3) applies it to `fd`.
        let r = unsafe {
            libc::cfmakeraw(&mut raw);
            libc::tcsetattr(fd, libc::TCSADRAIN, &raw)
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            restore_saved();
            return Err(e);
        }
        Ok(RawMode { _private: () })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        restore_saved();
    }
}

/// The write end of the active [`SigPipe`] (-1: none); the handler's only state.
static SIG_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(sig: libc::c_int) {
    if is_terminating(sig) && FATAL_ARMED.load(Ordering::SeqCst) {
        // Atomics only: async-signal-safe. The first terminating signal is the one the watchdog exits with.
        let _ = FATAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    }
    let fd = SIG_WR.load(Ordering::SeqCst);
    if fd >= 0 {
        let b = sig as u8;
        // SAFETY: write(2) is async-signal-safe; the pipe is non-blocking, so a full one drops the byte.
        unsafe { libc::write(fd, (&b as *const u8).cast(), 1) };
    }
}

/// Caught signals as bytes on a non-blocking pipe: poll [`SigPipe::fd`], then [`SigPipe::drain`]. While it lives the
/// signals it was made for are caught (with `SA_RESTART`, so blocking calls elsewhere are not cut short); dropping it
/// puts the default dispositions back. A SIGHUP this process was started to ignore (`nohup`) stays ignored throughout.
pub struct SigPipe {
    rd: RawFd,
    wr: RawFd,
    sigs: Vec<libc::c_int>,
}

impl SigPipe {
    pub fn install(sigs: &[libc::c_int]) -> io::Result<SigPipe> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2(2) writes two descriptors into the array we own.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        SIG_WR.store(fds[1], Ordering::SeqCst);
        let mut sigs = sigs.to_vec();
        sigs.retain(|&s| s != libc::SIGHUP || !is_ignored(s));
        for &s in &sigs {
            // SAFETY: a zeroed sigaction with our handler, SA_RESTART and an empty mask is a valid disposition; the
            // handler only loads an atomic and calls write(2).
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                sa.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(s, &sa, std::ptr::null_mut());
            }
        }
        Ok(SigPipe {
            rd: fds[0],
            wr: fds[1],
            sigs,
        })
    }

    pub fn fd(&self) -> RawFd {
        self.rd
    }

    /// The signals caught since the last drain, in order.
    pub fn drain(&self) -> Vec<libc::c_int> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: read(2) into the buffer we own, from our own non-blocking pipe.
            let n = unsafe { libc::read(self.rd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            out.extend(buf[..n as usize].iter().map(|b| libc::c_int::from(*b)));
        }
        out
    }

    /// Puts the default dispositions back, then gives the signals caught until then: none falls in between.
    pub fn close(self) -> Vec<libc::c_int> {
        self.restore();
        self.drain()
    }

    fn restore(&self) {
        for &s in &self.sigs {
            // SAFETY: restoring the default disposition.
            unsafe { libc::signal(s, libc::SIG_DFL) };
        }
    }
}

/// Whether `sig` is ignored right now.
fn is_ignored(sig: libc::c_int) -> bool {
    // SAFETY: sigaction(2) without a new action only writes the current one into the struct we own.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &mut sa) == 0 && sa.sa_sigaction == libc::SIG_IGN
    }
}

impl Drop for SigPipe {
    fn drop(&mut self) {
        self.restore();
        SIG_WR.store(-1, Ordering::SeqCst);
        // SAFETY: closing the two descriptors this pipe owns.
        unsafe {
            libc::close(self.rd);
            libc::close(self.wr);
        }
    }
}

/// Waits until one of `fds` (with its `events`) is ready or `ms` passes; the `revents` of each. A caught signal ends
/// the wait early (`EINTR`), which reads as nothing ready.
pub fn poll(fds: &[(RawFd, libc::c_short)], ms: i32) -> Vec<libc::c_short> {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|&(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        })
        .collect();
    // SAFETY: poll(2) over the array we own, of descriptors the caller keeps open across the call.
    let r = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
    if r <= 0 {
        return vec![0; fds.len()];
    }
    p.iter().map(|x| x.revents).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_caught_signal_is_a_byte_on_the_pipe() {
        let p = SigPipe::install(&[libc::SIGUSR2]).unwrap();
        // SAFETY: raising a signal we catch.
        unsafe { libc::raise(libc::SIGUSR2) };
        let ready = poll(&[(p.fd(), libc::POLLIN)], 1000);
        assert_ne!(ready[0] & libc::POLLIN, 0);
        assert_eq!(p.drain(), vec![libc::SIGUSR2]);
        assert!(p.drain().is_empty());
        // Closing gives what was caught and not yet drained.
        // SAFETY: raising a signal we still catch.
        unsafe { libc::raise(libc::SIGUSR2) };
        assert_eq!(p.close(), vec![libc::SIGUSR2]);
    }

    #[test]
    fn fatal_watchdog_arms_and_disarms() {
        assert!(
            is_terminating(libc::SIGQUIT) && is_terminating(libc::SIGTERM) && is_terminating(libc::SIGHUP)
        );
        assert!(!is_terminating(libc::SIGINT) && !is_terminating(libc::SIGWINCH));
        let w = FatalWatchdog::arm(std::time::Duration::from_secs(3600));
        assert!(FATAL_ARMED.load(Ordering::SeqCst));
        let t = std::time::Instant::now();
        drop(w);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "drop joins its thread promptly"
        );
        assert!(!FATAL_ARMED.load(Ordering::SeqCst));
        assert_eq!(FATAL.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn not_a_terminal() {
        let f = std::fs::File::open("/dev/null").unwrap();
        use std::os::fd::AsRawFd;
        assert!(!isatty(f.as_raw_fd()));
        assert_eq!(winsize(f.as_raw_fd()), None);
        assert!(RawMode::enter(f.as_raw_fd()).is_err());
    }
}
