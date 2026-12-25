//! Pseudo-terminals for `pty` execs (OSS Phase 2): the command's stdin, stdout and stderr are the slave side of a
//! fresh PTY pair, and the agent holds the master.
//!
//! Pure `libc`, no extra crate, so the agent stays one static musl binary: `posix_openpt` + `grantpt` + `unlockpt` +
//! `ptsname_r` + `open` (not `openpty`, which glibc before 2.34 keeps in `libutil`). The guest's `sbx-init` mounts
//! `devpts` on `/dev/pts`.
//!
//! Every fd here is `O_CLOEXEC` from the moment it exists, so no command spawned concurrently on another connection
//! ever inherits a master or a slave; the child gets the slave only as its fds 0, 1 and 2 (`Command`'s own `dup2`).
//! The master is `O_NONBLOCK` from the start (and shares that flag with all its dups, the stdin writer's included), so
//! its reader waits in `poll(2)` and can be stopped at any time (see [`PtyReader`]).
//!
//! Teardown order (spec §3 item 8): the exec's process group is SIGKILLed, then every other process still in its
//! session ([`kill_session`]), and only then is its leader reaped; the master is closed last ([`PtyEnd`]). Closing it
//! earlier would hang the terminal up under a command that may still be running.
//!
//! The session sweep is what ends an interactive shell's jobs (P2-7): `bash -i` (or `set -m`) runs each job in a
//! process group of its own, so the group kill misses them, and the kernel's own SIGHUP does not reach them either.
//! When the session leader dies the hangup goes only to the terminal's foreground group, and the terminal stops being
//! anyone's controlling terminal, so the later close of the master signals nobody. Background jobs would survive every
//! exec and pile up in a persistent sandbox. The session id is the leader's pid, which its unreaped leader pins, so
//! every process `/proc` shows in that session is this exec's. A child that wants to outlive the exec leaves the
//! session with `setsid`, just as it leaves the process group of an exec on pipes.

use sbx_proto::MAX_WINSIZE;
use std::fs::File;
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

/// The terminal's width when the host names none.
pub(crate) const DEFAULT_COLS: u16 = 80;
/// The terminal's height when the host names none.
pub(crate) const DEFAULT_ROWS: u16 = 24;

/// `TERM` for a `pty` exec whose request does not set one.
pub(crate) const DEFAULT_TERM: &str = "xterm-256color";

/// The size a `pty` exec starts with: what the host asked for, or 80 x 24, clamped to `1..=MAX_WINSIZE`.
pub(crate) fn initial_size(cols: Option<u16>, rows: Option<u16>) -> (u16, u16) {
    (
        cols.unwrap_or(DEFAULT_COLS).clamp(1, MAX_WINSIZE),
        rows.unwrap_or(DEFAULT_ROWS).clamp(1, MAX_WINSIZE),
    )
}

/// A fresh PTY pair, both ends `O_CLOEXEC`, the master also `O_NONBLOCK`, already sized.
pub(crate) struct PtyPair {
    pub(crate) master: OwnedFd,
    pub(crate) slave: OwnedFd,
}

/// Open a PTY pair of `cols` x `rows`.
pub(crate) fn open(cols: u16, rows: u16) -> io::Result<PtyPair> {
    // SAFETY: posix_openpt takes only flags; the fd it returns is ours alone.
    let m = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if m < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `m` is a valid fd that nothing else owns.
    let master = unsafe { OwnedFd::from_raw_fd(m) };
    // SAFETY: grantpt/unlockpt on our own master fd.
    if unsafe { libc::grantpt(m) } != 0 || unsafe { libc::unlockpt(m) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = [0 as libc::c_char; 64];
    // SAFETY: ptsname_r writes a NUL-terminated name of at most `name.len()` bytes into our buffer.
    let r = unsafe { libc::ptsname_r(m, name.as_mut_ptr(), name.len()) };
    if r != 0 {
        // glibc and musl both return the error number (glibc also sets errno).
        return Err(if r > 0 {
            io::Error::from_raw_os_error(r)
        } else {
            io::Error::last_os_error()
        });
    }
    // SAFETY: `name` is NUL-terminated (ptsname_r succeeded); O_NOCTTY: the agent never takes it as its own terminal.
    let s = unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if s < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `s` is a valid fd that nothing else owns.
    let slave = unsafe { OwnedFd::from_raw_fd(s) };
    set_winsize(master.as_raw_fd(), cols, rows)?;
    Ok(PtyPair { master, slave })
}

/// `TIOCSWINSZ`: the kernel's PTY driver sends `SIGWINCH` to the terminal's foreground process group by itself.
pub(crate) fn set_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one winsize from a valid pointer.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Give a terminal's slave to the user its command runs as (`0620`, as `login` leaves one), so that user can open
/// `/dev/tty` and `/dev/pts/N` itself.
pub(crate) fn give_to(slave: &OwnedFd, uid: u32, gid: u32) -> io::Result<()> {
    let fd = slave.as_raw_fd();
    // SAFETY: fchown and fchmod on our own fd.
    if unsafe { libc::fchown(fd, uid, gid) } != 0 || unsafe { libc::fchmod(fd, 0o620) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `TIOCGWINSZ`: (cols, rows) (tests).
#[cfg(test)]
pub(crate) fn get_winsize(fd: RawFd) -> io::Result<(u16, u16)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize to a valid pointer.
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ws.ws_col, ws.ws_row))
}

/// The `pre_exec` hook of a `pty` exec. Runs between fork and exec, so only async-signal-safe calls: the OOM reset
/// every exec gets, then `setsid` (a session and process group of its own: the group id is the pid, as with
/// `process_group(0)` for pipes, which must not be set here since a group leader cannot `setsid`), then the slave,
/// already `dup2`ed onto fds 0, 1 and 2 by `Command`, becomes its controlling terminal. The slave's and the master's
/// original fds are `O_CLOEXEC` and close at the exec.
pub(crate) fn child_setup() -> io::Result<()> {
    crate::reset_oom_score_adj()?;
    // SAFETY: setsid and ioctl(TIOCSCTTY) without pointers, on the child's own fd 0.
    unsafe {
        if libc::setsid() < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The master as the resize path sees it: under its own lock, so a resize and the close never race, and a resize after
/// the close is a no-op (never an `ioctl` on an fd number that may name something else by then).
pub(crate) struct PtyMaster {
    fd: Mutex<Option<OwnedFd>>,
}

impl PtyMaster {
    pub(crate) fn new(fd: OwnedFd) -> PtyMaster {
        PtyMaster {
            fd: Mutex::new(Some(fd)),
        }
    }

    /// Resize the terminal; `false` once it is closed (or should the `ioctl` fail).
    pub(crate) fn resize(&self, cols: u16, rows: u16) -> bool {
        let g = self.fd.lock().unwrap_or_else(|p| p.into_inner());
        match &*g {
            Some(fd) => set_winsize(fd.as_raw_fd(), cols, rows).is_ok(),
            None => false,
        }
    }

    /// A dup of the master (`O_CLOEXEC`), sharing its file status flags (`O_NONBLOCK`).
    fn dup(&self) -> io::Result<File> {
        let g = self.fd.lock().unwrap_or_else(|p| p.into_inner());
        match &*g {
            Some(fd) => fd.try_clone().map(File::from),
            None => Err(io::Error::from_raw_os_error(libc::EBADF)),
        }
    }

    fn close(&self) {
        drop(self.fd.lock().unwrap_or_else(|p| p.into_inner()).take());
    }

    /// The master's raw fd while it is open (tests).
    #[cfg(test)]
    pub(crate) fn raw_fd(&self) -> Option<RawFd> {
        self.fd
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|f| f.as_raw_fd())
    }
}

/// Dropped only after the exec's group is killed and its leader reaped (it rides with the stdin feed into
/// `kill_reap_close`): closes the master and stops the output reader, whose own dup closes as it returns.
pub(crate) struct PtyEnd {
    pub(crate) master: Arc<PtyMaster>,
    stop: Option<UnixStream>,
}

impl Drop for PtyEnd {
    fn drop(&mut self) {
        self.master.close();
        if let Some(s) = &self.stop {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

/// The master's output as a plain `Read` for the exec's output pump: waits in `poll(2)` on the master (non-blocking)
/// and on a stop socket, so the teardown ends it even while something outside the exec's group holds the slave open.
/// `EIO` (every slave fd closed: the terminal is hung up) and the stop read as EOF.
pub(crate) struct PtyReader {
    master: File,
    stop: UnixStream,
}

impl Read for PtyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.master.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut fds = [
                        libc::pollfd {
                            fd: self.master.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: self.stop.as_raw_fd(),
                            events: libc::POLLIN | libc::POLLRDHUP,
                            revents: 0,
                        },
                    ];
                    crate::exec_ctl::poll_forever(&mut fds)?;
                    if fds[1].revents != 0 {
                        return Ok(0);
                    }
                    // Readable, hung up or an error on the master: the next read says which.
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// What the agent does with one terminal: the end (for the teardown), the output reader (for the pump) and a writer
/// (for the stdin feed), each its own dup of the master.
pub(crate) struct PtyIo {
    pub(crate) end: PtyEnd,
    pub(crate) reader: PtyReader,
    pub(crate) writer: File,
}

/// Split the master. On an error the end comes back on its own, to be dropped after the kill and the reap.
pub(crate) fn split(master: OwnedFd) -> Result<PtyIo, (PtyEnd, io::Error)> {
    let master = Arc::new(PtyMaster::new(master));
    let parts = (|| {
        let (stop_tx, stop_rx) = UnixStream::pair()?;
        Ok::<_, io::Error>((stop_tx, stop_rx, master.dup()?, master.dup()?))
    })();
    match parts {
        Ok((stop_tx, stop_rx, rd, wr)) => Ok(PtyIo {
            end: PtyEnd {
                master,
                stop: Some(stop_tx),
            },
            reader: PtyReader {
                master: rd,
                stop: stop_rx,
            },
            writer: wr,
        }),
        Err(e) => Err((PtyEnd { master, stop: None }, e)),
    }
}

/// How many times [`kill_session`] rescans `/proc` at most. Each pass kills every member it finds, and a killed process
/// can no longer fork (`fork` fails once a fatal signal is pending), so only children forked in the moment before a
/// kill are left for the next pass; a real session is clean after two or three.
const MAX_SESSION_SWEEPS: usize = 64;

/// `(state, process group, session)` from the raw bytes of `/proc/<pid>/stat` (P2-D). The command name (field 2) is in
/// parentheses and is whatever bytes the process was given (a file name, `prctl(PR_SET_NAME)`), cut by the kernel at
/// a byte count that may fall inside a UTF-8 character: it may hold spaces, parentheses and invalid UTF-8
/// (`(a) b (\xe3)`). So the file is never read as text, and the fields are read after the *last* `)`; everything after
/// it is the kernel's own ASCII.
pub(crate) fn parse_stat(stat: &[u8]) -> Option<(char, i32, i32)> {
    let rest = &stat[stat.iter().rposition(|&b| b == b')')? + 1..];
    let mut f = std::str::from_utf8(rest).ok()?.split_ascii_whitespace();
    let state = f.next()?;
    let mut chars = state.chars();
    let (Some(state), None) = (chars.next(), chars.next()) else {
        return None;
    };
    let _ppid = f.next()?;
    let pgrp = f.next()?.parse().ok()?;
    let sid = f.next()?.parse().ok()?;
    Some((state, pgrp, sid))
}

/// `(pid, process group)` of every process `/proc` shows in session `sid`, whatever its state (P2-D). Zombies are kept:
/// a live multi-threaded process whose main thread called `pthread_exit` shows as `Z` too, and SIGKILLing a real zombie
/// is a harmless no-op ([`kill_session`]'s `killed` set keeps it from being rescanned forever). A process that is gone
/// by the time its `stat` is read is skipped.
fn session_members(sid: i32) -> Vec<(i32, i32)> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| pid > 0)
        .filter_map(|pid| {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
            let (_, pgrp, s) = parse_stat(&stat)?;
            (s == sid).then_some((pid, pgrp))
        })
        .collect()
}

/// What [`kill_session`] may SIGKILL for one member `(pid, pgrp)` of session `sid`, given the agent's own `(pid,
/// process group)`: its process group (`None` for the leader's own, which the caller has killed already) and itself.
/// Defense in depth (M6): nothing read from `/proc` ever becomes `kill(-1)` ("every process"), `kill(0)` (the agent's
/// own group), a signal to init or to the agent itself, should `/proc` say something no real session member can.
fn kill_targets(pid: i32, pgrp: i32, sid: i32, own: (i32, i32)) -> (Option<i32>, Option<i32>) {
    let group = (pgrp > 1 && pgrp != sid && pgrp != own.1).then_some(pgrp);
    let process = (pid > 1 && pid != own.0).then_some(pid);
    (group, process)
}

/// SIGKILL every process in session `sid` and every process group they are in (P2-7; see the module docs). The caller
/// guarantees `sid` is the pid of its own *unreaped* child that called `setsid` (a `pty` exec's leader): while it is
/// unreaped no other session can have that id, so nothing outside this exec is ever hit through it. Rescans until a
/// pass finds no member it has not killed yet (a child forked just before its parent's kill), at most
/// [`MAX_SESSION_SWEEPS`] times, and logs if members are still appearing then. Without `/proc` this does nothing
/// beyond the caller's own group kill.
///
/// The process group ids come from `/proc` too and are used at once, in the pass that read them. Such an id could only
/// name an unrelated group if, in the moment between the read and the kill, every member of the group exited and was
/// reaped and the pid space wrapped around to hand the id out again.
pub(crate) fn kill_session(sid: i32) {
    // SAFETY: getpgrp without pointers.
    let own = (std::process::id() as i32, unsafe { libc::getpgrp() });
    let mut killed = std::collections::HashSet::new();
    for _ in 0..MAX_SESSION_SWEEPS {
        let fresh: Vec<(i32, i32)> = session_members(sid)
            .into_iter()
            .filter(|(pid, _)| !killed.contains(pid))
            .collect();
        if fresh.is_empty() {
            return;
        }
        for (pid, pgrp) in fresh {
            let (group, process) = kill_targets(pid, pgrp, sid, own);
            // SAFETY: kill(2) without pointers, on a group and a process `/proc` showed in our child's session.
            unsafe {
                if let Some(g) = group {
                    libc::kill(-g, libc::SIGKILL);
                }
                if let Some(p) = process {
                    libc::kill(p, libc::SIGKILL);
                }
            }
            killed.insert(pid);
        }
    }
    eprintln!(
        "sbx-guest-agent: pty session {sid}: new members still appearing after {MAX_SESSION_SWEEPS} sweeps; \
         giving up, some may survive"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pty_pair_is_sized_cloexec_and_its_master_closes_once() {
        let p = open(100, 30).unwrap();
        assert_eq!(get_winsize(p.master.as_raw_fd()).unwrap(), (100, 30));
        // The slave sees the same size.
        assert_eq!(get_winsize(p.slave.as_raw_fd()).unwrap(), (100, 30));
        for fd in [p.master.as_raw_fd(), p.slave.as_raw_fd()] {
            // SAFETY: F_GETFD on our own fd.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags & libc::FD_CLOEXEC != 0, "fd {fd} is not close-on-exec");
        }
        // SAFETY: isatty on our own fd.
        assert_eq!(unsafe { libc::isatty(p.slave.as_raw_fd()) }, 1);
        let slave = p.slave;
        let Ok(io) = split(p.master) else { panic!("split") };
        let m = io.end.master.clone();
        assert!(m.resize(132, 43));
        assert_eq!(get_winsize(slave.as_raw_fd()).unwrap(), (132, 43));
        let mut reader = io.reader;
        drop(io.writer);
        drop(io.end);
        // Closed: a resize is a no-op and the reader is stopped (EOF), even though the slave is still open.
        assert_eq!(m.raw_fd(), None);
        assert!(!m.resize(10, 10));
        assert_eq!(get_winsize(slave.as_raw_fd()).unwrap(), (132, 43));
        let mut buf = [0u8; 16];
        assert_eq!(reader.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn stat_fields_are_read_after_the_last_parenthesis() {
        assert_eq!(
            parse_stat(b"4242 (sleep) S 1 4240 4200 34816 4240 4194304 0 0"),
            Some(('S', 4240, 4200))
        );
        // A command name with spaces and parentheses, as a process may set it (prctl PR_SET_NAME, a file name).
        assert_eq!(
            parse_stat(b"7 (a) b (c)) 1 2 3) R 1 99 77 0 -1"),
            Some(('R', 99, 77))
        );
        assert_eq!(parse_stat(b"8 ()) Z 1 5 5 0"), Some(('Z', 5, 5)));
        for bad in [
            "",
            "9 (x",
            "9 (x) S 1 2",
            "9 (x) S 1 a 3",
            "9 (x) SS 1 2 3",
            "9 (x)",
        ] {
            assert_eq!(parse_stat(bad.as_bytes()), None, "{bad:?}");
        }
        // This process, read for real: our own session and group.
        let own = std::fs::read("/proc/self/stat").unwrap();
        // SAFETY: getpgrp/getsid without pointers.
        let (pgrp, sid) = unsafe { (libc::getpgrp(), libc::getsid(0)) };
        let (_, p, s) = parse_stat(&own).unwrap();
        assert_eq!((p, s), (pgrp, sid));
    }

    /// P2-D: a command name is bytes, not text. The kernel cuts it at 15 bytes, inside a character if need be
    /// (`./ab日本語テスト.sh` runs as `ab日本語テ` + a lone 0xe3), and a process may name itself anything; the fields
    /// after it still parse, whatever `)`, fake fields or invalid UTF-8 come before.
    #[test]
    fn stat_bytes_parse_whatever_the_command_name_holds() {
        let cut = "ab日本語テスト.sh".as_bytes();
        let mut stat = b"4242 (".to_vec();
        stat.extend_from_slice(&cut[..15]);
        stat.extend_from_slice(b") S 1 4240 4200 34816 4240 4194304 0 0");
        assert!(
            std::str::from_utf8(&stat).is_err(),
            "the fixture must not be UTF-8"
        );
        assert_eq!(parse_stat(&stat), Some(('S', 4240, 4200)));
        for (stat, want) in [
            // `)` and fake fields inside the name, then invalid UTF-8 (a lone continuation byte, 0xff).
            (
                &b"7 (a) Z 1 1 1 \x80\xff) S 1 99 77 0 -1"[..],
                Some(('S', 99, 77)),
            ),
            (&b"7 (\xe3)) R 1 5 6 0"[..], Some(('R', 5, 6))),
            // A zombie still parses (P2-D: zombies are swept too).
            (&b"8 (\xff\xfe) Z 1 5 5 0"[..], Some(('Z', 5, 5))),
            // Only the kernel's own fields after the last `)` must be ASCII numbers.
            (&b"9 (x) S 1 \xff 3"[..], None),
            (&b"9 (\xe3 S 1 2 3"[..], None),
        ] {
            assert_eq!(parse_stat(stat), want, "{:?}", String::from_utf8_lossy(stat));
        }
    }

    /// M6: nothing from `/proc` becomes `kill(-1)`, `kill(0)`, a signal to init or the agent, or a second kill of the
    /// leader's own group.
    #[test]
    fn the_sweep_never_targets_every_process_init_or_the_agent() {
        let own = (500, 400);
        let sid = 1000;
        // An ordinary job in a group of its own.
        assert_eq!(kill_targets(1002, 1001, sid, own), (Some(1001), Some(1002)));
        // In the leader's group: only the process (the caller killed that group already).
        assert_eq!(kill_targets(1003, sid, sid, own), (None, Some(1003)));
        // Group ids kill(2) reads as "every process" (-1) or "my own group" (0), and the agent's own group.
        for pgrp in [-5, 0, 1, 400] {
            assert_eq!(
                kill_targets(1004, pgrp, sid, own),
                (None, Some(1004)),
                "pgrp {pgrp}"
            );
        }
        // Init, pid 0 or below, and the agent itself are never signalled.
        for pid in [-1, 0, 1, 500] {
            assert_eq!(kill_targets(pid, 1001, sid, own), (Some(1001), None), "pid {pid}");
        }
    }

    /// The parent pid and state of `pid` (the sweep's own parser not involved).
    fn ppid_and_state(pid: i32) -> Option<(i32, u8)> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let rest = &stat[stat.iter().rposition(|&b| b == b')')? + 2..];
        let mut f = rest.split(|&b| b == b' ');
        let state = *f.next()?.first()?;
        let ppid = std::str::from_utf8(f.next()?).ok()?.parse().ok()?;
        Some((ppid, state))
    }

    /// P2-D on a real session: a member whose name is not UTF-8 and a zombie are both found and swept. The leader
    /// (`sleep` under a name cut inside a character, with a `)` in it) has a zombie child it never reaps.
    #[test]
    fn the_sweep_sees_members_with_non_utf8_names_and_zombies() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        /// Kills and reaps the leader should the test fail before the sweep did.
        struct Reap(Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let d = tempfile::tempdir().unwrap();
        let sleep = ["/bin/sleep", "/usr/bin/sleep"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .expect("no sleep binary");
        let name: &[u8] = b"a) Z 1 1 1 \xe6\x97";
        let link = d.path().join(std::ffi::OsStr::from_bytes(name));
        std::os::unix::fs::symlink(sleep, &link).unwrap();
        let mut cmd = Command::new(&link);
        // argv[0] stays `sleep` for a multi-call build; the kernel names the process after the file.
        cmd.arg0("sleep")
            .arg("1000")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only setsid, fork and _exit, all async-signal-safe, between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                match libc::fork() {
                    0 => libc::_exit(0), // the zombie-to-be: `sleep` never reaps it
                    -1 => Err(io::Error::last_os_error()),
                    _ => Ok(()),
                }
            });
        }
        let mut leader = Reap(cmd.spawn().unwrap());
        let sid = leader.0.id() as i32;

        let t = Instant::now();
        let zombie = loop {
            let zombie = std::fs::read_dir("/proc")
                .unwrap()
                .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
                .find(|&p| ppid_and_state(p) == Some((sid, b'Z')));
            if let Some(z) = zombie {
                break z;
            }
            assert!(t.elapsed() < Duration::from_secs(5), "no zombie child appeared");
            std::thread::sleep(Duration::from_millis(20));
        };
        let stat = std::fs::read(format!("/proc/{sid}/stat")).unwrap();
        assert!(
            stat.windows(name.len()).any(|w| w == name) && std::str::from_utf8(&stat).is_err(),
            "the leader's stat does not carry the non-UTF-8 name: {:?}",
            String::from_utf8_lossy(&stat)
        );
        let mut members = session_members(sid);
        members.sort_unstable();
        let mut want = vec![(sid, sid), (zombie, sid)];
        want.sort_unstable();
        assert_eq!(members, want);

        kill_session(sid);
        let status = leader.0.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    #[test]
    fn the_initial_size_defaults_and_clamps() {
        assert_eq!(initial_size(None, None), (80, 24));
        assert_eq!(initial_size(Some(0), Some(5000)), (1, 1000));
        assert_eq!(initial_size(Some(1000), Some(1)), (1000, 1));
        assert_eq!(initial_size(Some(132), None), (132, 24));
    }
}
