//! Out-of-band exec control: the table of active execs that a fresh connection's `ExecSignal { id, signal }`,
//! `ExecKill { id }` and `ExecResize { id, cols, rows }` reach, so none waits behind the megabytes of unread stdin on
//! the exec's own stream.
//!
//! An exec started with an `exec_id` is registered *before* its command is spawned (a duplicate id is refused then,
//! with nothing started) and moves through:
//!
//! * `Starting`: no process group yet. Signals are queued (at most [`MAX_PENDING_SIGNALS`]) and delivered the moment
//!   it runs; an `ExecKill` marks it killed, and it is SIGKILLed the moment it runs. The latest resize of a `pty` exec
//!   is kept and applied the moment it runs.
//! * `Running { pgid, pty, .. }`: signals go to `-pgid`, and resizes to the terminal's master (`pty`), *under the
//!   entry's lock*. The master is closed only after the leader is reaped, so never while the entry says `Running`.
//! * `Reaping`: `exec-control` has SIGKILLed the group and removed the id from the table, and is about to reap the
//!   leader. No signal is ever sent from here on, so none can hit a reused pid: the leader is unreaped (its pid, which
//!   is the group id, pinned) for as long as the entry says `Running`, because the move to `Reaping` happens under the
//!   same lock, before `reap`. No resize is applied from here on either.
//! * `Reaped`: the leader is reaped and the command's stdin closed (after the kill, never before: P2-1); `ExecKill`
//!   waiters are woken.
//!
//! [`ExecRegistration`] is an RAII guard: whatever way the exec ends (an early return, a panic), its `Drop` takes the id
//! out of the table, marks it `Reaped` and wakes the waiters, so an id never leaks and an `ExecKill` never hangs on it.
//!
//! Lock order: the table's lock is never held while an entry's lock is taken (or waited on): look up, clone the
//! `Arc`, unlock, then lock the entry.

use std::collections::HashMap;
use std::fmt;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::pty::PtyMaster;

/// Signals queued for an exec that has not started its command yet.
pub(crate) const MAX_PENDING_SIGNALS: usize = 64;

/// How long `ExecKill` waits for the exec to be reaped before it answers.
pub(crate) const KILL_REAP_WAIT: Duration = Duration::from_secs(5);

/// The agent's table of active execs (shared by all its connections; see `AgentConfig`).
#[derive(Default)]
pub(crate) struct ActiveExecs {
    map: Mutex<HashMap<String, Arc<ExecEntry>>>,
}

impl fmt::Debug for ActiveExecs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveExecs")
            .field("active", &self.lock().len())
            .finish()
    }
}

impl ActiveExecs {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<ExecEntry>>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The entry for `id`, if it is active. The table's lock is released before this returns.
    pub(crate) fn get(&self, id: &str) -> Option<Arc<ExecEntry>> {
        self.lock().get(id).cloned()
    }

    /// Execs in the table (tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

pub(crate) struct ExecEntry {
    state: Mutex<ExecEntryState>,
    cv: Condvar,
}

pub(crate) struct ExecEntryState {
    pub(crate) phase: ExecPhase,
    /// `ExecKill` was asked for: no grace, SIGKILL now (or the moment the exec runs).
    pub(crate) killed: bool,
    /// The exec runs on a pseudo-terminal (its `ExecStart` asked for `pty`): only then is a resize taken.
    pub(crate) pty: bool,
}

pub(crate) enum ExecPhase {
    Starting {
        pending_signals: Vec<i32>,
        /// The latest resize asked for while it was starting.
        pending_resize: Option<(u16, u16)>,
    },
    Running {
        pgid: i32,
        /// A clone of the exec connection's read side: `ExecKill` shuts its read half down, which ends a read that is
        /// in the middle of a frame. Our write half is not shut down, but whether the peer still takes an `ExecExit`
        /// after that is the transport's business (Firecracker may treat the `SHUTDOWN(RCV)` as the end of the
        /// connection): nothing relies on that exit arriving; `ExecKill`'s own answer is the confirmation.
        conn: UnixStream,
        kill_wake: Arc<KillWake>,
        /// The terminal's master for a `pty` exec (`None` when it runs on pipes).
        pty: Option<Arc<PtyMaster>>,
    },
    Reaping,
    Reaped,
}

impl ExecEntry {
    pub(crate) fn lock(&self) -> MutexGuard<'_, ExecEntryState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set(&self, phase: ExecPhase) {
        let mut st = self.lock();
        let reaped = matches!(phase, ExecPhase::Reaped);
        st.phase = phase;
        if reaped {
            self.cv.notify_all();
        }
    }

    /// `ExecKill` on this entry: SIGKILL the group (now, or as soon as it runs), wake `exec-control` wherever it waits,
    /// then wait (at most `limit`) until the leader is reaped. `Some(true)` reaped, `Some(false)` not within `limit`,
    /// `None` when it had already been reaped before the kill (nothing to kill: `not_found`).
    pub(crate) fn kill_and_wait(&self, limit: Duration) -> Option<bool> {
        let mut st = self.lock();
        if matches!(st.phase, ExecPhase::Reaped) {
            return None;
        }
        st.killed = true;
        self.cv.notify_all(); // ends a grace wait at once
        if let ExecPhase::Running {
            pgid,
            conn,
            kill_wake,
            ..
        } = &st.phase
        {
            // SAFETY: kill(2) on the exec's own process group; under this lock the leader is unreaped (see the module
            // docs), so the group id cannot name another process.
            unsafe { libc::kill(-*pgid, libc::SIGKILL) };
            kill_wake.trigger();
            let _ = conn.shutdown(Shutdown::Read);
        }
        let (st, _) = self
            .cv
            .wait_timeout_while(st, limit, |s| !matches!(s.phase, ExecPhase::Reaped))
            .unwrap_or_else(|p| p.into_inner());
        Some(matches!(st.phase, ExecPhase::Reaped))
    }
}

/// What a signal request found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SignalOutcome {
    /// Sent to the running group, or queued for a starting exec.
    Delivered,
    /// The exec is ending or has ended.
    Gone,
}

impl ExecEntry {
    /// `ExecSignal` on this entry (the caller has checked `1..=64`).
    pub(crate) fn signal(&self, sig: i32) -> SignalOutcome {
        let mut st = self.lock();
        match &mut st.phase {
            ExecPhase::Starting { pending_signals, .. } => {
                if pending_signals.len() < MAX_PENDING_SIGNALS {
                    pending_signals.push(sig);
                }
                SignalOutcome::Delivered
            }
            ExecPhase::Running { pgid, .. } => {
                // SAFETY: kill(2) on the exec's own process group, its leader pinned while the entry is `Running`.
                unsafe { libc::kill(-*pgid, sig) };
                SignalOutcome::Delivered
            }
            ExecPhase::Reaping | ExecPhase::Reaped => SignalOutcome::Gone,
        }
    }

    /// `ExecResize` on this entry (the caller has checked the size): applied to a running `pty` exec's terminal under
    /// the entry's lock, or kept for one that is still starting.
    pub(crate) fn resize(&self, cols: u16, rows: u16) -> ResizeOutcome {
        let mut st = self.lock();
        let pty = st.pty;
        match &mut st.phase {
            ExecPhase::Reaping | ExecPhase::Reaped => ResizeOutcome::Gone,
            _ if !pty => ResizeOutcome::NotPty,
            ExecPhase::Starting { pending_resize, .. } => {
                *pending_resize = Some((cols, rows));
                ResizeOutcome::Applied
            }
            ExecPhase::Running { pty: Some(m), .. } => {
                if m.resize(cols, rows) {
                    ResizeOutcome::Applied
                } else {
                    ResizeOutcome::Gone
                }
            }
            // Asked for a terminal but runs without one: it never gets here (no terminal, no command).
            ExecPhase::Running { pty: None, .. } => ResizeOutcome::NotPty,
        }
    }
}

/// What a resize request found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResizeOutcome {
    /// Applied to the terminal, or kept for an exec still starting.
    Applied,
    /// The exec runs without a terminal.
    NotPty,
    /// The exec is ending or has ended.
    Gone,
}

/// Wakes `exec-control` out of its waits when `ExecKill` comes: a flag, plus our end of a socket pair whose other end
/// `exec-control` polls; shutting ours down makes theirs readable (EOF) and hung up at once.
pub(crate) struct KillWake {
    killed: AtomicBool,
    tx: UnixStream,
}

impl KillWake {
    /// A wake and the fd for `exec-control` to poll (it owns that end).
    pub(crate) fn new() -> std::io::Result<(Arc<KillWake>, UnixStream)> {
        let (tx, rx) = UnixStream::pair()?;
        Ok((
            Arc::new(KillWake {
                killed: AtomicBool::new(false),
                tx,
            }),
            rx,
        ))
    }

    pub(crate) fn trigger(&self) {
        self.killed.store(true, Ordering::SeqCst);
        let _ = self.tx.shutdown(Shutdown::Both);
    }

    #[cfg(test)]
    pub(crate) fn is_triggered(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }
}

/// Why an exec id could not be registered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RegisterErr {
    Duplicate,
}

/// One exec's place in the table (see the module docs). Without an id it is a no-op that only answers the grace wait.
pub(crate) struct ExecRegistration {
    inner: Option<(Arc<ActiveExecs>, String, Arc<ExecEntry>)>,
}

impl ExecRegistration {
    /// No id: nothing is registered.
    pub(crate) fn none() -> ExecRegistration {
        ExecRegistration { inner: None }
    }

    /// Put `id` in the table as `Starting`; refused, with the active exec untouched, while `id` is in it. `pty`: the
    /// exec asked for a terminal (a resize for one that did not is refused).
    pub(crate) fn register(
        execs: &Arc<ActiveExecs>,
        id: &str,
        pty: bool,
    ) -> Result<ExecRegistration, RegisterErr> {
        let entry = Arc::new(ExecEntry {
            state: Mutex::new(ExecEntryState {
                phase: ExecPhase::Starting {
                    pending_signals: Vec::new(),
                    pending_resize: None,
                },
                killed: false,
                pty,
            }),
            cv: Condvar::new(),
        });
        let mut map = execs.lock();
        if map.contains_key(id) {
            return Err(RegisterErr::Duplicate);
        }
        map.insert(id.to_string(), entry.clone());
        drop(map);
        Ok(ExecRegistration {
            inner: Some((execs.clone(), id.to_string(), entry)),
        })
    }

    pub(crate) fn is_registered(&self) -> bool {
        self.inner.is_some()
    }

    fn entry(&self) -> Option<&Arc<ExecEntry>> {
        self.inner.as_ref().map(|(_, _, e)| e)
    }

    /// `Starting` -> `Running`, under the entry's lock: the latest resize asked for meanwhile is applied to the
    /// terminal (`pty`) and the queued signals are delivered now; when `ExecKill` came while it was starting, the group
    /// is SIGKILLed and `kill_wake` triggered instead (`exec-control` then tears it down at once, without the grace).
    /// Returns whether it was killed.
    pub(crate) fn start_running(
        &self,
        pgid: i32,
        conn: UnixStream,
        kill_wake: Arc<KillWake>,
        pty: Option<Arc<PtyMaster>>,
    ) -> bool {
        let Some(e) = self.entry() else {
            return false;
        };
        let mut st = e.lock();
        let (pending, resize) = match &mut st.phase {
            ExecPhase::Starting {
                pending_signals,
                pending_resize,
            } => (std::mem::take(pending_signals), pending_resize.take()),
            _ => (Vec::new(), None),
        };
        let killed = st.killed;
        if killed {
            // SAFETY: kill(2) on our own, unreaped child's process group.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            kill_wake.trigger();
        } else {
            // The size first: a SIGWINCH handler the command runs for a queued signal then already sees it.
            if let (Some(m), Some((cols, rows))) = (&pty, resize) {
                m.resize(cols, rows);
            }
            for sig in pending {
                // SAFETY: as above.
                unsafe { libc::kill(-pgid, sig) };
            }
        }
        st.phase = ExecPhase::Running {
            pgid,
            conn,
            kill_wake,
            pty,
        };
        killed
    }

    /// An in-band `Resize` of this exec's terminal `master`, from its own `exec-control`: through the entry (under its
    /// lock, as `ExecResize`) when it has an id, else on the master directly (the same thread moves it to `Reaping`
    /// later, so never after that either).
    pub(crate) fn resize_in_band(&self, master: &PtyMaster, cols: u16, rows: u16) {
        match self.entry() {
            Some(e) => {
                let _ = e.resize(cols, rows);
            }
            None => {
                master.resize(cols, rows);
            }
        }
    }

    pub(crate) fn is_killed(&self) -> bool {
        self.entry().is_some_and(|e| e.lock().killed)
    }

    /// After the command exited, wait up to `grace` before the group is killed (see `SESSION_END_GRACE`); an
    /// `ExecKill` ends the wait at once.
    pub(crate) fn wait_grace(&self, grace: Duration) {
        match self.entry() {
            None => std::thread::sleep(grace),
            Some(e) => {
                let st = e.lock();
                let _ =
                    e.cv.wait_timeout_while(st, grace, |s| !s.killed)
                        .unwrap_or_else(|p| p.into_inner());
            }
        }
    }

    /// Right after the final SIGKILL and before `reap`: the id leaves the table and the entry says `Reaping`, so no
    /// signal is sent to the group id from here on.
    pub(crate) fn unregister_before_reap(&self) {
        if let Some((execs, id, e)) = &self.inner {
            remove_if_same(execs, id, e);
            e.set(ExecPhase::Reaping);
        }
    }

    /// The leader is reaped and the stdin closed: wake `ExecKill` waiters.
    pub(crate) fn mark_reaped(&self) {
        if let Some(e) = self.entry() {
            e.set(ExecPhase::Reaped);
        }
    }
}

fn remove_if_same(execs: &ActiveExecs, id: &str, e: &Arc<ExecEntry>) {
    let mut map = execs.lock();
    if map.get(id).is_some_and(|cur| Arc::ptr_eq(cur, e)) {
        map.remove(id);
    }
}

impl Drop for ExecRegistration {
    fn drop(&mut self) {
        if let Some((execs, id, e)) = &self.inner {
            remove_if_same(execs, id, e);
            e.set(ExecPhase::Reaped);
        }
    }
}

/// `poll(2)` on `fds` without a timeout, retried on `EINTR`.
pub(crate) fn poll_forever(fds: &mut [libc::pollfd]) -> std::io::Result<()> {
    loop {
        // SAFETY: a valid, correctly sized array of pollfd.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if r >= 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Before `exec-control` reads its next frame: wait until `reader` has something (a frame, EOF, a hangup) or the kill
/// wake fires. `false` when killed (stop reading at once). A poll error reads as "go ahead" (the read decides).
pub(crate) fn wait_readable_or_killed(reader: &impl AsRawFd, kill_fd: RawFd) -> bool {
    let mut fds = [
        libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        },
        libc::pollfd {
            fd: kill_fd,
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        },
    ];
    match poll_forever(&mut fds) {
        Ok(()) => fds[1].revents == 0,
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registration_is_unique_and_always_leaves_the_table() {
        let execs = Arc::new(ActiveExecs::default());
        let a = ExecRegistration::register(&execs, "ex_a", false).unwrap();
        assert_eq!(
            ExecRegistration::register(&execs, "ex_a", false).err(),
            Some(RegisterErr::Duplicate)
        );
        assert_eq!(execs.len(), 1);
        let entry = execs.get("ex_a").unwrap();
        drop(a);
        assert_eq!(execs.len(), 0);
        assert!(matches!(entry.lock().phase, ExecPhase::Reaped));
        // A kill on an entry that was already reaped finds nothing to kill.
        assert_eq!(entry.kill_and_wait(Duration::from_millis(10)), None);
        assert_eq!(entry.signal(15), SignalOutcome::Gone);
        // The id is free again.
        let _b = ExecRegistration::register(&execs, "ex_a", false).unwrap();
        // A stale registration never removes the id's next holder.
        let stale = ExecRegistration {
            inner: Some((execs.clone(), "ex_a".into(), entry)),
        };
        drop(stale);
        assert_eq!(execs.len(), 1);
    }

    #[test]
    fn signals_wait_for_the_start_and_are_bounded() {
        let execs = Arc::new(ActiveExecs::default());
        let r = ExecRegistration::register(&execs, "ex_s", false).unwrap();
        let e = execs.get("ex_s").unwrap();
        for _ in 0..(MAX_PENDING_SIGNALS + 10) {
            assert_eq!(e.signal(libc::SIGCONT), SignalOutcome::Delivered);
        }
        match &e.lock().phase {
            ExecPhase::Starting { pending_signals, .. } => {
                assert_eq!(pending_signals.len(), MAX_PENDING_SIGNALS)
            }
            _ => panic!("not starting"),
        }
        r.unregister_before_reap();
        assert_eq!(execs.len(), 0);
        assert_eq!(e.signal(15), SignalOutcome::Gone);
    }

    #[test]
    fn a_kill_before_the_start_waits_for_the_reap() {
        let execs = Arc::new(ActiveExecs::default());
        let r = ExecRegistration::register(&execs, "ex_k", false).unwrap();
        let e = execs.get("ex_k").unwrap();
        let waiter = std::thread::spawn(move || e.kill_and_wait(Duration::from_secs(5)));
        let t = std::time::Instant::now();
        while !r.is_killed() {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        // The grace wait ends at once for a killed exec.
        let t = std::time::Instant::now();
        r.wait_grace(Duration::from_secs(10));
        assert!(t.elapsed() < Duration::from_secs(1));
        assert!(!waiter.is_finished(), "answered before the reap");
        r.unregister_before_reap();
        r.mark_reaped();
        assert_eq!(waiter.join().unwrap(), Some(true));
    }

    #[test]
    fn the_kill_wake_wakes_a_poll() {
        let (w, rx) = KillWake::new().unwrap();
        let (a, _b) = UnixStream::pair().unwrap();
        let fd = rx.as_raw_fd();
        let h = std::thread::spawn(move || wait_readable_or_killed(&a, fd));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!h.is_finished());
        w.trigger();
        assert!(w.is_triggered());
        assert!(!h.join().unwrap());
        drop(rx);
    }

    /// A resize while a `pty` exec is starting is kept (the latest one wins) and applied the moment it runs, under the
    /// entry's lock; once it is reaping, none is applied. A resize of an exec without a terminal is refused.
    #[test]
    fn a_resize_while_starting_is_applied_when_it_runs_and_never_after_reaping() {
        use crate::pty;
        let execs = Arc::new(ActiveExecs::default());
        let r = ExecRegistration::register(&execs, "ex_p", true).unwrap();
        let e = execs.get("ex_p").unwrap();
        assert_eq!(e.resize(90, 20), ResizeOutcome::Applied);
        assert_eq!(e.resize(120, 40), ResizeOutcome::Applied);
        let p = pty::open(80, 24).unwrap();
        let slave = p.slave;
        let master = Arc::new(pty::PtyMaster::new(p.master));
        let (wake, _rx) = KillWake::new().unwrap();
        let (conn, _peer) = UnixStream::pair().unwrap();
        // Our own pid as the "group": no signal is queued, so nothing is sent to it.
        let me = std::process::id() as i32;
        assert!(!r.start_running(me, conn, wake, Some(master.clone())));
        assert_eq!(pty::get_winsize(slave.as_raw_fd()).unwrap(), (120, 40));
        assert_eq!(e.resize(132, 43), ResizeOutcome::Applied);
        assert_eq!(pty::get_winsize(slave.as_raw_fd()).unwrap(), (132, 43));
        r.resize_in_band(&master, 100, 30);
        assert_eq!(pty::get_winsize(slave.as_raw_fd()).unwrap(), (100, 30));
        r.unregister_before_reap();
        assert_eq!(e.resize(10, 10), ResizeOutcome::Gone);
        r.resize_in_band(&master, 10, 10);
        assert_eq!(pty::get_winsize(slave.as_raw_fd()).unwrap(), (100, 30));

        let plain = ExecRegistration::register(&execs, "ex_np", false).unwrap();
        let e = execs.get("ex_np").unwrap();
        assert_eq!(e.resize(80, 24), ResizeOutcome::NotPty);
        drop(plain);
        assert_eq!(e.resize(80, 24), ResizeOutcome::Gone);
    }
}
