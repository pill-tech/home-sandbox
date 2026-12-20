//! Host stdin -> a command's stdin pipe, written on its own `exec-stdin` thread so the `exec-control` thread never
//! blocks on the pipe.
//!
//! Before this, `exec-control` wrote each `Stdin` frame into the pipe itself. A command that does not read its stdin
//! (`sleep 600 < big-file`) filled the 64 KiB pipe, `write_all` blocked, and neither a `Signal` frame nor the host
//! hanging up was seen again until the command read or exited: past about 64 KiB of unread stdin a hung-up exec could
//! run on forever. This raises that ceiling for the in-band stream (see the bounds below); the out-of-band
//! `ExecSignal`/`ExecKill` path (an exec started with an `exec_id`, see `exec_ctl`) removes it.
//!
//! # Buffering and backpressure
//!
//! `exec-control` hands each `Stdin` frame to a FIFO queue ([`StdinFeed::push`], which never blocks) and the writer
//! thread drains it into the pipe in order. Every byte the host sends reaches the command, in order, or the command's
//! stdin is gone (it closed it or exited: `EPIPE`, and later bytes are dropped, as before).
//!
//! The queue is bounded: once [`STDIN_QUEUE_BYTES`] (1 MiB) are waiting, `exec-control` stops reading frames
//! ([`StdinFeed::wait_room`]) until the writer has made room, which pushes back on the host through the vsock
//! connection exactly as the blocking write did. Small frames are coalesced into the last queued chunk (up to
//! `CHUNK`), so the bound holds for memory and not only for payload: a stream of 1-byte frames costs about as much as
//! the same bytes in 64 KiB frames. So the agent holds at most `STDIN_QUEUE_BYTES` plus one frame (`MAX_FRAME`) per
//! exec, and a command that reads slowly (`tar x` from a slow disk) still gets every byte.
//!
//! # What stays prompt, and up to where
//!
//! Frames arrive in order on one stream: a frame behind unread stdin is only reached by reading, and holding or
//! dropping, the stdin in front of it. Holding it all is unbounded memory; dropping it silently corrupts the input of
//! a slow reader. The agent does neither, which gives these bounds for a command that does not read its stdin:
//!
//! * **Signals** are delivered at once while the stdin in front of them fits in the queue and the pipe: about
//!   1.1 MiB (`STDIN_QUEUE_BYTES` + one 64 KiB frame + the 64 KiB pipe). Past that a `Signal` frame waits until the
//!   command reads, exits, or the host hangs up.
//! * **Host hangup**: while it waits for room, `exec-control` polls the connection for `POLLRDHUP`/`POLLHUP`, which
//!   needs no read. On Firecracker (v1.18.0) vsock the guest only learns of the hangup from a `VSOCK_OP_SHUTDOWN`, and
//!   Firecracker sends that only after it reads EOF from the host socket, which it does not do while the guest's
//!   256 KiB receive window is full. So a hangup is seen at once up to about 1.4 MiB of unread stdin (the above + the
//!   window); past that the exec runs on until the command reads or exits. Over `AF_UNIX` (the tests) the peer's
//!   shutdown is reported at once however much is unread.
//!
//! These bounds hold for the in-band `Signal` frame and the hangup, which are all a host that omits `exec_id` has.
//! Between the host and the guest, a host that names the exec (`ExecStart { exec_id }`, as home-sandboxd and
//! `vsock-client` do) is not bound by either: `ExecSignal`/`ExecKill` come on a fresh vsock connection, never behind
//! the stdin, however much is unread. `ExecKill` also wakes [`StdinFeed::wait_room`] at once (its `kill_fd`), and
//! home-sandboxd sends it when its client goes away. What is left is the host's *own* client stream: a WebSocket
//! client's `signal`, `eof` and Close are one ordered stream with its stdin, so home-sandboxd reads them only after
//! the stdin in front of them, which it can take off that stream while it fits in this queue, the pipe and the
//! receive window (about 1.3 to 1.5 MiB) plus its own 1 MiB queue (see home-sandboxd's `api` docs).
//!
//! # Shutdown
//!
//! * `StdinEof`: the writer flushes what is queued, then closes the pipe.
//! * `EPIPE` (or any write error): the writer drops the queue and exits; later `Stdin` frames are discarded.
//! * Dropping the [`StdinFeed`] (the host left, or `exec-control` could not start) cancels the writer and joins it.
//!   The pipe is non-blocking and the writer waits in `poll(2)` on it *and* on its end of a socket pair whose other
//!   end the feed holds, so the cancel wakes it even when the pipe stays full because something outside the
//!   command's process group (a `setsid` child) holds its read end. No thread or fd outlives the exec.

use sbx_proto::CHUNK;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use crate::spawn_thread;

/// How many bytes of host stdin the agent queues for a command beyond its pipe before it stops reading frames.
pub(crate) const STDIN_QUEUE_BYTES: usize = 1 << 20;

/// The most the queue can ever hold: it is checked before each frame is read, and a frame is at most `MAX_FRAME`.
#[cfg(test)]
pub(crate) const STDIN_QUEUE_MAX_BYTES: usize = STDIN_QUEUE_BYTES + sbx_proto::MAX_FRAME;

const _: () = assert!(STDIN_QUEUE_BYTES >= CHUNK);

#[derive(Default)]
struct State {
    chunks: VecDeque<Vec<u8>>,
    /// Bytes queued and not yet written to the pipe (including what is left of the chunk being written).
    bytes: usize,
    /// `StdinEof` seen: close the pipe once the queue is written.
    eof: bool,
    /// The feed was dropped: stop at once.
    cancelled: bool,
    /// The writer has exited (EOF done, pipe error or cancel): nothing more is queued.
    gone: bool,
    /// `exec-control` is waiting in [`StdinFeed::wait_room`]: the writer wakes it when it frees bytes.
    waiting: bool,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// `exec-control`'s handle on the writer thread (see the module docs).
pub(crate) struct StdinFeed {
    shared: Arc<Shared>,
    /// Our end of the wake pair: the writer sends a byte here when it frees room and closes its end when it exits;
    /// shutting this end down cancels the writer.
    wake: UnixStream,
    writer: Option<JoinHandle<()>>,
}

impl StdinFeed {
    /// Start the writer for `stdin`. `Err(stdin)` (logged) when the pipe cannot be made non-blocking, or no socket
    /// pair or thread can be had: `stdin` is handed back still open, so the caller can kill and reap the command
    /// *before* it closes the pipe (closing it first would hand a reader a clean EOF), and must not run it unfed.
    pub(crate) fn start<W>(stdin: W) -> Result<StdinFeed, W>
    where
        W: Write + AsFd + Send + 'static,
    {
        if let Err(e) = set_nonblocking(stdin.as_fd().as_raw_fd()) {
            eprintln!("sbx-guest-agent: stdin pipe: {e}");
            return Err(stdin);
        }
        let (ours, theirs) = match UnixStream::pair() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("sbx-guest-agent: stdin wake pair: {e}");
                return Err(stdin);
            }
        };
        let shared = Arc::new(Shared {
            st: Mutex::new(State::default()),
            cv: Condvar::new(),
        });
        let s2 = shared.clone();
        // The thread takes the pipe out of this slot; when it cannot be started the closure is dropped with only its
        // clone of the slot, and the pipe is still here to hand back.
        let slot = Arc::new(Mutex::new(Some(stdin)));
        let slot2 = slot.clone();
        let started = spawn_thread("exec-stdin", move || {
            let taken = slot2.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(stdin) = taken {
                write_loop(stdin, &s2, theirs);
            }
        });
        match started {
            Some(writer) => Ok(StdinFeed {
                shared,
                wake: ours,
                writer: Some(writer),
            }),
            None => {
                let back = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
                // Not started, so nothing else took it.
                Err(back.expect("the stdin pipe is still in its slot"))
            }
        }
    }

    /// Queue one `Stdin` frame. Never blocks. Dropped when the pipe is gone or after `StdinEof`.
    ///
    /// A frame that fits into the last queued chunk (together at most `CHUNK`) is appended to it, so tiny frames
    /// cannot multiply the queue's memory with per-entry overhead: any two neighbouring chunks hold more than `CHUNK`
    /// bytes together, so the queue has at most `2 * bytes / CHUNK + 1` entries. The chunk the writer is writing has
    /// already been popped, so appending never touches it; order and byte accounting are unchanged.
    pub(crate) fn push(&self, b: Vec<u8>) {
        if b.is_empty() {
            return;
        }
        let mut st = self.shared.lock();
        if st.gone || st.eof {
            return;
        }
        st.bytes += b.len();
        match st.chunks.back_mut() {
            Some(back) if back.len() + b.len() <= CHUNK => {
                // The queue was not empty, so the writer is not waiting on the condvar: no notify needed.
                back.extend_from_slice(&b);
            }
            _ => {
                st.chunks.push_back(b);
                self.shared.cv.notify_all();
            }
        }
    }

    /// `StdinEof`: close the command's stdin once everything queued so far is written.
    pub(crate) fn eof(&self) {
        let mut st = self.shared.lock();
        st.eof = true;
        self.shared.cv.notify_all();
    }

    /// Bytes queued and not yet written (tests).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.shared.lock().bytes
    }

    /// Entries in the queue (tests).
    #[cfg(test)]
    fn chunk_count(&self) -> usize {
        self.shared.lock().chunks.len()
    }

    fn full(st: &State) -> bool {
        !st.gone && !st.eof && st.bytes >= STDIN_QUEUE_BYTES
    }

    /// Before reading the next frame from `host`: return `true` at once while the queue has room; when it is full,
    /// wait until it has room again (or the writer is gone) and return `true`, or return `false` as soon as `host`
    /// reports the hangup (`POLLRDHUP`/`POLLHUP`), without reading anything. On Firecracker vsock that report needs
    /// room in the guest's receive window (see the module docs). With `kill_fd` (an exec with an id), `false` also as
    /// soon as `ExecKill` wakes it, whatever the window.
    pub(crate) fn wait_room(&self, host: &impl AsRawFd, kill_fd: Option<RawFd>) -> bool {
        loop {
            {
                let mut st = self.shared.lock();
                if !Self::full(&st) {
                    st.waiting = false;
                    return true;
                }
                // Set under the lock the writer frees bytes under: a wake cannot be lost between check and poll.
                st.waiting = true;
            }
            let mut fds = [
                libc::pollfd {
                    fd: host.as_raw_fd(),
                    events: libc::POLLRDHUP,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: kill_fd.unwrap_or(-1),
                    events: libc::POLLIN | libc::POLLRDHUP,
                    revents: 0,
                },
            ];
            let n = if kill_fd.is_some() { 3 } else { 2 };
            match poll(&mut fds[..n]) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
            if fds[2].revents != 0 {
                // ExecKill: stop at once, whatever the host's stream still holds.
                self.shared.lock().waiting = false;
                return false;
            }
            if fds[0].revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                self.shared.lock().waiting = false;
                return false;
            }
            if fds[1].revents != 0 && drain(&self.wake) {
                // EOF: the writer closed its end. It marks itself gone first when it exits normally; this also
                // covers a writer that unwound from a panic, so the wait never spins on an EOF that stays readable.
                let mut st = self.shared.lock();
                st.gone = true;
                st.waiting = false;
            }
        }
    }
}

impl Drop for StdinFeed {
    /// Cancel the writer and wait for it: it is in `poll(2)` or a condvar wait, both of which the cancel ends, so
    /// this returns promptly, and the pipe is closed when it does.
    fn drop(&mut self) {
        {
            let mut st = self.shared.lock();
            st.cancelled = true;
            st.chunks.clear();
            st.bytes = 0;
            self.shared.cv.notify_all();
        }
        let _ = self.wake.shutdown(Shutdown::Both);
        if let Some(h) = self.writer.take() {
            let _ = h.join();
        }
    }
}

fn write_loop<W: Write + AsFd>(mut stdin: W, shared: &Shared, ctl: UnixStream) {
    'outer: loop {
        let chunk = {
            let mut st = shared.lock();
            loop {
                if st.cancelled {
                    break 'outer;
                }
                if let Some(c) = st.chunks.pop_front() {
                    break c;
                }
                if st.eof {
                    break 'outer;
                }
                st = shared.cv.wait(st).unwrap_or_else(|p| p.into_inner());
            }
        };
        let mut off = 0;
        while off < chunk.len() {
            match stdin.write(&chunk[off..]) {
                Ok(0) => break 'outer,
                Ok(n) => {
                    off += n;
                    let mut st = shared.lock();
                    if st.cancelled {
                        break 'outer;
                    }
                    st.bytes = st.bytes.saturating_sub(n);
                    if st.waiting {
                        st.waiting = false;
                        wake(&ctl);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Pipe full: wait for room in it, or for the feed to be dropped (its end of the pair closes).
                    let mut fds = [
                        libc::pollfd {
                            fd: stdin.as_fd().as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: ctl.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    match poll(&mut fds) {
                        Ok(()) | Err(_) if fds[1].revents != 0 => break 'outer,
                        Ok(()) => {} // POLLOUT, or POLLERR: the next write reports EPIPE
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break 'outer,
                    }
                }
                Err(_) => break 'outer, // EPIPE: the command closed its stdin or exited
            }
        }
    }
    {
        let mut st = shared.lock();
        st.gone = true;
        st.chunks.clear();
        st.bytes = 0;
    }
    drop(stdin);
    // Closing our end wakes `wait_room` (EOF) if it is waiting.
    drop(ctl);
}

fn wake(s: &UnixStream) {
    // SAFETY: send(2) of one byte from a valid buffer; never blocks, never raises SIGPIPE. A full pair already holds
    // an unread wake byte, so EAGAIN is fine to ignore.
    unsafe {
        libc::send(
            s.as_raw_fd(),
            b"w".as_ptr().cast(),
            1,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
    }
}

/// Read what is pending on our end of the wake pair without blocking; `true` only on EOF (the writer's end is closed:
/// it has exited). Any other error leaves the state alone: `wait_room` re-checks it and polls again.
fn drain(s: &UnixStream) -> bool {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: recv(2) into a valid local buffer.
        let n = unsafe {
            libc::recv(
                s.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        match n {
            0 => return true,
            n if n > 0 => continue,
            _ => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
        }
    }
}

/// `poll(2)` without a timeout.
fn poll(fds: &mut [libc::pollfd]) -> io::Result<()> {
    // SAFETY: a valid, correctly sized array of pollfd.
    let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl F_GETFL/F_SETFL on an fd we own.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn pipe() -> (File, File) {
        let mut fds = [0; 2];
        // SAFETY: pipe2 into a valid array; both fds are owned by the Files.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
    }

    fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
        let t = Instant::now();
        while !f() {
            assert!(t.elapsed() < limit, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Drop `feed` on another thread and require it to finish (cancel + join) within `limit`.
    fn drop_within(feed: StdinFeed, limit: Duration) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            drop(feed);
            let _ = tx.send(());
        });
        rx.recv_timeout(limit)
            .expect("dropping the feed wedged on its writer thread");
    }

    /// Push one 256 KiB chunk and wait until the writer has filled the pipe with part of it and is stuck: from here
    /// the queue can only grow (else the writer may still move the first bytes into the empty pipe after a fill
    /// loop, and wait_room rightly sees room).
    fn fill_pipe(feed: &StdinFeed) {
        feed.push(vec![7u8; 4 * CHUNK]);
        wait_for("the pipe to fill", Duration::from_secs(5), || {
            feed.queued() < 4 * CHUNK
        });
    }

    /// `wait_room` holds the full `feed` while `peer` stays connected, and returns `false` at once when `peer`
    /// shuts its write side, with `host` still holding unread bytes.
    fn assert_holds_until_af_unix_hangup(feed: &StdinFeed, host: &UnixStream, peer: &UnixStream) {
        std::thread::scope(|s| {
            let (tx, rx) = mpsc::channel();
            s.spawn(move || {
                let _ = tx.send(feed.wait_room(host, None));
            });
            assert!(
                rx.recv_timeout(Duration::from_millis(300)).is_err(),
                "wait_room must hold a full queue"
            );
            peer.shutdown(Shutdown::Write).unwrap(); // the host hangs up
            let hung_up = rx
                .recv_timeout(Duration::from_secs(1))
                .expect("hangup not seen at once");
            assert!(!hung_up);
        });
    }

    /// The queue logic over `AF_UNIX`, which reports the peer's shutdown at once however much is unread. It does not
    /// show the Firecracker vsock behaviour: there a hangup behind a full 256 KiB receive window is not reported (see
    /// the module docs).
    #[test]
    fn a_full_queue_waits_for_room_and_sees_an_af_unix_hangup_without_reading() {
        let (r, w) = pipe(); // nobody reads `r`
        let feed = StdinFeed::start(w).unwrap();
        let (host, mut peer) = UnixStream::pair().unwrap();
        // Unread host bytes stay queued on `host`: the hangup must be seen without reading them.
        peer.write_all(&[0u8; 4096]).unwrap();
        fill_pipe(&feed);
        let t = Instant::now();
        while feed.queued() < STDIN_QUEUE_BYTES {
            feed.push(vec![7u8; CHUNK]); // never blocks, though nothing drains the pipe
        }
        assert!(t.elapsed() < Duration::from_secs(1));
        assert!(feed.queued() <= STDIN_QUEUE_MAX_BYTES);
        assert_holds_until_af_unix_hangup(&feed, &host, &peer);
        drop_within(feed, Duration::from_secs(2));
        drop(r);
    }

    /// `ExecKill` wakes a full queue's wait at once, while the host's connection stays open and silent (on
    /// Firecracker vsock a hangup behind a full window is never reported: this is what ends the wait then).
    #[test]
    fn a_kill_wake_ends_the_wait_for_room_at_once() {
        let (r, w) = pipe(); // nobody reads `r`
        let feed = StdinFeed::start(w).unwrap();
        let (host, _peer) = UnixStream::pair().unwrap();
        fill_pipe(&feed);
        while feed.queued() < STDIN_QUEUE_BYTES {
            feed.push(vec![7u8; CHUNK]);
        }
        let (wake, kill_rx) = crate::exec_ctl::KillWake::new().unwrap();
        std::thread::scope(|s| {
            let (tx, rx) = mpsc::channel();
            let (feed, host, fd) = (&feed, &host, kill_rx.as_raw_fd());
            s.spawn(move || {
                let _ = tx.send(feed.wait_room(host, Some(fd)));
            });
            assert!(
                rx.recv_timeout(Duration::from_millis(300)).is_err(),
                "wait_room must hold a full queue"
            );
            wake.trigger();
            let room = rx
                .recv_timeout(Duration::from_secs(1))
                .expect("the kill wake was not seen at once");
            assert!(!room);
        });
        drop_within(feed, Duration::from_secs(2));
        drop(r);
    }

    /// P2-2: 1-byte frames are coalesced, so the queue's entry count (and with it its memory) follows its bytes, and
    /// the byte bound still holds `wait_room`.
    #[test]
    fn tiny_frames_are_coalesced_and_the_bound_still_holds() {
        let (r, w) = pipe(); // nobody reads `r`
        let feed = StdinFeed::start(w).unwrap();
        let (host, peer) = UnixStream::pair().unwrap();
        fill_pipe(&feed);
        let base = feed.queued();
        for i in 0..200_000u32 {
            feed.push(vec![i as u8]);
        }
        assert_eq!(feed.queued(), base + 200_000);
        // 192 KiB left of the first chunk + 200,000 bytes in 64 KiB chunks.
        assert!(feed.chunk_count() <= 6, "{} entries", feed.chunk_count());
        while feed.queued() < STDIN_QUEUE_BYTES {
            feed.push(vec![1u8]);
        }
        assert_eq!(feed.queued(), STDIN_QUEUE_BYTES);
        let max = 2 * STDIN_QUEUE_BYTES / CHUNK + 1;
        assert!(
            feed.chunk_count() <= max,
            "{} entries (max {max})",
            feed.chunk_count()
        );
        assert_holds_until_af_unix_hangup(&feed, &host, &peer);
        drop_within(feed, Duration::from_secs(2));
        // Coalescing kept the order: the reader sees the 64 KiB the pipe held, then (after the cancel) EOF.
        let mut r = r;
        let mut got = vec![];
        r.read_to_end(&mut got).unwrap();
        assert!(!got.is_empty() && got.iter().all(|&b| b == 7));
    }

    #[test]
    fn writes_every_byte_in_order_then_closes_on_eof() {
        let (mut r, w) = pipe();
        let feed = StdinFeed::start(w).unwrap();
        let (host, _peer) = UnixStream::pair().unwrap();
        let data: Vec<u8> = (0..3 * STDIN_QUEUE_BYTES + 12345)
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let reader = std::thread::spawn(move || {
            // A slow start, so the queue fills and wait_room has to wait for the writer.
            std::thread::sleep(Duration::from_millis(300));
            let mut got = vec![];
            r.read_to_end(&mut got).unwrap(); // ends only when the writer closes the pipe
            got
        });
        // r1: frame sizes cycle from 1 byte to nearly CHUNK, so small frames are coalesced into the chunk queued
        // before them and large ones are not: the order holds across both, end to end.
        let sizes = [1, 3, 100, 4096, CHUNK / 2 + 1, CHUNK - 7];
        let (mut off, mut i) = (0, 0);
        while off < data.len() {
            let n = sizes[i % sizes.len()].min(data.len() - off);
            assert!(feed.wait_room(&host, None));
            feed.push(data[off..off + n].to_vec());
            off += n;
            i += 1;
        }
        feed.eof();
        let got = reader.join().unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data, "stdin bytes reordered or corrupted");
        drop_within(feed, Duration::from_secs(2));
    }

    #[test]
    fn epipe_ends_the_writer_and_frees_the_queue() {
        let (r, w) = pipe();
        let feed = StdinFeed::start(w).unwrap();
        let (host, _peer) = UnixStream::pair().unwrap();
        for _ in 0..(STDIN_QUEUE_BYTES / CHUNK) {
            feed.push(vec![1u8; CHUNK]);
        }
        drop(r); // the command exits / closes its stdin
        wait_for("the writer to see EPIPE", Duration::from_secs(5), || {
            feed.queued() == 0
        });
        // Gone: wait_room never blocks again and later frames are dropped.
        assert!(feed.wait_room(&host, None));
        feed.push(vec![1u8; CHUNK]);
        assert_eq!(feed.queued(), 0);
        wait_for("the writer thread to exit", Duration::from_secs(5), || {
            feed.writer.as_ref().unwrap().is_finished()
        });
        drop_within(feed, Duration::from_secs(2));
    }

    /// The pipe's read end is held open by something that never reads (a `setsid` child of the command) and the
    /// pipe is full: dropping the feed still ends the writer at once and closes the pipe.
    #[test]
    fn cancel_unblocks_a_writer_stuck_on_a_full_pipe() {
        let (r, w) = pipe();
        let feed = StdinFeed::start(w).unwrap();
        feed.push(vec![9u8; 512 * 1024]); // > the 64 KiB pipe
        wait_for("the pipe to fill", Duration::from_secs(5), || {
            let q = feed.queued();
            q > 0 && q < 512 * 1024
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!feed.writer.as_ref().unwrap().is_finished());
        drop_within(feed, Duration::from_secs(2));
        // The writer closed its end: the reader sees the buffered bytes, then EOF.
        let mut r = r;
        let mut got = vec![];
        r.read_to_end(&mut got).unwrap();
        assert!(!got.is_empty() && got.len() < 512 * 1024);
    }
}
