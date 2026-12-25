//! `exec -- <id> <cmd...>` over home-sandboxd's WebSocket (`GET /v1/sandboxes/{id}/exec/ws`): stdin streams in as it
//! arrives (binary messages, then `{"type":"eof"}`, which goes with the start frame when the input is already at its
//! end), stdout and stderr stream out unchanged (binary messages tagged 1 and 2), SIGINT / SIGTERM / SIGHUP / SIGQUIT
//! are passed on to the command's process group, and the call exits with the command's own code. The command runs in
//! `/workspace` (what `sync` copies back), made first if missing; a process it starts with `setsid` outlives the call
//! (the guest kills only the command's own group when the call ends). Past its time it is killed and the call exits
//! 124. Anything that fails before the command starts is one JSON error on stdout and exit 1. A session lost after the
//! command started still exits 1 with that JSON error, on a line of its own after whatever output came first, and, once
//! there was output, the same reason on stderr.
//!
//! Signals out of band: home-sandboxd names the exec first (`{"type":"started","exec_id":"ex_..."}`), and from then
//! on a caught signal (and the SIGKILL past the deadline) goes as `POST /v1/sandboxes/{id}/exec/{exec_id}/signal` on a
//! connection of its own, never behind stdin the WebSocket has not taken (a command that does not read its stdin
//! otherwise holds the signal back for as long as it does not). The requests go from a thread of their own, one at a
//! time, so the session loop never waits for one. A daemon without the endpoint (`404 not_found`), a guest agent
//! without out-of-band control (`501`), or any failure sends that signal and every later one in band (on the
//! WebSocket, as before) for the rest of the call, in order; `404 exec_not_found` means the command has already ended.
//! A daemon that never says `started` gets every signal in band; a signal caught before `started` arrives goes in band,
//! and so does every later one, so none overtakes it (the SIGKILL past the deadline still tries out of band first).

use crate::http::{status_error, Api, ApiError};
use crate::{Env, Fail, TIMED_OUT_EXIT, WORK_DIR};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::Message;

/// Where a command's input comes from and its output goes.
pub struct Io<'a> {
    /// stdin, read on its own thread (`None`: no input, EOF at once).
    pub stdin: Option<Box<dyn Read + Send>>,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// Pass this process's SIGINT / SIGTERM / SIGHUP / SIGQUIT on (the binary; never in-process tests).
    pub signals: bool,
}

/// A writer that remembers the last byte it passed on, so an error printed after a command's output can start on a
/// line of its own (a JSON error glued onto cut-off output is no JSON at all).
pub struct LastByte<'a> {
    inner: &'a mut dyn Write,
    last: Option<u8>,
}

impl<'a> LastByte<'a> {
    pub fn new(inner: &'a mut dyn Write) -> LastByte<'a> {
        LastByte { inner, last: None }
    }

    /// Something was written and it did not end a line.
    pub fn mid_line(&self) -> bool {
        matches!(self.last, Some(b) if b != b'\n')
    }
}

impl Write for LastByte<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.last = Some(buf[n - 1]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The exit code a command's own passes on as: 0 to 255 as they are, a signal (negative) as 128 + its number,
/// anything else as 1.
pub fn exit_code(code: i64) -> i32 {
    match code {
        0..=255 => code as i32,
        i64::MIN => 1,
        c if c < 0 => 128 + (-c).min(127) as i32,
        _ => 1,
    }
}

/// The argv the guest runs: the command, in the work folder (made first), unchanged.
pub fn wrapped(cmd: &[String]) -> Vec<String> {
    let mut v = vec![
        "/bin/sh".to_string(),
        "-c".into(),
        format!("mkdir -p {WORK_DIR} && cd {WORK_DIR} && exec \"$@\""),
        "sh".into(),
    ];
    v.extend(cmd.iter().cloned());
    v
}

/// Streams bytes with every secret replaced by `[redacted]`, holding back only the few bytes that could be the start of
/// one (a secret split across two output chunks is still caught).
pub struct Scrubber {
    secrets: Vec<Vec<u8>>,
    held: Vec<u8>,
    keep: usize,
}

impl Scrubber {
    pub fn new(secrets: &[String]) -> Scrubber {
        let mut s: Vec<Vec<u8>> = secrets
            .iter()
            .filter(|s| s.len() >= 4)
            .map(|s| s.as_bytes().to_vec())
            .collect();
        s.sort_by_key(|x| std::cmp::Reverse(x.len()));
        let keep = s.first().map(|x| x.len() - 1).unwrap_or(0);
        Scrubber {
            secrets: s,
            held: Vec::new(),
            keep,
        }
    }

    fn scan(&mut self, cut_all: bool) -> Vec<u8> {
        let buf = std::mem::take(&mut self.held);
        let cut = if cut_all {
            buf.len()
        } else {
            buf.len().saturating_sub(self.keep)
        };
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < cut {
            match self.secrets.iter().find(|x| buf[i..].starts_with(x)) {
                Some(x) => {
                    out.extend_from_slice(b"[redacted]");
                    i += x.len();
                }
                None => {
                    out.push(buf[i]);
                    i += 1;
                }
            }
        }
        self.held = buf[i.min(buf.len())..].to_vec();
        out
    }

    /// What may be written now.
    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() {
            return data.to_vec();
        }
        self.held.extend_from_slice(data);
        self.scan(false)
    }

    /// The rest, at the end of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        self.scan(true)
    }
}

static PENDING: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    PENDING.store(sig, Ordering::SeqCst);
}

fn catch_signals() {
    let h = on_signal as extern "C" fn(libc::c_int);
    for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        // SAFETY: the handler only stores to an atomic (async-signal-safe).
        unsafe { libc::signal(s, h as libc::sighandler_t) };
    }
}

/// After a failed send, how long to keep reading for what home-sandboxd already sent (its exit, error or Close frame)
/// before reporting the send's own failure. A server that ended the session with the client's stdin still unread resets
/// the connection, so the send fails first, but the frames it wrote before that are usually still there to read.
const PENDING_WAIT: Duration = Duration::from_millis(250);

/// The longest one blocking write (the handshake, the start frame, the last writes) waits on a full socket while the
/// command has time left.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// What the call's last writes (the SIGKILL and Close past the deadline, the Close after the exit) get between them.
const LAST_WRITES: Duration = Duration::from_millis(100);

/// The longest the session loop waits in `poll(2)` between turns, for the socket (something to read, or room for what
/// waits to be written) or a caught signal. `poll(2)` does not see the stdin channel: a chunk that arrives in the
/// meantime waits for the next turn.
const TURN_WAIT: Duration = Duration::from_millis(40);

/// How long the start frame waits to learn whether stdin is already at its end. The reader thread has had the connect
/// and the handshake to find out; this covers a loopback one that was quicker than the thread.
const FIRST_STDIN_WAIT: Duration = Duration::from_millis(5);

/// The most stdin chunks (64 KiB each) one turn sends before it reads: the command's output is read between them even
/// while the socket keeps taking stdin.
const STDIN_PER_TURN: usize = 4;

/// The most messages one turn reads before it goes back to stdin.
const READS_PER_TURN: usize = 64;

/// How long one out-of-band signal request may take (each of its writes and reads, and its connect: see
/// `Api::connect_within`).
const OOB_SIGNAL_WAIT: Duration = Duration::from_secs(5);

/// The same for the SIGKILL past the deadline, sent from the session loop itself. Like `OOB_SIGNAL_WAIT` it bounds each
/// I/O step of the request (`Api::call`: the connect to each address, the request's write, then each read of the
/// answer), not the whole of it. The connect takes at most the connect timeout (350 ms, or what
/// `PILL_SANDBOX_HOME_CONNECT_MS` gives) and never more than this, and its time comes off the later steps': the exit 124
/// waits on it a little over this at worst (a hostname's second address and its DNS lookup, never bounded by `Api`,
/// aside).
const OOB_KILL_WAIT: Duration = Duration::from_secs(1);

/// Signals waiting for the out-of-band thread at most.
const OOB_QUEUE: usize = 32;

/// What an out-of-band signal request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobOutcome {
    /// `2xx`: delivered.
    Delivered,
    /// `404 exec_not_found`: the command has already ended; nothing to send.
    Ended,
    /// Anything else (`501 unsupported`, the router's `404 not_found` of a daemon without the endpoint, any other
    /// status, no answer): this signal and all later ones go in band.
    InBand,
}

/// Classifies one out-of-band signal request's result.
pub fn oob_outcome<T>(r: &Result<T, ApiError>) -> OobOutcome {
    match r {
        Ok(_) => OobOutcome::Delivered,
        Err(e) if e.status() == Some(404) && e.code() == "exec_not_found" => OobOutcome::Ended,
        Err(_) => OobOutcome::InBand,
    }
}

/// `POST /v1/sandboxes/{id}/exec/{exec_id}/signal`, within `wait`.
fn oob_signal(api: &Api, id: &str, exec_id: &str, sig: i32, wait: Duration) -> OobOutcome {
    let path = format!(
        "/v1/sandboxes/{}/exec/{}/signal",
        crate::http::segment(id),
        crate::http::segment(exec_id)
    );
    oob_outcome(&api.call("POST", &path, Some(&json!({ "signal": sig })), wait))
}

/// The out-of-band signal thread of one call: it takes signals in order (`tx`, bounded) and sends each as its own
/// request; a signal that has to go in band comes back on `back`, and so does every one after it (without a request),
/// so none overtakes another. Dropping it (with the call) sets `stop`: the thread sends nothing more, not even the
/// signals still queued, and ends once the request in hand, if any, is done (see `OOB_SIGNAL_WAIT`).
struct Oob {
    tx: mpsc::SyncSender<i32>,
    back: mpsc::Receiver<i32>,
    stop: Arc<AtomicBool>,
}

impl Drop for Oob {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Oob {
    fn start(api: &Api, id: &str, exec_id: &str) -> Oob {
        let (tx, rx) = mpsc::sync_channel::<i32>(OOB_QUEUE);
        let (back_tx, back) = mpsc::channel::<i32>();
        let stop = Arc::new(AtomicBool::new(false));
        let (api, id, exec_id, stopped) = (api.clone(), id.to_string(), exec_id.to_string(), stop.clone());
        std::thread::spawn(move || {
            let mut in_band = false;
            while let Ok(sig) = rx.recv() {
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                if !in_band {
                    match oob_signal(&api, &id, &exec_id, sig, OOB_SIGNAL_WAIT) {
                        OobOutcome::Delivered | OobOutcome::Ended => continue,
                        OobOutcome::InBand => in_band = true,
                    }
                }
                if back_tx.send(sig).is_err() {
                    return;
                }
            }
        });
        Oob { tx, back, stop }
    }
}

/// The exec's socket, whose writes all end by `until` (the command's deadline, unless moved): a socket the server
/// stopped reading must not hold the exit 124 past it. The bound is on each `write(2)`, not on each send or flush:
/// tungstenite writes a frame in as many calls as the socket takes, a full one can still take a few bytes now and then
/// (a zero-window probe), and each call that took some would otherwise wait its whole timeout again. A write with
/// nothing left fails at once with `WouldBlock`, as one timed out by `SO_SNDTIMEO` does; tungstenite keeps the unwritten
/// bytes either way.
///
/// Inside the session loop the socket is non-blocking (`O_NONBLOCK`, for reads and writes alike): a write takes what
/// fits and a read what is there, neither waits, and the loop waits in `poll(2)` for either instead. A blocking send
/// there would stop the loop reading the command's output, and a command whose output follows its input (`cat`,
/// `gzip -c`) then stops reading its stdin once its stdout is full: the server stops reading the socket, and the send
/// waits out its whole timeout, turn after turn.
struct Bounded {
    stream: std::net::TcpStream,
    until: Instant,
    nonblocking: bool,
}

impl Bounded {
    fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        self.stream.set_nonblocking(on)?;
        self.nonblocking = on;
        Ok(())
    }

    /// Blocking again, with `LAST_WRITES` from now for whatever is written last.
    fn last_writes(&mut self) {
        let _ = self.set_nonblocking(false);
        self.until = Instant::now() + LAST_WRITES;
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !self.nonblocking {
            self.stream.set_write_timeout(Some(left.min(WRITE_TIMEOUT)))?;
        }
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

type Ws = tungstenite::WebSocket<Bounded>;

/// Stops sending once a send failed. tungstenite goes to `ClosedByUs`: a Ping read after this (home-sandboxd pings
/// every 30 s, so one can sit in front of its exit or Close) queues no Pong, whose write to the broken socket would
/// fail the next `read()` before the frames behind the Ping are decoded. Reads still decode in that state, the
/// server's Close comes back as `Message::Close`, and any later send is refused.
///
/// The Close frame this queues is not meant to arrive. On a reset socket its write fails at once; on one that is full
/// but not reset (a send that failed on a socket still up), the loop's non-blocking socket takes what fits, and the
/// 1 ms left to write in, set first, ends any write after it. Whatever is left unwritten stays in tungstenite's buffer:
/// `read()` flushes only a queued Pong or Close reply, and `close()` has already moved any of those into the buffer.
fn stop_sending(ws: &mut Ws) {
    ws.get_mut().until = Instant::now() + Duration::from_millis(1);
    let _ = ws.close(None);
}

/// An exec id as home-sandboxd makes them: `1..=128` of `[A-Za-z0-9_-]`.
fn valid_exec_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn would_block(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if matches!(io.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
}

/// Once the session is up: an error that only means "not now", so the call goes on. Inside the session loop the socket
/// is non-blocking, so that is a read or write the socket cannot take or answer yet (`WouldBlock`), or a write
/// `Bounded` cut off at its `until` (the same `WouldBlock`; `TimedOut` too, for the blocking start frame's
/// `SO_SNDTIMEO` on platforms that report it so). A signal caught mid-call (`Interrupted`, `EINTR`) is a defensive
/// safety net: a non-blocking call does not wait, so a handler should not land in one, but `TcpStream` does not retry
/// one that does, and it must not end the call the signal is meant to be passed on through. tungstenite keeps what it
/// had not yet written (or read) in its buffers, so the next turn picks up where this one stopped, the signal included.
fn retry_later(e: &tungstenite::Error) -> bool {
    would_block(e) || matches!(e, tungstenite::Error::Io(io) if io.kind() == io::ErrorKind::Interrupted)
}

/// Waits up to `wait` for the socket to have something to read (or, with `out`, room to write), whichever comes first;
/// a caught signal ends the wait early (`EINTR`), which is all the caller needs from it.
fn wait_for(ws: &Ws, out: bool, wait: Duration) {
    use std::os::fd::AsRawFd;
    let mut p = libc::pollfd {
        fd: ws.get_ref().stream.as_raw_fd(),
        events: libc::POLLIN | if out { libc::POLLOUT } else { 0 },
        revents: 0,
    };
    // Rounded up: a wait cut to 0 ms would turn the loop into a busy one.
    let ms = wait.as_micros().div_ceil(1000).min(libc::c_int::MAX as u128) as libc::c_int;
    // SAFETY: poll(2) on one pollfd, the session's own open socket, that lives across the call.
    unsafe { libc::poll(&mut p, 1, ms) };
}

/// A session that ended without an exit code. Once the command has printed anything, the reason also goes to stderr on
/// a line of its own: the JSON error on stdout follows the command's output, so a caller reading only one stream still
/// sees why. The reason is scrubbed of the secrets and `_token=` values first, for both streams.
fn lost(io: &mut Io<'_>, wrote: bool, secrets: &[String], code: &str, msg: String) -> Fail {
    let msg = crate::scrub(&msg, secrets);
    if wrote {
        let _ = writeln!(io.err, "\npill-sandbox-home: {code}: {msg}");
        let _ = io.err.flush();
    }
    Fail::new(1, code, msg)
}

/// #77 #11: whatever the scrubbers still hold back (a possible secret's prefix) is the command's output too: written
/// out, scrubbed, before any error.
fn drain(io: &mut Io<'_>, sc_out: &mut Scrubber, sc_err: &mut Scrubber) {
    let _ = io.out.write_all(&sc_out.finish());
    let _ = io.err.write_all(&sc_err.finish());
    let _ = io.out.flush();
    let _ = io.err.flush();
}

/// What a Close frame from home-sandboxd says: its code and reason (the branch of its session that ended the exec),
/// on one line.
fn closed_by_server(frame: Option<tungstenite::protocol::CloseFrame>) -> String {
    const BARE: &str = "home-sandboxd closed the exec without an exit code";
    let Some(f) = frame else {
        return BARE.into();
    };
    let reason: String = f
        .reason
        .as_str()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let reason = reason.trim();
    let code = u16::from(f.code);
    if reason.is_empty() {
        format!("{BARE} (close {code})")
    } else {
        format!("{BARE} (close {code}: {reason})")
    }
}

pub fn exec(api: &Api, env: &Env, id: &str, cmd: &[String], io: &mut Io<'_>) -> Result<i32, Fail> {
    let deadline = Instant::now() + env.command;
    // stdin on its own thread, whatever arrives going on at once. It starts before the connect: an input already at its
    // end is then known to be by the time the start frame is written (see below).
    let (tx, rx) = mpsc::sync_channel::<Option<Vec<u8>>>(8);
    if let Some(mut input) = io.stdin.take() {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match input.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Some(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = tx.send(None);
        });
    } else {
        drop(tx); // no input: a disconnected channel reads as EOF
    }
    let stream = api.connect()?;
    let (host, port) = api.host_port();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let url = format!(
        "ws://{host}:{port}/v1/sandboxes/{}/exec/ws",
        crate::http::segment(id)
    );
    let mut req = url
        .into_client_request()
        .map_err(|e| Fail::new(1, "internal", format!("exec request: {e}")))?;
    let auth = format!("Bearer {}", api.token())
        .parse()
        .map_err(|_| Fail::new(1, "bad_credential", "the token cannot be sent in a header"))?;
    req.headers_mut().insert("Authorization", auth);
    let to = Duration::from_secs(10);
    stream
        .set_read_timeout(Some(to))
        .map_err(|e| Fail::new(1, "unavailable", e.to_string()))?;
    // Writes, the handshake's included, are bounded by `Bounded` (the deadline, at most `WRITE_TIMEOUT` each).
    let stream = Bounded {
        stream,
        until: deadline,
        nonblocking: false,
    };
    let (mut ws, _) = match tungstenite::client::client(req, stream) {
        Ok(x) => x,
        Err(HandshakeError::Failure(tungstenite::Error::Http(resp))) => {
            let body = resp.body().clone().unwrap_or_default();
            return Err(status_error(resp.status().as_u16(), &body).into());
        }
        Err(HandshakeError::Failure(e)) if would_block(&e) => {
            return Err(
                ApiError::Timeout("home-sandboxd did not answer the exec request in time".into()).into(),
            )
        }
        Err(HandshakeError::Failure(e)) => {
            return Err(Fail::new(1, "unavailable", format!("home-sandboxd exec: {e}")))
        }
        Err(HandshakeError::Interrupted(_)) => {
            return Err(Fail::new(
                1,
                "timeout",
                "home-sandboxd did not answer the exec request in time",
            ))
        }
    };
    // What a send or flush came to. `Ok(true)`: everything queued is written out. `Ok(false)`: some of it waits in
    // tungstenite's buffer behind a full socket or a caught signal (`retry_later`), flushed on a later turn. Before the
    // loop it blocks no later than the deadline (see `Bounded`); inside it, it never blocks.
    let sent = |r: tungstenite::Result<()>| -> Result<bool, Fail> {
        match r {
            Ok(()) => Ok(true),
            Err(e) if retry_later(&e) => Ok(false),
            Err(e) => Err(Fail::new(
                1,
                "exec_failed",
                format!("the exec connection broke while sending: {e}"),
            )),
        }
    };
    // Before the start frame, so a signal caught from here on is always passed on (the loop below sends it).
    if io.signals {
        catch_signals();
    }
    // An input already at its end (`/dev/null`, a closed pipe) goes with the start frame, in one write: a fast command
    // is over within a round trip, and home-sandboxd closes the socket behind its output and exit frames. An EOF frame
    // that arrives after that close is answered with a reset, which throws away whatever of them is still on its way
    // (over a WAN, anything past the first congestion window). A first chunk that is already there goes from the loop,
    // ahead of the rest.
    let mut first_stdin: Option<Vec<u8>> = None;
    let mut stdin_open = true;
    match rx.recv_timeout(FIRST_STDIN_WAIT.min(deadline.saturating_duration_since(Instant::now()))) {
        Ok(Some(b)) => first_stdin = Some(b),
        Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => stdin_open = false,
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }
    let start = json!({ "cmd": wrapped(cmd), "env": {} });
    // `write` only queues a frame (up to tungstenite's 128 KiB write buffer; a longer one is partly written at once, the
    // rest kept queued either way), so the one flush sends both.
    sent(ws.write(Message::Text(start.to_string().into())))?;
    if !stdin_open {
        sent(ws.write(Message::Text(json!({"type": "eof"}).to_string().into())))?;
    }
    // Some of what was sent waits in tungstenite's buffer: no more stdin goes until the socket took it.
    let mut backlog = !sent(ws.flush())?;
    ws.get_mut()
        .set_nonblocking(true)
        .map_err(|e| Fail::new(1, "exec_failed", e.to_string()))?;
    let mut wrote = false;
    // The exec's id from home-sandboxd's `started` frame (none from a daemon without out-of-band signals), and the
    // out-of-band signal thread, started with it. Dropped with the call, which ends the thread.
    let mut exec_id: Option<String> = None;
    let mut oob: Option<Oob> = None;
    // A signal went in band (one caught before `started`, one the out-of-band thread handed back, or one it could not
    // take): every later one goes in band too, behind it, for the rest of the call; out of band one could overtake it.
    let mut signals_in_band = false;
    // Out of band itself was refused or failed (a hand-back, or a thread that could not take a signal): the deadline's
    // SIGKILL goes in band only. A signal merely sent in band before `started` does not count: a SIGKILL's order does
    // not matter, so it still goes out of band then.
    let mut oob_refused = false;
    let secrets = env.secrets();
    let (mut sc_out, mut sc_err) = (Scrubber::new(&secrets), Scrubber::new(&secrets));
    // Once the command started, a failed send loses the session like a failed read: output drained, reason given.
    let broke = |io: &mut Io<'_>, sc_out: &mut Scrubber, sc_err: &mut Scrubber, wrote: bool, f: Fail| {
        drain(io, sc_out, sc_err);
        lost(io, wrote, &secrets, &f.code, f.message)
    };
    // A failed stdin, EOF or signal send, and until when to keep reading for what the server sent before it (see
    // `PENDING_WAIT`). Nothing more is sent once one failed.
    let mut send_failed: Option<(Fail, Instant)> = None;
    let failed = |ws: &mut Ws, f: Fail| -> Option<(Fail, Instant)> {
        stop_sending(ws);
        Some((f, Instant::now() + PENDING_WAIT))
    };
    // Each turn writes what the socket takes, reads what is there, and only then waits (in `poll(2)`, for either) when
    // neither side has more: stdin streaming in and output streaming out never wait on each other.
    loop {
        // What is left of the last turn's writes goes first.
        if send_failed.is_none() && backlog {
            match sent(ws.flush()) {
                Ok(done) => backlog = !done,
                Err(f) => send_failed = failed(&mut ws, f),
            }
        }
        // stdin goes on while the socket takes it, `STDIN_PER_TURN` chunks at most before the read below, and never
        // ahead of a caught signal or the deadline: endless stdin into a socket the server reads slowly would otherwise
        // keep the signal unsent. A send the socket did not take all of ends the stdin until it has, so at most one
        // chunk waits in tungstenite's buffer.
        let mut more_stdin = false;
        let mut chunks = 0;
        while !backlog
            && stdin_open
            && send_failed.is_none()
            && PENDING.load(Ordering::SeqCst) == 0
            && Instant::now() < deadline
        {
            if chunks == STDIN_PER_TURN {
                more_stdin = true;
                break;
            }
            let next = match first_stdin.take() {
                Some(b) => Ok(Some(b)),
                None => rx.try_recv(),
            };
            let r = match next {
                Ok(Some(b)) => {
                    chunks += 1;
                    sent(ws.send(Message::Binary(b.into())))
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    stdin_open = false;
                    sent(ws.send(Message::Text(json!({"type": "eof"}).to_string().into())))
                }
                Err(mpsc::TryRecvError::Empty) => break,
            };
            match r {
                Ok(done) => backlog = !done,
                Err(f) => send_failed = failed(&mut ws, f),
            }
        }
        // A caught signal goes out of band once the exec has an id, else (and whatever the out-of-band thread hands
        // back, first) in band, queued even behind stdin the socket has not taken yet. Neither waits on the socket.
        if send_failed.is_none() {
            let mut in_band: Vec<i32> = Vec::new();
            if let Some(o) = &oob {
                while let Ok(sig) = o.back.try_recv() {
                    oob_refused = true;
                    in_band.push(sig);
                }
            }
            let sig = PENDING.swap(0, Ordering::SeqCst);
            if sig != 0 {
                // Through the thread even once it sends in band: it hands the signal back behind the earlier ones.
                match oob.as_ref().map(|o| o.tx.try_send(sig)) {
                    Some(Ok(())) => {}
                    // A full queue (requests that hang) or a thread gone: in band, now.
                    Some(Err(_)) => {
                        oob_refused = true;
                        in_band.push(sig);
                    }
                    // No out-of-band thread: no `started` yet (or a daemon without it), or signals already in band.
                    None => in_band.push(sig),
                }
            }
            if !in_band.is_empty() {
                signals_in_band = true;
            }
            for sig in in_band {
                let m = json!({"type": "signal", "signal": sig});
                match sent(ws.send(Message::Text(m.to_string().into()))) {
                    Ok(done) => backlog = !done,
                    Err(f) => {
                        send_failed = failed(&mut ws, f);
                        break;
                    }
                }
            }
        }
        // Nothing that ends the session was queued behind the failed send in time: its own failure is the reason.
        if matches!(&send_failed, Some((_, until)) if Instant::now() >= *until) {
            let (f, _) = send_failed.take().expect("matched above");
            return Err(broke(io, &mut sc_out, &mut sc_err, wrote, f));
        }
        // A session already broken by a failed send is not timed out: the `PENDING_WAIT` window ends it either way,
        // with what the server sent or the send's own failure.
        if send_failed.is_none() && Instant::now() >= deadline {
            // Out of band first (never behind unread stdin), within `OOB_KILL_WAIT`; in band too unless it was
            // delivered or the command has already ended.
            let oob_kill = match &exec_id {
                Some(x) if !oob_refused => oob_signal(api, id, x, libc::SIGKILL, OOB_KILL_WAIT),
                _ => OobOutcome::InBand,
            };
            drop(oob.take());
            // Best effort from here on: a socket still full gets `LAST_WRITES` for all the writes below together, so
            // it cannot hold the exit 124 for long.
            ws.get_mut().last_writes();
            if oob_kill == OobOutcome::InBand {
                let _ = ws.send(Message::Text(
                    json!({"type": "signal", "signal": libc::SIGKILL})
                        .to_string()
                        .into(),
                ));
            }
            let _ = ws.flush();
            drain(io, &mut sc_out, &mut sc_err);
            let _ = writeln!(
                io.err,
                "\npill-sandbox-home: the command ran past {} s and was stopped",
                env.command.as_secs()
            );
            let _ = ws.close(None);
            let _ = ws.flush();
            return Ok(TIMED_OUT_EXIT);
        }
        // Everything there is to read, up to `READS_PER_TURN` messages.
        let mut read_all = false;
        for _ in 0..READS_PER_TURN {
            match ws.read() {
                Ok(Message::Binary(b)) => {
                    if let Some((&stream, data)) = b.split_first() {
                        let (w, sc): (&mut dyn Write, &mut Scrubber) = if stream == 2 {
                            (&mut *io.err, &mut sc_err)
                        } else {
                            (&mut *io.out, &mut sc_out)
                        };
                        if !data.is_empty() {
                            w.write_all(&sc.push(data)).and_then(|_| w.flush()).map_err(|e| {
                                Fail::new(1, "exec_failed", format!("writing the command's output: {e}"))
                            })?;
                            wrote = true;
                        }
                    }
                }
                Ok(Message::Text(t)) => {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                    match v["type"].as_str() {
                        // The exec's id: from now on signals go out of band (the first valid one only), unless one
                        // already went in band: a later one sent out of band could overtake it.
                        Some("started") if exec_id.is_none() => {
                            if let Some(x) = v["exec_id"].as_str().filter(|x| valid_exec_id(x)) {
                                if !signals_in_band {
                                    oob = Some(Oob::start(api, id, x));
                                }
                                exec_id = Some(x.to_string());
                            }
                        }
                        Some("exit") => {
                            drain(io, &mut sc_out, &mut sc_err);
                            // After a failed send nothing more is written (see `stop_sending`).
                            if send_failed.is_none() {
                                ws.get_mut().last_writes();
                            }
                            let _ = ws.close(None);
                            let _ = ws.flush();
                            return Ok(exit_code(v["code"].as_i64().unwrap_or(1)));
                        }
                        Some("error") => {
                            let code = v["code"].as_str().unwrap_or("exec_failed");
                            let code = match code {
                                "agent_unavailable" | "agent_lost" | "bad_request" => code,
                                _ => "exec_failed",
                            };
                            let msg = v["message"].as_str().unwrap_or("the exec failed").to_string();
                            drain(io, &mut sc_out, &mut sc_err);
                            return Err(lost(io, wrote, &secrets, code, msg));
                        }
                        _ => {}
                    }
                }
                // home-sandboxd's Close frame names the branch of its session that ended the exec.
                Ok(Message::Close(frame)) => {
                    drain(io, &mut sc_out, &mut sc_err);
                    return Err(lost(io, wrote, &secrets, "agent_lost", closed_by_server(frame)));
                }
                // After a failed send nothing is written, not even what was queued before it (see `stop_sending`).
                Ok(_) => {
                    if send_failed.is_none() {
                        let _ = ws.flush(); // answers pings
                    }
                }
                Err(e) if retry_later(&e) => {
                    if send_failed.is_none() {
                        let _ = ws.flush();
                    }
                    read_all = true;
                    break;
                }
                // The connection broke after a failed send, with no exit, error or Close frame before it: the send's
                // failure is the reason (the read's is the same broken connection, seen later).
                Err(_) if send_failed.is_some() => {
                    let (f, _) = send_failed.take().expect("checked above");
                    return Err(broke(io, &mut sc_out, &mut sc_err, wrote, f));
                }
                // A defensive fallback: with tungstenite 0.26 these follow only a Close already read (`ClosedByPeer` /
                // `CloseAcknowledged`) or a terminated socket, and the loop returns on the first Close above, so a
                // server Close never ends up here. A dropped connection without a Close is the arm below.
                Err(tungstenite::Error::ConnectionClosed) | Err(tungstenite::Error::AlreadyClosed) => {
                    drain(io, &mut sc_out, &mut sc_err);
                    return Err(lost(
                        io,
                        wrote,
                        &secrets,
                        "agent_lost",
                        "the exec ended without an exit code".into(),
                    ));
                }
                Err(e) => {
                    drain(io, &mut sc_out, &mut sc_err);
                    return Err(lost(
                        io,
                        wrote,
                        &secrets,
                        "exec_failed",
                        format!("the exec connection broke: {e}"),
                    ));
                }
            }
        }
        // Nothing left to read, no stdin held back by the turn's budget and no signal caught since the turn queued
        // one (it goes on the next turn, unwaited): wait for the socket to have something to read, or room for what
        // waits to be written, a caught signal, or `TURN_WAIT` (a stdin chunk that arrives in the meantime waits for
        // the next turn). The wait ends by the deadline, or after a failed send by the end of `PENDING_WAIT`, which
        // the deadline does not cut short (see above): clamped to a deadline already past, the wait would be 0 ms and
        // the loop a busy one until the window ends. After a failed send a caught signal is never sent, so it does not
        // skip the wait.
        let signal_waits = send_failed.is_none() && PENDING.load(Ordering::SeqCst) != 0;
        if read_all && !more_stdin && !signal_waits {
            let end = match &send_failed {
                Some((_, until)) => *until,
                None => deadline,
            };
            let wait = TURN_WAIT.min(end.saturating_duration_since(Instant::now()));
            wait_for(&ws, backlog && send_failed.is_none(), wait);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_scrubbed_across_chunks() {
        let secrets = vec!["s3cret-token".to_string(), "ab".to_string()];
        let mut sc = Scrubber::new(&secrets);
        let mut out = Vec::new();
        for part in [&b"x s3cr"[..], b"et-tok", b"en y \xff s3cret-token", b"!"] {
            out.extend(sc.push(part));
        }
        out.extend(sc.finish());
        assert_eq!(out, b"x [redacted] y \xff [redacted]!".to_vec());
        // Nothing held back without secrets; short ones never count.
        let mut none = Scrubber::new(&["ab".to_string()]);
        assert_eq!(none.push(b"ab cd"), b"ab cd".to_vec());
        assert!(none.finish().is_empty());
    }

    #[test]
    fn exit_codes_never_turn_a_failure_into_success() {
        assert_eq!(exit_code(0), 0);
        assert_eq!(exit_code(7), 7);
        assert_eq!(exit_code(255), 255);
        assert_eq!(exit_code(256), 1);
        assert_eq!(exit_code(-9), 137);
        assert_eq!(exit_code(-15), 143);
        assert_eq!(exit_code(i64::MIN), 1);
        assert_eq!(exit_code(i64::MAX), 1);
    }

    #[test]
    fn the_command_runs_in_the_work_folder_unchanged() {
        let cmd: Vec<String> = ["sh", "-c", "echo 'a b'; exit 7", "FOO=bar"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let w = wrapped(&cmd);
        assert_eq!(
            &w[..4],
            [
                "/bin/sh",
                "-c",
                "mkdir -p /workspace && cd /workspace && exec \"$@\"",
                "sh"
            ]
        );
        assert_eq!(&w[4..], &cmd[..]);
    }
}
