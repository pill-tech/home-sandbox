//! One exec over home-sandboxd's WebSocket (`GET /v1/sandboxes/{id}/exec/ws`), for `shell` and `cp` uploads.
//!
//! Protocol (home-sandboxd's `api.rs`): the first client message is a text JSON start (`{"cmd","env","cwd"}`, plus
//! `"pty": true, "cols", "rows"` for an interactive terminal); then binary messages are stdin, text `{"type":"eof"}`
//! closes it, `{"type":"signal","signal":N}` signals the process group and `{"type":"resize","cols","rows"}` resizes
//! the PTY. The server sends `{"type":"started","exec_id"}` first, binary messages whose first byte is the stream
//! (1 stdout, 2 stderr), and last `{"type":"exit","code"}` (or `{"type":"error"}`, or a Close frame).
//!
//! The loop is single-threaded around `poll(2)`: the socket (non-blocking, so neither a full socket nor a slow reader
//! ever stalls the other direction), the input descriptor (stdin, or the pipe a `cp` upload's archive comes through)
//! and the [`SigPipe`]. Input is read only while nothing waits in tungstenite's write buffer, which is all the
//! backpressure a stream needs. Each turn reads at most [`TURN_MAX_FRAMES`] messages or [`TURN_MAX_BYTES`] of output
//! before it looks at the input and the signals again (without waiting, when it stopped at that cap), so a command
//! that never stops writing (`yes`, `cat big`) still takes Ctrl-C, a resize, or SIGTERM / SIGHUP / SIGQUIT at once
//! (#664 P2-8).

use crate::fail::Fail;
use crate::http::{segment, status_error, Api, ApiError};
use crate::term::{self, SigPipe};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::Message;

/// The longest the handshake and the start message may take.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(15);
/// The longest one `poll(2)` waits between turns.
const TURN_WAIT_MS: i32 = 500;
/// How long an out-of-band signal request may take before the signal goes in band instead.
const OOB_SIGNAL_WAIT: Duration = Duration::from_secs(2);
/// What the last writes (the Close) get once the exec is over.
const LAST_WRITES: Duration = Duration::from_millis(200);
/// The most messages one turn reads before it polls the input and the signals again.
const TURN_MAX_FRAMES: usize = 32;
/// The most output one turn writes before it polls the input and the signals again.
const TURN_MAX_BYTES: usize = 64 * 1024;

/// The exit code a guest's own code passes on as: 0 to 255 as they are, a signal (negative) as 128 + its number,
/// anything else as 1.
pub fn exit_code(code: i64) -> i32 {
    match code {
        0..=255 => code as i32,
        i64::MIN => 1,
        c if c < 0 => 128 + (-c).min(127) as i32,
        _ => 1,
    }
}

/// A session's setup.
pub struct Session<'a> {
    /// The start message (`cmd`, `env`, `cwd`, and `pty` / `cols` / `rows` for a terminal).
    pub start: Value,
    /// What feeds the command's stdin (read when `poll(2)` says so; EOF sends `{"type":"eof"}`). `None`: EOF at once.
    pub input: Option<RawFd>,
    /// A PTY session: SIGWINCH sends the terminal's new size (read from `tty`).
    pub tty: Option<RawFd>,
    /// Caught signals: SIGWINCH resizes, SIGINT is passed on to the command, any other (SIGTERM / SIGHUP / SIGQUIT)
    /// ends the session.
    pub signals: Option<&'a SigPipe>,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

/// The socket, non-blocking inside the loop.
struct Sock(std::net::TcpStream);

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

type Ws = tungstenite::WebSocket<Sock>;

/// An error that only means "not now" on a non-blocking socket (tungstenite keeps what it had not written yet).
fn later(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if matches!(io.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted))
}

/// Opens the WebSocket and sends the start message.
fn open(api: &Api, id: &str, start: &Value) -> Result<Ws, Fail> {
    let stream = api.connect()?;
    let (host, port) = api.host_port();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let url = format!("ws://{host}:{port}/v1/sandboxes/{}/exec/ws", segment(id));
    let mut req = url
        .into_client_request()
        .map_err(|e| Fail::usage("bad_url", format!("exec request: {e}")))?;
    if let Some(t) = api.token() {
        let auth = format!("Bearer {t}")
            .parse()
            .map_err(|_| Fail::usage("bad_token", "the token cannot be sent in a header"))?;
        req.headers_mut().insert("Authorization", auth);
    }
    let _ = stream.set_read_timeout(Some(HANDSHAKE_WAIT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_WAIT));
    let (mut ws, _) = match tungstenite::client::client(req, Sock(stream)) {
        Ok(x) => x,
        Err(HandshakeError::Failure(tungstenite::Error::Http(resp))) => {
            let body = resp.body().clone().unwrap_or_default();
            return Err(status_error(resp.status().as_u16(), &body).into());
        }
        Err(HandshakeError::Failure(e)) if later(&e) => {
            return Err(
                ApiError::Timeout("home-sandboxd did not answer the exec request in time".into()).into(),
            )
        }
        Err(HandshakeError::Failure(e)) => {
            return Err(Fail::general("exec_failed", format!("exec handshake: {e}")))
        }
        Err(HandshakeError::Interrupted(_)) => {
            return Err(
                ApiError::Timeout("home-sandboxd did not answer the exec request in time".into()).into(),
            )
        }
    };
    ws.send(Message::Text(start.to_string().into()))
        .map_err(|e| Fail::general("exec_failed", format!("sending the exec start: {e}")))?;
    ws.get_mut()
        .0
        .set_nonblocking(true)
        .map_err(|e| Fail::general("exec_failed", e.to_string()))?;
    Ok(ws)
}

/// The last writes, blocking for at most [`LAST_WRITES`]: the Close goes out if the socket takes it.
fn close(ws: &mut Ws) {
    let _ = ws.get_mut().0.set_nonblocking(false);
    let _ = ws.get_mut().0.set_write_timeout(Some(LAST_WRITES));
    let _ = ws.close(None);
    let _ = ws.flush();
}

/// A server Close frame's code and reason, on one line.
fn closed_by_server(frame: Option<tungstenite::protocol::CloseFrame>) -> String {
    const BARE: &str = "home-sandboxd closed the exec without an exit code";
    match frame {
        None => BARE.into(),
        Some(f) => {
            let reason = crate::http::one_line(f.reason.as_str());
            let code = u16::from(f.code);
            if reason.is_empty() {
                format!("{BARE} (close {code})")
            } else {
                format!("{BARE} (close {code}: {reason})")
            }
        }
    }
}

/// `POST /v1/sandboxes/{id}/exec/{exec_id}/signal`: whether it was delivered (or the exec already ended).
fn oob_signal(api: &Api, id: &str, exec_id: &str, sig: i32) -> bool {
    let path = format!("/v1/sandboxes/{}/exec/{}/signal", segment(id), segment(exec_id));
    match api.call("POST", &path, Some(&json!({ "signal": sig })), OOB_SIGNAL_WAIT) {
        Ok(_) => true,
        Err(e) => e.status() == Some(404) && e.code() == "exec_not_found",
    }
}

/// Runs the session to its end: the guest's exit code (see [`exit_code`]), or `128 + n` when this process was told to
/// stop by signal `n` (SIGTERM / SIGHUP / SIGQUIT).
pub fn run(api: &Api, id: &str, s: Session<'_>) -> Result<i32, Fail> {
    let Session {
        start,
        input,
        tty,
        signals,
        out,
        err,
    } = s;
    let mut ws = open(api, id, &start)?;
    let mut input = input;
    if input.is_none() {
        queue(&mut ws, Message::Text(json!({"type": "eof"}).to_string().into()))?;
    }
    let mut backlog = flush(&mut ws)?;
    let mut exec_id: Option<String> = None;
    let mut buf = vec![0u8; 64 * 1024];
    // The last turn stopped at its cap with more perhaps buffered (in tungstenite, where poll(2) cannot see it).
    let mut capped = false;
    loop {
        let sock_fd = ws.get_ref().0.as_raw_fd();
        let mut fds = vec![(sock_fd, libc::POLLIN | if backlog { libc::POLLOUT } else { 0 })];
        let input_at = input.filter(|_| !backlog).map(|fd| {
            fds.push((fd, libc::POLLIN));
            fds.len() - 1
        });
        let sig_at = signals.map(|p| {
            fds.push((p.fd(), libc::POLLIN));
            fds.len() - 1
        });
        let ready = term::poll(&fds, if capped { 0 } else { TURN_WAIT_MS });
        // Signals first: a resize or an interrupt should not wait behind output.
        if let (Some(p), Some(_)) = (signals, sig_at) {
            for sig in p.drain() {
                match sig {
                    libc::SIGWINCH => {
                        if let Some((cols, rows)) = tty.and_then(term::winsize) {
                            queue(
                                &mut ws,
                                Message::Text(
                                    json!({"type": "resize", "cols": cols, "rows": rows})
                                        .to_string()
                                        .into(),
                                ),
                            )?;
                        }
                    }
                    libc::SIGINT => {
                        // Out of band first (never behind stdin the socket has not taken), in band otherwise.
                        let delivered = exec_id.as_deref().is_some_and(|x| oob_signal(api, id, x, sig));
                        if !delivered {
                            queue(
                                &mut ws,
                                Message::Text(json!({"type": "signal", "signal": sig}).to_string().into()),
                            )?;
                        }
                    }
                    _ => {
                        close(&mut ws);
                        return Ok(128 + sig);
                    }
                }
            }
        }
        // Input, while the socket takes what was sent before.
        if let (Some(fd), Some(at)) = (input, input_at) {
            if ready[at] != 0 {
                // SAFETY: read(2) into the buffer we own, from a descriptor the caller keeps open.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                let eagain = n < 0 && {
                    let k = io::Error::last_os_error().kind();
                    matches!(k, io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
                };
                if n > 0 {
                    queue(&mut ws, Message::Binary(buf[..n as usize].to_vec().into()))?;
                } else if !eagain {
                    // EOF (or a read error, which ends the input the same way).
                    input = None;
                    queue(&mut ws, Message::Text(json!({"type": "eof"}).to_string().into()))?;
                }
            }
        }
        // What there is to read, up to the turn's cap.
        capped = false;
        let (mut frames, mut bytes) = (0usize, 0usize);
        loop {
            if frames >= TURN_MAX_FRAMES || bytes >= TURN_MAX_BYTES {
                capped = true;
                break;
            }
            let read = ws.read();
            if read.is_ok() {
                frames += 1;
            }
            match read {
                Ok(Message::Binary(b)) => {
                    bytes += b.len();
                    if let Some((&stream, data)) = b.split_first() {
                        let w: &mut dyn Write = if stream == 2 { &mut *err } else { &mut *out };
                        w.write_all(data).and_then(|_| w.flush()).map_err(|e| {
                            Fail::general("output_failed", format!("writing the command's output: {e}"))
                        })?;
                    }
                }
                Ok(Message::Text(t)) => {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                    match v["type"].as_str() {
                        Some("started") => exec_id = v["exec_id"].as_str().map(str::to_owned),
                        Some("exit") => {
                            close(&mut ws);
                            return Ok(exit_code(v["code"].as_i64().unwrap_or(1)));
                        }
                        Some("error") => {
                            close(&mut ws);
                            return Err(Fail::general(
                                v["code"].as_str().unwrap_or("exec_failed").to_string(),
                                v["message"].as_str().unwrap_or("the exec failed").to_string(),
                            ));
                        }
                        _ => {}
                    }
                }
                Ok(Message::Close(frame)) => return Err(Fail::general("exec_lost", closed_by_server(frame))),
                Ok(_) => {}
                Err(e) if later(&e) => break,
                Err(tungstenite::Error::ConnectionClosed) | Err(tungstenite::Error::AlreadyClosed) => {
                    return Err(Fail::general("exec_lost", "the exec ended without an exit code"))
                }
                Err(e) => {
                    return Err(Fail::general(
                        "exec_lost",
                        format!("the exec connection broke: {e}"),
                    ))
                }
            }
        }
        backlog = flush(&mut ws)?;
    }
}

/// Queues one message (written out by [`flush`]).
fn queue(ws: &mut Ws, m: Message) -> Result<(), Fail> {
    match ws.write(m) {
        Ok(()) => Ok(()),
        Err(e) if later(&e) => Ok(()),
        Err(e) => Err(Fail::general(
            "exec_lost",
            format!("the exec connection broke while sending: {e}"),
        )),
    }
}

/// Writes out what is queued: `Ok(true)` when some of it still waits for room in the socket.
fn flush(ws: &mut Ws) -> Result<bool, Fail> {
    match ws.flush() {
        Ok(()) => Ok(false),
        Err(e) if later(&e) => Ok(true),
        Err(e) => Err(Fail::general(
            "exec_lost",
            format!("the exec connection broke while sending: {e}"),
        )),
    }
}

/// The start message of an interactive shell: `cmd` (or a login shell, `bash` when the guest has it), and a PTY of
/// the local terminal's size when stdin is one.
pub fn shell_start(
    cmd: &[String],
    env: &std::collections::BTreeMap<String, String>,
    cwd: Option<&str>,
    size: Option<(u16, u16)>,
) -> Value {
    let cmd: Vec<String> = if cmd.is_empty() {
        [
            "/bin/sh",
            "-c",
            "if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    } else {
        cmd.to_vec()
    };
    let mut start = json!({ "cmd": cmd, "env": env });
    if let Some(c) = cwd {
        start["cwd"] = json!(c);
    }
    if let Some((cols, rows)) = size {
        start["pty"] = json!(true);
        start["cols"] = json!(cols);
        start["rows"] = json!(rows);
    }
    start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_codes_pass_through() {
        assert_eq!(exit_code(0), 0);
        assert_eq!(exit_code(7), 7);
        assert_eq!(exit_code(-9), 137);
        assert_eq!(exit_code(256), 1);
        assert_eq!(exit_code(i64::MIN), 1);
    }

    #[test]
    fn shell_start_messages() {
        let env = std::collections::BTreeMap::new();
        let s = shell_start(&[], &env, None, Some((120, 40)));
        assert_eq!(s["cmd"][0], "/bin/sh");
        assert!(s["cmd"][2].as_str().unwrap().contains("/bin/bash -l"));
        assert_eq!(
            (s["pty"].as_bool(), s["cols"].as_u64(), s["rows"].as_u64()),
            (Some(true), Some(120), Some(40))
        );
        let s = shell_start(&["top".into()], &env, Some("/tmp"), None);
        assert_eq!(s["cmd"], json!(["top"]));
        assert_eq!(s["cwd"], "/tmp");
        assert!(s.get("pty").is_none());
    }
}
