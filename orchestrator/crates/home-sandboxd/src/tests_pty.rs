//! OSS Phase 2 interactive PTY over `/v1/sandboxes/{id}/exec/ws` (spec §2.6B): the first message's `pty`, `cols` and
//! `rows` reach the guest's `ExecStart`, a client's `{"type":"resize"}` is forwarded (out of band as `ExecResize`, in
//! band as `Resize` only to an agent known to read it), and a session without `pty` sends the guest what it always did.
//! End to end through the real guest agent behind the mock backend, and frame by frame against a fake guest agent bound
//! at the sandbox's vsock socket.

use crate::api::{next_resize_path, ws_resize_size, ResizePath};
use crate::tests::*;
use crate::vsock::ExecControlResult;
use axum::http::header;
use futures_util::{SinkExt, StreamExt};
use sbx_proto::asyncio::{accept_handshake, read_msg, write_msg};
use sbx_proto::Message;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as M;

type WsClient = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type WsTx = futures_util::stream::SplitSink<WsClient, M>;
type WsRx = futures_util::stream::SplitStream<WsClient>;

/// Serve the API on a loopback port and open an authorized exec WebSocket to sandbox `id`.
async fn ws_open(e: &Env, id: &str) -> (WsTx, WsRx) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut req = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
    tokio_tungstenite::connect_async(req).await.unwrap().0.split()
}

fn text(v: Value) -> M {
    M::Text(v.to_string().into())
}

/// What the client has seen of a session so far.
#[derive(Default)]
struct Seen {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exec_id: Option<String>,
    exit: Option<i64>,
    close: Option<(u16, String)>,
}

impl Seen {
    fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// Read the session until `done(seen)` holds, at most `limit`; panics on a timeout or an early end.
async fn read_until(rx: &mut WsRx, seen: &mut Seen, limit: Duration, done: impl Fn(&Seen) -> bool) {
    let t = Instant::now();
    while !done(seen) {
        let left = limit.saturating_sub(t.elapsed());
        let m = tokio::time::timeout(left, rx.next())
            .await
            .unwrap_or_else(|_| panic!("timed out; stdout so far {:?}", seen.out()));
        match m {
            Some(Ok(M::Binary(b))) if b[0] == 1 => seen.stdout.extend_from_slice(&b[1..]),
            Some(Ok(M::Binary(b))) if b[0] == 2 => seen.stderr.extend_from_slice(&b[1..]),
            Some(Ok(M::Text(t))) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                match v["type"].as_str() {
                    Some("started") => seen.exec_id = v["exec_id"].as_str().map(str::to_string),
                    Some("exit") => seen.exit = v["code"].as_i64(),
                    _ => panic!("unexpected {v}"),
                }
            }
            Some(Ok(M::Close(f))) => {
                seen.close = f.map(|f| (u16::from(f.code), f.reason.to_string()));
                assert!(
                    done(seen),
                    "closed early: {:?}; stdout {:?}",
                    seen.close,
                    seen.out()
                );
                return;
            }
            Some(Ok(_)) => {}
            other => panic!("session ended: {other:?}; stdout {:?}", seen.out()),
        }
    }
}

/// End to end through the real guest agent: the command runs on a terminal of the size asked for, `{"type":"eof"}`
/// leaves it open, a resize (out of band) reaches `stty size` (`TIOCGWINSZ`), resizes that are not valid are ignored,
/// stderr comes back as stdout, and a Ctrl-D typed on the terminal ends the command's `read` loop (exit 0, Close 1000).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_pty_exec_runs_on_a_terminal_and_follows_resizes() {
    let e = env();
    let id = create_running(&e).await;
    let (mut tx, mut rx) = ws_open(&e, &id).await;
    let script = "test -t 0 && test -t 1 && test -t 2 && echo IS-A-TTY; echo TERM=$TERM; echo ERR >&2; \
                  echo S=$(stty size); while read a; do echo S=$(stty size); done; echo LOOP-DONE";
    tx.send(text(
        json!({"cmd": ["sh", "-c", script], "pty": true, "cols": 100, "rows": 30}),
    ))
    .await
    .unwrap();
    let mut seen = Seen::default();
    let limit = Duration::from_secs(20);
    read_until(&mut rx, &mut seen, limit, |s| s.out().contains("S=30 100")).await;
    assert!(seen.exec_id.is_some());
    let out = seen.out();
    assert!(out.contains("IS-A-TTY"), "{out:?}");
    assert!(out.contains("TERM=xterm-256color"), "{out:?}");
    assert!(out.contains("ERR"), "stderr is the terminal: {out:?}");
    assert!(seen.stderr.is_empty());
    // The host's EOF does not hang the terminal up: the loop below still reads lines.
    tx.send(text(json!({"type": "eof"}))).await.unwrap();
    // Not valid: ignored (the session goes on, the size stays).
    for bad in [
        json!({"type": "resize", "cols": 0, "rows": 40}),
        json!({"type": "resize", "cols": 120, "rows": 1001}),
        json!({"type": "resize", "cols": "120", "rows": 40}),
        json!({"type": "resize", "cols": 120}),
        json!({"type": "resize", "cols": -5, "rows": 40}),
        json!({"type": "resize", "cols": 70000, "rows": 40}),
    ] {
        tx.send(text(bad)).await.unwrap();
    }
    tx.send(text(json!({"type": "resize", "cols": 120, "rows": 40})))
        .await
        .unwrap();
    // The resize goes out of band, beside the stdin: press Enter until the command sees the new size. (Cutting
    // `read_until` short drops only a pending `next()`, which loses no message.)
    let t = Instant::now();
    loop {
        tx.send(M::Binary(b"\n".to_vec().into())).await.unwrap();
        let r = tokio::time::timeout(
            Duration::from_millis(300),
            read_until(&mut rx, &mut seen, limit, |s| s.out().contains("S=40 120")),
        )
        .await;
        if r.is_ok() {
            break;
        }
        assert!(t.elapsed() < limit, "the resize never arrived: {:?}", seen.out());
    }
    // Ctrl-D on the terminal: `read` sees EOF (the terminal's, not the host's), the loop ends.
    tx.send(M::Binary(b"\x04".to_vec().into())).await.unwrap();
    read_until(&mut rx, &mut seen, limit, |s| s.close.is_some()).await;
    assert!(seen.out().contains("LOOP-DONE"), "{:?}", seen.out());
    assert_eq!(seen.exit, Some(0), "{:?}", seen.close);
    assert_eq!(seen.close.as_ref().map(|c| c.0), Some(1000));
}

/// The same command without `pty`: pipes, no terminal, stderr as stream 2, and a resize message changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_exec_without_pty_is_unchanged() {
    let e = env();
    let id = create_running(&e).await;
    let (mut tx, mut rx) = ws_open(&e, &id).await;
    tx.send(text(json!({
        "cmd": ["sh", "-c", "test -t 0 || test -t 1 || echo NO-TTY; echo TERM=${TERM:-unset}; echo ERR >&2; cat"]
    })))
    .await
    .unwrap();
    tx.send(text(json!({"type": "resize", "cols": 120, "rows": 40})))
        .await
        .unwrap();
    tx.send(M::Binary(b"piped".to_vec().into())).await.unwrap();
    tx.send(text(json!({"type": "eof"}))).await.unwrap();
    let mut seen = Seen::default();
    read_until(&mut rx, &mut seen, Duration::from_secs(20), |s| s.close.is_some()).await;
    assert_eq!(seen.out(), "NO-TTY\nTERM=unset\npiped");
    assert_eq!(String::from_utf8_lossy(&seen.stderr), "ERR\n");
    assert_eq!(seen.exit, Some(0));
}

/// What a fake guest agent saw of one exec connection.
struct FakeExec {
    /// The `ExecStart` frame's JSON payload, as sent.
    raw: Vec<u8>,
    start: sbx_proto::ExecStart,
    /// Every frame after it on the exec's own stream.
    frames: mpsc::UnboundedReceiver<Message>,
}

/// A fake guest agent at `uds`: each `ExecStart` connection is handed to `execs` (and its later frames collected), each
/// `ExecResize` to `resizes` and answered with what `reply` holds then, each `ExecKill` answered `Pong`.
fn fake_guest(
    uds: &std::path::Path,
    reply: Arc<Mutex<Message>>,
) -> (
    mpsc::UnboundedReceiver<FakeExec>,
    mpsc::UnboundedReceiver<Message>,
) {
    let _ = std::fs::remove_file(uds);
    let l = tokio::net::UnixListener::bind(uds).unwrap();
    let (exec_tx, exec_rx) = mpsc::unbounded_channel();
    let (resize_tx, resize_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (exec_tx, resize_tx, reply) = (exec_tx.clone(), resize_tx.clone(), reply.clone());
            tokio::spawn(async move {
                if accept_handshake(&mut s).await.is_err() {
                    return;
                }
                let mut len = [0u8; 4];
                if tokio::io::AsyncReadExt::read_exact(&mut s, &mut len)
                    .await
                    .is_err()
                {
                    return;
                }
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                if tokio::io::AsyncReadExt::read_exact(&mut s, &mut body)
                    .await
                    .is_err()
                {
                    return;
                }
                match Message::decode(&body).unwrap() {
                    Message::ExecStart(start) => {
                        let (ftx, frames) = mpsc::unbounded_channel();
                        let _ = exec_tx.send(FakeExec {
                            raw: body[1..].to_vec(),
                            start,
                            frames,
                        });
                        while let Ok(m) = read_msg(&mut s).await {
                            if ftx.send(m).is_err() {
                                return;
                            }
                        }
                    }
                    m @ Message::ExecResize { .. } => {
                        let _ = resize_tx.send(m);
                        let r = reply.lock().unwrap().clone();
                        let _ = write_msg(&mut s, &r).await;
                    }
                    Message::ExecKill { .. } | Message::ExecSignal { .. } => {
                        let _ = write_msg(&mut s, &Message::Pong).await;
                    }
                    m => panic!("the fake guest got {m:?}"),
                }
            });
        }
    });
    (exec_rx, resize_rx)
}

async fn next<T>(rx: &mut mpsc::UnboundedReceiver<T>, what: &str) -> T {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap_or_else(|_| panic!("no {what}"))
        .unwrap_or_else(|| panic!("no {what}: channel closed"))
}

/// Nothing more arrives on `rx` within `d`.
async fn quiet<T: std::fmt::Debug>(rx: &mut mpsc::UnboundedReceiver<T>, d: Duration, what: &str) {
    if let Ok(Some(m)) = tokio::time::timeout(d, rx.recv()).await {
        panic!("unexpected {what}: {m:?}");
    }
}

/// Open a session, send `start`, and wait for its `started` frame and the guest's `ExecStart`.
async fn start_session(
    e: &Env,
    id: &str,
    start: Value,
    execs: &mut mpsc::UnboundedReceiver<FakeExec>,
) -> (WsTx, WsRx, String, FakeExec) {
    let (mut tx, mut rx) = ws_open(e, id).await;
    tx.send(text(start)).await.unwrap();
    let mut seen = Seen::default();
    read_until(&mut rx, &mut seen, Duration::from_secs(10), |s| {
        s.exec_id.is_some()
    })
    .await;
    let exec = next(execs, "ExecStart").await;
    let exec_id = seen.exec_id.unwrap();
    assert_eq!(exec.start.exec_id.as_deref(), Some(exec_id.as_str()));
    (tx, rx, exec_id, exec)
}

fn resize(c: u16, r: u16) -> M {
    text(json!({"type": "resize", "cols": c, "rows": r}))
}

/// Frame by frame, against a fake guest agent: `pty`, `cols` and `rows` reach the `ExecStart` (and a session without
/// `pty` sends none of them); each valid client resize is forwarded out of band as `ExecResize` with the exec's id,
/// invalid ones never; a session without `pty` forwards none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_pty_start_and_resizes_reach_the_guest() {
    let e = env();
    let id = create_running(&e).await;
    let uds = e.mgr.agent_uds(&id).unwrap();
    let reply = Arc::new(Mutex::new(Message::Pong));
    let (mut execs, mut resizes) = fake_guest(&uds, reply);

    let start = json!({"cmd": ["bash", "-l"], "pty": true, "cols": 90, "rows": 20});
    let (mut tx, _rx, exec_id, mut exec) = start_session(&e, &id, start, &mut execs).await;
    assert!(exec.start.pty);
    assert_eq!((exec.start.cols, exec.start.rows), (Some(90), Some(20)));
    assert_eq!(exec.start.cmd, ["bash", "-l"]);
    tx.send(resize(120, 40)).await.unwrap();
    assert_eq!(
        next(&mut resizes, "ExecResize").await,
        Message::ExecResize {
            id: exec_id.clone(),
            cols: 120,
            rows: 40
        }
    );
    // Invalid sizes are never forwarded; the next valid one is.
    for bad in [
        json!({"type": "resize", "cols": 0, "rows": 40}),
        json!({"type": "resize", "cols": 1001, "rows": 40}),
        json!({"type": "resize", "rows": 40}),
        json!({"type": "resize", "cols": 1.5, "rows": 40}),
    ] {
        tx.send(text(bad)).await.unwrap();
    }
    tx.send(resize(1000, 1)).await.unwrap();
    assert_eq!(
        next(&mut resizes, "ExecResize").await,
        Message::ExecResize {
            id: exec_id.clone(),
            cols: 1000,
            rows: 1
        }
    );
    // Stdin still goes in band, and no resize ever did.
    tx.send(M::Binary(b"ls\n".to_vec().into())).await.unwrap();
    assert_eq!(
        next(&mut exec.frames, "stdin").await,
        Message::Stdin(b"ls\n".to_vec())
    );
    quiet(&mut exec.frames, Duration::from_millis(300), "frame").await;
    drop(tx);

    // `pty` with no size: the guest picks it (none on the wire).
    let start = json!({"cmd": ["sh"], "pty": true});
    let (_tx, _rx, _, exec) = start_session(&e, &id, start, &mut execs).await;
    assert!(exec.start.pty);
    assert_eq!((exec.start.cols, exec.start.rows), (None, None));

    // No `pty` (and sizes given anyway): the ExecStart carries none of the new fields, and a resize goes nowhere.
    let start = json!({"cmd": ["cat"], "cols": 90, "rows": 20});
    let (mut tx, _rx, exec_id, mut exec) = start_session(&e, &id, start, &mut execs).await;
    let raw = String::from_utf8(exec.raw.clone()).unwrap();
    assert_eq!(
        raw,
        format!(r#"{{"cmd":["cat"],"env":{{}},"cwd":null,"exec_id":"{exec_id}"}}"#)
    );
    tx.send(resize(120, 40)).await.unwrap();
    tx.send(M::Binary(b"x".to_vec().into())).await.unwrap();
    assert_eq!(
        next(&mut exec.frames, "stdin").await,
        Message::Stdin(b"x".to_vec())
    );
    quiet(&mut resizes, Duration::from_millis(500), "ExecResize").await;
    quiet(&mut exec.frames, Duration::from_millis(100), "frame").await;
}

/// The fallbacks, against a fake guest agent. An agent from before PTY support (it answers tag 24 with `bad_frame`
/// "unknown frame tag 24") gets one `ExecResize` and then nothing, never an in-band `Resize` (it would end its exec's
/// stream). A new agent that has not registered the exec yet (`not_found` right after the start) switches the session
/// to in-band `Resize` frames, in order with the stdin, with no further out-of-band attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_pty_resize_fallbacks_never_reach_an_old_agent_in_band() {
    let e = env();
    let id = create_running(&e).await;
    let uds = e.mgr.agent_uds(&id).unwrap();
    let reply = Arc::new(Mutex::new(Message::Error {
        code: "bad_frame".into(),
        message: "unknown frame tag 24".into(),
    }));
    let (mut execs, mut resizes) = fake_guest(&uds, reply.clone());

    // An old agent.
    let start = json!({"cmd": ["sh"], "pty": true, "cols": 80, "rows": 24});
    let (mut tx, _rx, _, mut exec) = start_session(&e, &id, start, &mut execs).await;
    tx.send(resize(100, 30)).await.unwrap();
    assert!(matches!(
        next(&mut resizes, "ExecResize").await,
        Message::ExecResize { .. }
    ));
    for (c, r) in [(110, 31), (120, 32)] {
        tx.send(resize(c, r)).await.unwrap();
    }
    tx.send(M::Binary(b"x".to_vec().into())).await.unwrap();
    assert_eq!(
        next(&mut exec.frames, "stdin").await,
        Message::Stdin(b"x".to_vec())
    );
    quiet(
        &mut resizes,
        Duration::from_millis(500),
        "ExecResize to an old agent",
    )
    .await;
    quiet(
        &mut exec.frames,
        Duration::from_millis(100),
        "in-band frame to an old agent",
    )
    .await;
    drop(tx);

    // A new agent that does not know the exec yet.
    *reply.lock().unwrap() = Message::Error {
        code: "not_found".into(),
        message: "no active exec with that id".into(),
    };
    let start = json!({"cmd": ["sh"], "pty": true});
    let (mut tx, _rx, _, mut exec) = start_session(&e, &id, start, &mut execs).await;
    tx.send(resize(100, 30)).await.unwrap();
    assert!(matches!(
        next(&mut resizes, "ExecResize").await,
        Message::ExecResize {
            cols: 100,
            rows: 30,
            ..
        }
    ));
    assert_eq!(
        next(&mut exec.frames, "in-band Resize").await,
        Message::Resize { cols: 100, rows: 30 }
    );
    // From now on in band, behind the stdin sent before it.
    tx.send(M::Binary(b"y".to_vec().into())).await.unwrap();
    tx.send(resize(101, 31)).await.unwrap();
    assert_eq!(
        next(&mut exec.frames, "stdin").await,
        Message::Stdin(b"y".to_vec())
    );
    assert_eq!(
        next(&mut exec.frames, "in-band Resize").await,
        Message::Resize { cols: 101, rows: 31 }
    );
    quiet(&mut resizes, Duration::from_millis(300), "a second ExecResize").await;
}

#[test]
fn resize_messages_and_the_fallback_policy() {
    assert_eq!(
        ws_resize_size(&json!({"type": "resize", "cols": 1, "rows": 1000})),
        Some((1, 1000))
    );
    for bad in [
        json!({"cols": 0, "rows": 1}),
        json!({"cols": 1, "rows": 1001}),
        json!({"cols": 65536 + 80, "rows": 24}),
        json!({"cols": -80, "rows": 24}),
        json!({"cols": 80.5, "rows": 24}),
        json!({"cols": "80", "rows": 24}),
        json!({"cols": 80}),
        json!({}),
    ] {
        assert_eq!(ws_resize_size(&bad), None, "{bad}");
    }
    let early = Duration::from_millis(100);
    let late = Duration::from_secs(30);
    let oob = |known_new| Some(ResizePath::OutOfBand { known_new });
    // Answered: the agent reads tags 23 and 24.
    assert_eq!(next_resize_path(&ExecControlResult::Ok, false, late), oob(true));
    // Not registered yet: in band from now on. Ended: nothing to do.
    assert_eq!(
        next_resize_path(&ExecControlResult::NotFound, false, early),
        Some(ResizePath::InBand)
    );
    assert_eq!(
        next_resize_path(&ExecControlResult::NotFound, false, late),
        oob(true)
    );
    // An old agent: stop, never in band.
    assert_eq!(
        next_resize_path(&ExecControlResult::Unsupported, false, early),
        None
    );
    assert_eq!(
        next_resize_path(&ExecControlResult::Unsupported, true, early),
        None
    );
    // A refusal drops that resize, whatever the agent.
    let refused = ExecControlResult::Err("agent:bad_request".into());
    assert_eq!(next_resize_path(&refused, true, late), oob(true));
    assert_eq!(next_resize_path(&refused, false, late), oob(false));
    // A failed request: in band only to an agent known to read it.
    for kind in ["connect", "no_answer", "write_timeout", "closed"] {
        let failed = ExecControlResult::Err(kind.into());
        assert_eq!(
            next_resize_path(&failed, true, late),
            Some(ResizePath::InBand),
            "{kind}"
        );
        assert_eq!(next_resize_path(&failed, false, late), oob(false), "{kind}");
    }
}
