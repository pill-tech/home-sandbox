//! Requests to a sandbox's guest agent on behalf of an API caller, for [`crate::files`] and [`crate::procs`].
//!
//! * Each request is one vsock connection. Connecting takes a while, so the caller's token and its reach are checked
//!   again after it and before the guest hears anything ([`open`]).
//! * The guest's refusals become the API's errors in one place ([`guest_err`]). Its words are untrusted: one line, of
//!   bounded length. What is not a known code is `502 agent_unavailable` without its words.
//! * Streams that stay open ([`Live`]) are Server-Sent Events. Every `live_recheck` the caller is checked again, also
//!   while the client does not read; when it fails the guest's connection is closed first and an `error` event ends
//!   the stream. [`Slots`] bound how many are open.
//! * [`first`] is for responses that go on after the guest's first answer, which may take its time: the caller is checked
//!   again before any of it is passed on.
//! * File contents wait for their [`Turns`], counted per sandbox, so that one sandbox cannot use up the host's or its
//!   agent's connections.

use crate::api::{agent_err, agent_timeout, bad, exec_frame, send_bounded, ApiErr, AppState, Caller};
use crate::auth::Principal;
use crate::vsock::{self, agent_code_kind, frame_kind, AskErr};
use axum::body::{Body, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::Query;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use sbx_proto::asyncio::read_msg;
use sbx_proto::{Message, ProtoError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_stream::wrappers::ReceiverStream;

/// How often an idle stream says that it is still there.
const KEEPALIVE: Duration = Duration::from_secs(15);
/// Events a stream holds for a client that reads slowly: few, so that little is still delivered after a revocation.
const STREAM_BUFFER: usize = 4;
/// Most of a guest's message that is passed on, in characters.
const MAX_GUEST_WORDS: usize = 512;

/// The query, or a `400` in the API's own shape.
pub(crate) fn query<T>(q: Result<Query<T>, QueryRejection>) -> Result<T, ApiErr> {
    q.map(|Query(q)| q).map_err(|e| bad(e.body_text()))
}

/// How long the guest has for each step of a request.
pub(crate) fn step(s: &AppState) -> Duration {
    Duration::from_secs(s.mgr.cfg.sync_idle_timeout_s)
}

/// A connection to the agent of sandbox `id`, for a caller who may still use it.
pub(crate) async fn open(s: &AppState, who: Principal, id: &str) -> Result<(Caller, UnixStream), ApiErr> {
    let uds = s.mgr.agent_uds(id)?;
    let caller = Caller {
        mgr: s.mgr.clone(),
        who,
    };
    let conn = caller.connect(id, &uds).await?;
    Ok((caller, conn))
}

/// One request and its answer.
pub(crate) async fn ask(
    s: &AppState,
    who: Principal,
    id: &str,
    m: Message,
    within: Duration,
) -> Result<Message, ApiErr> {
    let (_, mut conn) = open(s, who, id).await?;
    ask_on(&mut conn, &m, within).await
}

pub(crate) async fn ask_on(conn: &mut UnixStream, m: &Message, within: Duration) -> Result<Message, ApiErr> {
    vsock::tell(conn, m, within).await.map_err(ask_err)?;
    vsock::hear(conn, within).await.map_err(ask_err)
}

/// [`ask_on`] for a response that goes on after this answer: refused if the caller may no longer have it.
pub(crate) async fn first(
    caller: &Caller,
    id: &str,
    conn: &mut UnixStream,
    m: &Message,
    within: Duration,
) -> Result<Message, ApiErr> {
    let answer = ask_on(conn, m, within).await;
    still_allowed(caller, id)?;
    answer
}

/// An answer that makes no sense here.
pub(crate) fn unexpected(m: &Message) -> ApiErr {
    agent_err(format!(
        "unexpected answer from the guest agent ({})",
        frame_kind(m)
    ))
}

pub(crate) fn ask_err(e: AskErr) -> ApiErr {
    match e {
        AskErr::Unsupported => ApiErr(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported",
            "the sandbox's guest agent predates this request: recreate the sandbox on a newer base".into(),
        ),
        AskErr::Guest { code, message } => guest_err(&code, &message),
        AskErr::Timeout => agent_timeout("the guest agent did not answer in time"),
        AskErr::TooLarge => bad("the request is too large for the guest agent"),
        AskErr::Broken(kind) => agent_err(format!("the guest agent's connection broke (kind={kind})")),
    }
}

fn one_line(s: &str) -> String {
    s.chars()
        .take(MAX_GUEST_WORDS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The guest's refusal as the API's.
pub(crate) fn guest_err(code: &str, message: &str) -> ApiErr {
    let m = one_line(message);
    match code {
        "bad_path" | "bad_request" | "invalid_signal" => bad(m),
        "file_not_found" => ApiErr(StatusCode::NOT_FOUND, "file_not_found", m),
        "process_not_found" => ApiErr(StatusCode::NOT_FOUND, "process_not_found", m),
        "already_exists" => ApiErr(StatusCode::CONFLICT, "already_exists", m),
        "is_a_directory" => ApiErr(StatusCode::CONFLICT, "is_a_directory", m),
        "not_a_directory" => ApiErr(StatusCode::CONFLICT, "not_a_directory", m),
        "not_empty" => ApiErr(StatusCode::CONFLICT, "not_empty", m),
        "conflict" | "duplicate_proc_id" | "shutting_down" => ApiErr(StatusCode::CONFLICT, "conflict", m),
        "payload_too_large" => ApiErr(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", m),
        "limit_exceeded" | "stdin_full" => ApiErr(StatusCode::TOO_MANY_REQUESTS, "too_many_requests", m),
        "no_space" => ApiErr(StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage", m),
        "kill_timeout" => agent_timeout(m),
        other => agent_err(format!(
            "the guest agent failed (kind={})",
            agent_code_kind(other)
        )),
    }
}

/// Streams of one kind open now, per sandbox and on the host.
#[derive(Clone)]
pub(crate) struct Slots {
    per_sandbox: usize,
    host: usize,
    open: Arc<Mutex<HashMap<String, usize>>>,
}

impl Slots {
    pub(crate) fn new(per_sandbox: usize, host: usize) -> Slots {
        Slots {
            per_sandbox,
            host,
            open: Arc::default(),
        }
    }

    pub(crate) fn take(&self, id: &str) -> Result<Slot, ApiErr> {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let full = |n: usize, at: &str| {
            Err(ApiErr(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                format!("{n} such streams are already open {at}"),
            ))
        };
        if open.get(id).is_some_and(|n| *n >= self.per_sandbox) {
            return full(self.per_sandbox, "on this sandbox");
        }
        if open.values().sum::<usize>() >= self.host {
            return full(self.host, "on this host");
        }
        *open.entry(id.to_string()).or_default() += 1;
        Ok(Slot {
            slots: self.clone(),
            id: id.to_string(),
        })
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.open.lock().unwrap().values().sum()
    }
}

/// One open stream; its place is free again when this drops.
pub(crate) struct Slot {
    slots: Slots,
    id: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.slots.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = open.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.id);
            }
        }
    }
}

/// How long work waits for its turn.
const TURN_WAIT: Duration = Duration::from_secs(30);

/// Work of one kind that runs at once, per sandbox and on the host. What is more waits, for [`TURN_WAIT`] at most: for its
/// sandbox first, so that no sandbox has more than `per_sandbox` waiting for the host.
pub(crate) struct Turns {
    what: &'static str,
    per_sandbox: usize,
    host: Arc<Semaphore>,
    /// Of the sandboxes with work running or waiting.
    sandboxes: Mutex<HashMap<String, Weak<Semaphore>>>,
}

/// The right to do one piece of work, until this drops.
pub(crate) struct Turn {
    _sandbox: OwnedSemaphorePermit,
    _host: OwnedSemaphorePermit,
}

impl Turns {
    pub(crate) fn new(what: &'static str, per_sandbox: usize, host: usize) -> Turns {
        Turns {
            what,
            per_sandbox,
            host: Arc::new(Semaphore::new(host)),
            sandboxes: Mutex::default(),
        }
    }

    pub(crate) async fn take(&self, id: &str) -> Result<Turn, ApiErr> {
        let own = self.of(id);
        let both = async {
            Some(Turn {
                _sandbox: own.acquire_owned().await.ok()?,
                _host: self.host.clone().acquire_owned().await.ok()?,
            })
        };
        match tokio::time::timeout(TURN_WAIT, both).await {
            Ok(Some(turn)) => Ok(turn),
            _ => Err(ApiErr(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                format!("too many {} are already running; retry later", self.what),
            )),
        }
    }

    fn of(&self, id: &str) -> Arc<Semaphore> {
        let mut all = self.sandboxes.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = all.get(id).and_then(Weak::upgrade) {
            return s;
        }
        all.retain(|_, s| s.strong_count() > 0);
        let s = Arc::new(Semaphore::new(self.per_sandbox));
        all.insert(id.to_string(), Arc::downgrade(&s));
        s
    }

    /// How many more could run on the host now.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.host.available_permits()
    }
}

#[derive(Clone)]
pub(crate) struct Streams {
    pub(crate) watches: Slots,
    pub(crate) outputs: Slots,
}

impl Default for Streams {
    fn default() -> Self {
        Streams {
            watches: Slots::new(8, 64),
            outputs: Slots::new(16, 128),
        }
    }
}

/// What a frame of the guest's is to the client. The JSON's `type` names the event.
pub(crate) enum Event {
    More(Value),
    /// The stream ends with it.
    Last(Value),
    /// Nothing: a comment, so that the client knows the stream is there.
    Alive,
}

/// A stream from the guest to a client that lasts as long as both want, and the caller may have it.
pub(crate) struct Live {
    pub(crate) caller: Caller,
    pub(crate) id: String,
    pub(crate) conn: UnixStream,
    pub(crate) slot: Slot,
}

fn error_event(e: &ApiErr) -> Value {
    json!({"type": "error", "code": e.1, "message": e.2})
}

impl Live {
    /// The response: `first`, then what `event` makes of each frame. The guest ends the stream itself, with a frame
    /// that is [`Event::Last`]; anything else that ends it is an `error` event.
    pub(crate) fn respond(
        self,
        first: Value,
        event: impl FnMut(Message) -> Result<Event, ApiErr> + Send + 'static,
    ) -> Response {
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(self.run(first, event, tx));
        let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
        for (k, v) in [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ] {
            resp.headers_mut().insert(k, HeaderValue::from_static(v));
        }
        resp
    }

    async fn run(self, first: Value, mut event: impl FnMut(Message) -> Result<Event, ApiErr>, tx: EventTx) {
        let Live {
            caller,
            id,
            conn,
            slot: _slot,
        } = self;
        let cfg = &caller.mgr.cfg;
        let patience = Duration::from_secs(cfg.client_send_timeout_s);
        let mut recheck = tokio::time::interval_at(Instant::now() + cfg.live_recheck, cfg.live_recheck);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let (mut frames, reader) = frames_of(conn);
        let mut next = Ok(Event::More(first));
        let refused = 'stream: loop {
            let (bytes, last) = match next {
                Ok(Event::More(v)) => (exec_frame(true, v), false),
                Ok(Event::Last(v)) => (exec_frame(true, v), true),
                Ok(Event::Alive) => (Ok(Bytes::from_static(b": keepalive\n\n")), false),
                Err(e) => (exec_frame(true, error_event(&e)), true),
            };
            // A client that does not read holds the stream back, but not the checks.
            let deadline = Instant::now() + patience;
            let sent = loop {
                tokio::select! {
                    biased;
                    _ = recheck.tick() => if let Err(e) = still_allowed(&caller, &id) {
                        break 'stream e;
                    },
                    room = tx.reserve() => break room.ok(),
                    _ = tokio::time::sleep_until(deadline) => break None,
                }
            };
            match sent {
                Some(room) => room.send(bytes),
                None => return, // The client is gone, or as good as gone.
            }
            if last {
                return;
            }
            let quiet = tokio::time::sleep(KEEPALIVE);
            tokio::pin!(quiet);
            next = loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    _ = recheck.tick() => if let Err(e) = still_allowed(&caller, &id) {
                        break 'stream e;
                    },
                    m = frames.recv() => break match m {
                        Some(Ok(Message::Error { code, message })) => Err(guest_err(&code, &message)),
                        Some(Ok(m)) => event(m),
                        _ => Err(ApiErr(
                            StatusCode::BAD_GATEWAY,
                            "agent_lost",
                            "the guest agent's connection ended: the sandbox stopped, or its agent failed".into(),
                        )),
                    },
                    _ = &mut quiet => break Ok(Event::Alive),
                }
            };
        };
        // Nothing more is read from the guest while the client is told why.
        drop(reader);
        drop(frames);
        send_bounded(&tx, exec_frame(true, error_event(&refused)), patience).await;
    }
}

/// The caller's token still holds and still sees the sandbox, which (for the root token too) still exists.
fn still_allowed(caller: &Caller, id: &str) -> Result<(), ApiErr> {
    caller.still_sees(id)?;
    caller.mgr.get(id)?;
    Ok(())
}

/// Checks every `live_recheck` whether `caller` may still have sandbox `id`, and returns why not once it may not.
pub(crate) async fn refused(caller: &Caller, id: &str) -> ApiErr {
    loop {
        tokio::time::sleep(caller.mgr.cfg.live_recheck).await;
        if let Err(e) = still_allowed(caller, id) {
            return e;
        }
    }
}

type EventTx = mpsc::Sender<Result<Bytes, std::io::Error>>;
type Frame = Result<Message, ProtoError>;

/// The guest's frames, read by a task of its own: a read given up halfway would lose its place in the stream. The task
/// owns the connection, so ending it hangs up on the guest.
fn frames_of(mut conn: UnixStream) -> (mpsc::Receiver<Frame>, AbortOnDrop) {
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    let task = tokio::spawn(async move {
        loop {
            let m = read_msg(&mut conn).await;
            let end = m.is_err();
            if tx.send(m).await.is_err() || end {
                return;
            }
        }
    });
    (rx, AbortOnDrop(task))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
