//! `/v1/sandboxes/{id}/files...`: single files and directories of a running sandbox's workspace, and a stream of
//! changes to them. The guest agent does the work and keeps every path inside `/workspace` (its `fs` and `watch`
//! modules); this end checks sizes, turns its answers into JSON and its refusals into errors ([`crate::guest`]).
//!
//! A file's content travels raw, at most 16 MiB a request. A write is read whole before the guest hears of it: a client
//! that breaks off, or whose token is revoked meanwhile, has written nothing. [`MAX_UPLOADS`] of them are held in memory
//! at once, [`SANDBOX_UPLOADS`] of one sandbox; the next one waits, unless it can be refused at once. A read holds one of
//! the agent's connections for as long as its client takes, so those are bounded the same way ([`SANDBOX_READS`]), and it
//! breaks off once its caller may no longer have it. Neither goes on for ever, whatever the client or the guest does
//! ([`GUEST_WRITE`], [`READ_DEADLINE`]).

use crate::api::{agent_timeout, bad, fits, parse, read_body, require_floor, whole, ApiErr, AppState};
use crate::auth::Principal;
use crate::guest::{
    ask, ask_err, ask_on, first, guest_err, open, query, refused, step, unexpected, Event, Live, Streams,
    Turn, Turns,
};
use crate::manager::Manager;
use crate::vsock::{self, AskErr};
use axum::body::{Body, Bytes};
use axum::extract::rejection::{BytesRejection, QueryRejection};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use sbx_proto::{
    FsEntry, FsListReq, FsMkdirReq, FsMoveReq, FsReadReq, FsRemoveReq, FsStatReq, FsWatchKind, FsWatchStart,
    FsWriteStart, Message, CHUNK, FS_MAX_WRITE_BYTES,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// The one route whose request body may be larger than 2 MiB.
pub(crate) const CONTENT_ROUTE: &str = "/v1/sandboxes/{id}/files/content";
pub(crate) const MAX_CONTENT: usize = FS_MAX_WRITE_BYTES as usize;
/// File writes held in memory at once: over the whole host, and of one sandbox.
pub(crate) const MAX_UPLOADS: usize = 16;
pub(crate) const SANDBOX_UPLOADS: usize = 4;
/// Reads of file contents at once, likewise.
pub(crate) const MAX_READS: usize = 128;
pub(crate) const SANDBOX_READS: usize = 16;
/// How long the guest may take for a whole write, once its bytes are here.
const GUEST_WRITE: Duration = Duration::from_secs(60);
/// How long a read may take altogether.
const READ_DEADLINE: Duration = Duration::from_secs(300);
/// How long the root token's content may take to arrive (a scoped token's has 30 s, as every body of its).
const ROOT_BODY_DEADLINE: Duration = Duration::from_secs(600);
/// A recursive remove may take this many times as long as another request.
const REMOVE_STEPS: u32 = 4;

type Q<T> = Result<Query<T>, QueryRejection>;
type Out = Result<Json<Value>, ApiErr>;
type B = Result<Bytes, BytesRejection>;

pub(crate) fn uploads() -> Turns {
    Turns::new("file writes", SANDBOX_UPLOADS, MAX_UPLOADS)
}

pub(crate) fn reads() -> Turns {
    Turns::new("file reads", SANDBOX_READS, MAX_READS)
}

/// The right to hold one file's content in memory: travels with the request until its handler is done.
#[derive(Clone)]
pub(crate) struct UploadSlot(#[allow(dead_code)] Arc<Turn>);

pub(crate) async fn upload_slot(mgr: &Manager, id: &str) -> Result<UploadSlot, ApiErr> {
    Ok(UploadSlot(Arc::new(mgr.uploads.take(id).await?)))
}

/// Refuses the write `req` for whatever is known to be wrong with it before its body is read: such a one takes no
/// [`UploadSlot`], and does not wait for one.
pub(crate) fn check_write(mgr: &Manager, id: &str, req: &Request) -> Result<(), ApiErr> {
    let q = query(Query::<WriteQ>::try_from_uri(req.uri()))?;
    mode(q.mode.as_deref())?;
    mgr.agent_uds(id)?;
    fits(req.body(), MAX_CONTENT)
}

/// Permission bits as the API takes them: octal digits (`644`, `0644`, `0o644`).
fn mode(s: Option<&str>) -> Result<Option<u32>, ApiErr> {
    s.map(|s| {
        let digits = s.strip_prefix("0o").unwrap_or(s);
        u32::from_str_radix(digits, 8)
            .ok()
            .filter(|m| *m <= 0o7777 && digits.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| bad("mode must be octal permission bits, like 644"))
    })
    .transpose()
}

fn entry(m: Message) -> Result<FsEntry, ApiErr> {
    match m {
        Message::FsStatOk(e) => Ok(e),
        m => Err(unexpected(&m)),
    }
}

fn root() -> String {
    ".".into()
}

#[derive(Deserialize)]
pub(crate) struct StatQ {
    path: String,
    #[serde(default)]
    follow_symlinks: bool,
}

pub(crate) async fn stat(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<StatQ>,
) -> Out {
    let q = query(q)?;
    let m = Message::FsStat(FsStatReq {
        path: q.path,
        follow_symlinks: q.follow_symlinks,
    });
    Ok(Json(json!(entry(ask(&s, who, &id, m, step(&s)).await?)?)))
}

#[derive(Deserialize)]
pub(crate) struct ListQ {
    #[serde(default = "root")]
    path: String,
    #[serde(default)]
    recursive: bool,
    max_depth: Option<u32>,
    limit: Option<u32>,
    cursor: Option<String>,
}

pub(crate) async fn list(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<ListQ>,
) -> Out {
    let q = query(q)?;
    let m = Message::FsList(FsListReq {
        path: q.path,
        recursive: q.recursive,
        max_depth: q.max_depth,
        limit: q.limit,
        cursor: q.cursor,
    });
    match ask(&s, who, &id, m, step(&s)).await? {
        Message::FsListOk(l) => Ok(Json(json!(l))),
        m => Err(unexpected(&m)),
    }
}

#[derive(Deserialize)]
pub(crate) struct ReadQ {
    path: String,
    offset: Option<u64>,
    limit: Option<u64>,
}

pub(crate) async fn read(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<ReadQ>,
) -> Result<Response, ApiErr> {
    let q = query(q)?;
    let within = step(&s);
    s.mgr.agent_uds(&id)?;
    let turn = s.mgr.reads.take(&id).await?;
    let (caller, mut conn) = open(&s, who, &id).await?;
    let m = Message::FsRead(FsReadReq {
        path: q.path,
        offset: q.offset,
        limit: q.limit,
    });
    let head = match first(&caller, &id, &mut conn, &m, within).await? {
        Message::FsReadHead(h) if h.length <= sbx_proto::FS_MAX_READ_BYTES => h,
        m => return Err(unexpected(&m)),
    };
    let patience = Duration::from_secs(s.mgr.cfg.client_send_timeout_s);
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let length = head.length;
    let to_client = tx.clone();
    let copy = async move {
        let mut left = length;
        loop {
            // Exactly as many bytes as the head said, or the response breaks off: never a short file that looks whole.
            let r = match vsock::hear(&mut conn, within).await {
                Ok(Message::FsChunk(b)) if b.len() as u64 <= left => {
                    left -= b.len() as u64;
                    Ok(Bytes::from(b))
                }
                Ok(Message::FsDone { .. }) if left == 0 => return,
                Ok(m) => Err(unexpected(&m)),
                Err(e) => Err(ask_err(e)),
            }
            .map_err(|e| std::io::Error::other(e.2));
            let end = r.is_err();
            if !crate::api::send_bounded(&to_client, r, patience).await || end {
                return;
            }
        }
    };
    tokio::spawn(async move {
        let why = tokio::select! {
            biased;
            _ = copy => return,
            e = refused(&caller, &id) => e.2,
            _ = tokio::time::sleep(READ_DEADLINE) => "the read took too long".into(),
        };
        // The guest's connection is closed by now, and the place free, however long the client takes to hear of it.
        drop(turn);
        crate::api::send_bounded(&tx, Err(std::io::Error::other(why)), patience).await;
    });
    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    h.insert("x-file-size", HeaderValue::from(head.size));
    h.insert("x-file-offset", HeaderValue::from(head.offset));
    h.insert(
        "x-file-truncated",
        HeaderValue::from_static(if head.truncated { "true" } else { "false" }),
    );
    h.insert("x-file-mtime-ms", HeaderValue::from(head.mtime_ms));
    Ok(resp)
}

#[derive(Deserialize)]
pub(crate) struct WriteQ {
    path: String,
    mode: Option<String>,
    #[serde(default)]
    parents: bool,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    exclusive: bool,
}

pub(crate) async fn write(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<WriteQ>,
    req: Request,
) -> Out {
    let q = query(q)?;
    let mode = mode(q.mode.as_deref())?;
    // A scoped token's body is here already, and holds its slot (`api::authorize`).
    let _slot = match req.extensions().get::<UploadSlot>().cloned() {
        Some(slot) => slot,
        None => {
            check_write(&s.mgr, &id, &req)?;
            upload_slot(&s.mgr, &id).await?
        }
    };
    let body = read_body(req.into_body(), MAX_CONTENT, ROOT_BODY_DEADLINE).await?;
    require_floor(&s.mgr).await?;
    match tokio::time::timeout(GUEST_WRITE, put(&s, who, &id, q, mode, body)).await {
        Ok(r) => r,
        Err(_) => Err(agent_timeout("the guest agent did not take the file in time")),
    }
}

/// The guest's part of [`write`].
async fn put(s: &AppState, who: Principal, id: &str, q: WriteQ, mode: Option<u32>, body: Bytes) -> Out {
    let within = step(s);
    let (_, mut conn) = open(s, who, id).await?;
    let start = Message::FsWriteStart(FsWriteStart {
        path: q.path,
        mode,
        parents: q.parents,
        append: q.append,
        exclusive: q.exclusive,
        expected_size: Some(body.len() as u64),
    });
    match ask_on(&mut conn, &start, within).await? {
        Message::FsWriteReady => {}
        m => return Err(unexpected(&m)),
    }
    let sent = async {
        for c in body.chunks(CHUNK) {
            vsock::tell(&mut conn, &Message::FsChunk(c.to_vec()), within).await?;
        }
        let bytes = body.len() as u64;
        vsock::tell(&mut conn, &Message::FsDone { bytes }, within).await
    }
    .await;
    // The guest may have refused halfway (a full disk): its word for it is better than the broken pipe.
    match (sent, vsock::hear(&mut conn, within).await) {
        (_, Err(AskErr::Guest { code, message })) => Err(guest_err(&code, &message)),
        (Err(e), _) | (_, Err(e)) => Err(ask_err(e)),
        (Ok(()), Ok(m)) => Ok(Json(json!(entry(m)?))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MkdirBody {
    path: String,
    #[serde(default)]
    parents: bool,
    #[serde(default)]
    mode: Option<String>,
}

pub(crate) async fn mkdir(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    body: B,
) -> Result<Response, ApiErr> {
    let b: MkdirBody = parse(&whole(body)?)?;
    let m = Message::FsMkdir(FsMkdirReq {
        path: b.path,
        parents: b.parents,
        mode: mode(b.mode.as_deref())?,
    });
    let e = entry(ask(&s, who, &id, m, step(&s)).await?)?;
    Ok((StatusCode::CREATED, Json(json!(e))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveBody {
    from: String,
    to: String,
    #[serde(default)]
    overwrite: bool,
}

pub(crate) async fn rename(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    body: B,
) -> Out {
    let b: MoveBody = parse(&whole(body)?)?;
    let m = Message::FsMove(FsMoveReq {
        from: b.from,
        to: b.to,
        overwrite: b.overwrite,
    });
    Ok(Json(json!(entry(ask(&s, who, &id, m, step(&s)).await?)?)))
}

#[derive(Deserialize)]
pub(crate) struct RemoveQ {
    path: String,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    force: bool,
}

pub(crate) async fn remove(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<RemoveQ>,
) -> Out {
    let q = query(q)?;
    let m = Message::FsRemove(FsRemoveReq {
        path: q.path,
        recursive: q.recursive,
        force: q.force,
    });
    let within = step(&s) * if q.recursive { REMOVE_STEPS } else { 1 };
    match ask(&s, who, &id, m, within).await? {
        Message::FsRemoved { path, removed } => Ok(Json(json!({"path": path, "removed": removed}))),
        m => Err(unexpected(&m)),
    }
}

#[derive(Deserialize)]
pub(crate) struct WatchQ {
    #[serde(default = "root")]
    path: String,
    #[serde(default)]
    recursive: bool,
    max_depth: Option<u32>,
}

pub(crate) async fn watch(
    State(s): State<AppState>,
    State(streams): State<Streams>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<WatchQ>,
) -> Result<Response, ApiErr> {
    let q = query(q)?;
    s.mgr.agent_uds(&id)?;
    let slot = streams.watches.take(&id)?;
    let (caller, mut conn) = open(&s, who, &id).await?;
    let m = Message::FsWatchStart(FsWatchStart {
        path: q.path,
        recursive: q.recursive,
        max_depth: q.max_depth,
        max_watches: None,
    });
    let ready = match first(&caller, &id, &mut conn, &m, step(&s)).await? {
        Message::FsWatchReady(r) => typed("ready", json!(r)),
        m => return Err(unexpected(&m)),
    };
    let live = Live {
        caller,
        id,
        conn,
        slot,
    };
    Ok(live.respond(ready, |m| match m {
        Message::FsWatchEvent(e) => Ok(match e.kind {
            FsWatchKind::RootRemoved => Event::Last(typed("root_removed", json!(e))),
            FsWatchKind::Overflow => Event::More(typed("overflow", json!(e))),
            _ => Event::More(typed("change", json!(e))),
        }),
        m => Err(unexpected(&m)),
    }))
}

/// The event `v` of a stream, named `ty`.
pub(crate) fn typed(ty: &str, mut v: Value) -> Value {
    v["type"] = json!(ty);
    v
}
