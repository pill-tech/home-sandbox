//! HTTP / WebSocket API (sandbox API v1, documented in `api/openapi.yaml`). Every route needs the Bearer token. Errors are
//! `{"error":{"code","message"}}`; capacity is `503 capacity_exhausted`, decided before any heavy work.
//!
//! Exec over WebSocket (`GET /v1/sandboxes/{id}/exec/ws`): the client's first message is a text JSON
//! `{"cmd":[...],"env":{},"cwd":null}`; then binary messages are stdin, text `{"type":"eof"}` closes stdin
//! and `{"type":"signal","signal":N}` signals the process group. The server sends binary messages whose
//! first byte is the stream (1 stdout, 2 stderr) and, last, text `{"type":"exit","code":N}`. The server pings
//! every `ws_ping_s`; a client silent for `ws_idle_s` (no message, no pong) is disconnected, which closes the
//! vsock connection and makes the guest kill the process group. Out-of-band control: every exec is started with a
//! fresh `exec_id` (`ex_<32 hex>`), announced to the client first, as text `{"type":"started","exec_id":"ex_..."}`
//! (a client that does not know it ignores it); a client's signal goes to the guest as `ExecSignal` on its own vsock connection,
//! in the order the client sent the signals (a guest agent without it, or one that cannot be reached, gets them in
//! band, as `Signal`, from then on). Between the host and the guest that path is never behind stdin, however much is
//! unread. The client's own WebSocket is still one ordered stream, though: its `signal`, `eof` and Close are read
//! only after the stdin it sent before them. The session takes stdin off the WebSocket into a byte-bounded queue
//! (`HOST_STDIN_QUEUE_BYTES`, 1 MiB) for its own vsock writer, so those control messages stay prompt while the unread
//! stdin in front of them fits in the guest (its queue, pipe and receive window: about 1.3 to 1.5 MiB) plus that
//! queue, about 2.5 MiB in all. Past that the session stops reading the WebSocket (backpressure, nothing dropped) and
//! a control message waits until the guest reads or exits; a client that goes away meanwhile is noticed when a ping
//! fails, and the exec is then `ExecKill`ed. The way around that limit is the out-of-band signal endpoint below.
//!
//! Out-of-band signals over HTTP (`POST /v1/sandboxes/{id}/exec/{exec_id}/signal`, body `{"signal": 1..=64}`): signals
//! the process group of a running WebSocket exec of that sandbox, named by the `exec_id` of its `started` frame, never
//! behind the WebSocket's unread stdin. `200 {"id","exec_id","signal","delivered":true}`; `400 bad_request` for a bad
//! body, signal or `exec_id`; `404 not_found` / `409 conflict` for an unknown or stopped sandbox; `404 exec_not_found`
//! for an exec that is not (or no longer) running in that sandbox (a daemon without this route answers the router's
//! `404 not_found` instead, so a client can tell the two apart); `501 unsupported` for a guest agent without
//! out-of-band control; `502 agent_unavailable` when the guest could not be reached (its message names a payload-free
//! kind only). Signals for one exec, over HTTP and over its WebSocket, reach the guest one at a time.
//! Waiting for room in the queue is not idle time. When a session ends before the guest's exit (client gone, idle, a
//! failed send), the process group is also killed with `ExecKill` right after the Close frame: on Firecracker vsock
//! the guest may never see the hangup behind a full receive window. Every session ends with a Close frame: `1000` after
//! the exit, `1008` for a bad first message, `1011` otherwise, its reason naming the branch of `ws_session` that ended
//! it with the time and output frames sent (`up_idle_timeout elapsed_ms=90004 frames=3`); every end but the guest's
//! exit is also one journal line (`exec_ws ended: branch=...`), never with the command, its env or its output. Where
//! the failed read or write kept its error (`exec_start_write_failed`, `up_client_err`, `up_vsock_write_err`), that
//! line (never the Close reason) adds a payload-free `kind=`: `io:<ErrorKind>`, the error's variant (`closed`,
//! `ws:Protocol`, ...) or `timeout`. The other failure branches have none: `agent_unavailable` and
//! `frame_reader_err` already sent the client the error's text, and `ws_send_*` knows only that the send failed or
//! timed out.
//!
//! Interactive PTY over the WebSocket (OSS Phase 2): a first message with `"pty": true` (and optionally `"cols"` and
//! `"rows"`, the terminal's initial size; the guest defaults to 80 x 24 and clamps to `1..=1000`) runs the command on a
//! pseudo-terminal in the guest. All its output comes as stdout (stream 1), and `{"type":"eof"}` leaves the terminal
//! open. The client resizes it with text `{"type":"resize","cols":1..=1000,"rows":1..=1000}` (anything else, and any
//! resize in a session without `pty`, is ignored); a burst of resizes collapses to the latest size. Each goes out of
//! band (`ExecResize` on its own vsock connection, never behind stdin). Its fallback differs from the signals' on
//! purpose (spec §2.6B.3 says "matching `exec_signal`"): a guest agent that predates tag 24 also predates tag 23 and
//! `pty`, and an in-band `Resize` would end its exec's stream (it cannot decode the frame), so `Unsupported` stops the
//! session's resizes altogether (its command runs on pipes, with no terminal to resize). `not_found` within
//! `EXEC_START_WINDOW` of the start (a new agent that has not read the `ExecStart` yet) switches the session to in-band
//! `Resize` frames (through the stdin queue, in order) for good; a refusal (`agent:<code>`) drops that one resize; a
//! request that failed (connect, timeout) goes in band only once this agent has answered a resize before (it is known
//! to read tag 23), else it is dropped. A session without `"pty"` sends the guest exactly what it did before.
//!
//! NDJSON exec reads the agent's output from the first moment and writes stdin from its own task, so a child
//! that prints before it reads cannot deadlock it (P2-5); `timeout_s` covers the whole exec, and a guest that
//! ignores the SIGKILL is cut off `kill_grace_s` later (M7). The timeout's SIGKILL goes out of band (`ExecSignal`, so
//! unread stdin cannot hold it back; in band for a guest agent without it), and once the response has ended an exec
//! that timed out or lost its client is `ExecKill`ed (killed and reaped, its whole process group).
//!
//! `sync` spools at most min(VM disk, `SBX_SYNC_MAX_BYTES`) (`413`), re-checks the pool floor while it spools
//! (`507`), times out idle (`504`) and total, and runs at most `SBX_MAX_CONCURRENT_SYNCS` at once (P1-1).
//!
//! Every frame streamed to a client (NDJSON exec, WebSocket exec, sync) is sent within `SBX_CLIENT_SEND_TIMEOUT_S`,
//! and a client that hangs up is noticed at once (`tx.closed()`), not at the next output (#36 m7): either way the
//! vsock connection closes and the guest kills the process group.
//!
//! Phase 3: `GET /v1/bases` (installed EROFS bases with their SHA-256), `GET /v1/warm-bases?cursor=&limit=`,
//! `POST /v1/warm-bases {"name","sandbox_id","replace"?}` (`201`; `409` on a built-in base name, an existing warm
//! base, a warm base being restored (with `replace`), or a sandbox whose EROFS base was replaced or removed since
//! it booted; `507` when one snapshot is larger than the whole snapshot budget), `DELETE /v1/warm-bases/{name}`
//! (idempotent `200`; `409` while it is being restored), and `POST /v1/sandboxes` accepting a warm base name as
//! `image`.
//!
//! Saving a *running* sandbox first runs pre-snapshot hygiene inside it (m9): `/tmp/*` and `/var/tmp/*` are
//! emptied, stopped containers and the Docker build cache are pruned, logs and apt archives are cleared, and the
//! upper is trimmed and frozen for the instant of the reflink. The sandbox keeps running, but anything a task kept
//! in those places is gone: save at a clean checkpoint (between tasks), not in the middle of one.
//!
//! Phase 4 (v1.1): `POST /v1/sandboxes` also takes `ttl_s` (`60..=86400`), `inbound` (`home-only` | `open` | `closed`)
//! and `isolated`; `POST /v1/sandboxes/{id}/resume` (`200` running/starting, `202` accepted, `409 sandbox_stopping` /
//! `snapshot_expired` (also a `failed` row, with its error: #431 PE-1), `404`, `503 capacity_exhausted` /
//! `provider_paused`);
//! `POST /v1/sandboxes/{id}/endpoints {"port", "public"}` (`200 {"url","port","public","private"}`, `403
//! inbound_closed`, `409 not_running`, `503 endpoint_unconfigured`). While the pause sentinel exists, `create` and
//! `resume` are `503 provider_paused` and `/v1/health` says `"paused": true, "ok": false`.
//!
//! OSS Phase 2 (all additive): `POST /v1/sandboxes` takes `thread` as optional, `name` (unique among non-destroyed
//! sandboxes, `409 name_conflict`), `labels` and `persistent` (`507 persistent_quota_exceeded` over the persistent
//! ceiling, with `used_bytes` / `cap_bytes` in the error object). Every `/v1/sandboxes/{id}...` route takes a sandbox
//! name in place of its id (resolved before routing, for authenticated requests only; an unknown name is `404
//! not_found`; the name `count` is reserved). `PATCH /v1/sandboxes/{id}` changes `persistent`, `name`, `labels` and
//! `ttl_s`; `DELETE` of a persistent sandbox needs `?force=true` (`409 persistent_sandbox`); `resume` of one whose upper
//! needs it runs `e2fsck` first (`409 upper_corrupt`). `GET /v1/sandboxes` filters by `state`, `persistent`, `base`,
//! `name` and `label=key=value` (repeatable); `GET /v1/sandboxes/count` adds `stopped`, `persistent`, `ephemeral`,
//! `max_vms` and `resume_max_vms`; `POST /exec` with `Accept: text/event-stream` streams the same frames as SSE
//! (`event: <type>` / `data: <json>`); `/v1/health` adds `persistent_vms`, `persistent_used_bytes`,
//! `persistent_cap_bytes`, `fs_type` and `version`.
//!
//! OSS Phase 2 base store, export and rebase ([`crate::bases`]): `GET /v1/bases` adds `pinned_by` to every base and a
//! top-level `pinned_store` (`[{"sha256","size_bytes","aliases","pinned_by"}]`); `DELETE /v1/bases/gc` removes the
//! `.store` entries nothing references (`{"removed","freed_bytes","kept"}`). `POST /v1/sandboxes/{id}/export`
//! (`{"path"?, "format"?: "tar.zst"}`, an empty body is fine) streams a `tar.zst` of `/workspace` of a running or
//! stopped sandbox (`400 invalid_input` for another format or a bad path, `409 not_exportable` for any other state,
//! `409 upper_corrupt`, `413 sync_too_large`, `503 capacity_exhausted` (the sync slots), `507`).
//! `POST /v1/sandboxes/{id}/rebase` (`{"target_base", "mode"?: "workspace_only" | "in_place"}`) moves a stopped
//! persistent sandbox onto another base (`409 not_persistent` / `must_be_stopped` / `upper_corrupt`, `404
//! base_not_found`) and answers the sandbox with `rebased`, `mode`, `previous_base`, `previous_base_sha256`.

use crate::admission::Probe;
use crate::auth::Token;
use crate::db::{now, Row};
use crate::manager::{CreateReq, Fail, Manager, PatchReq};
use crate::vsock;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRef, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use sbx_proto::asyncio::{read_msg, write_msg};
use sbx_proto::{chunked, ExecStart, Message, ProtoError, CHUNK};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;

#[derive(Clone)]
pub struct AppState {
    pub mgr: Arc<Manager>,
    pub token: Token,
}

/// One running WebSocket exec, for the out-of-band signal endpoint: the guest agent's socket, when its `ExecStart` went
/// out, and the lock every out-of-band signal to it takes (the endpoint's and its session's own), so they reach the
/// guest one at a time, in the order they took it.
#[derive(Clone)]
pub(crate) struct ExecEntry {
    pub(crate) uds: PathBuf,
    pub(crate) started: Instant,
    pub(crate) sig_lock: Arc<tokio::sync::Mutex<()>>,
}

/// The running WebSocket execs, by `(sandbox id, exec id)`. Private to the router: each session registers its exec
/// once its `ExecStart` went out and an [`ExecGuard`] takes it off again however the session ends.
#[derive(Clone, Default)]
pub(crate) struct ActiveExecs(Arc<std::sync::Mutex<HashMap<(String, String), ExecEntry>>>);

impl ActiveExecs {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), ExecEntry>> {
        // A panic while the map was held leaves it whole (every update is one insert or remove).
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Registers `exec_id` of sandbox `id` until the returned guard drops.
    pub(crate) fn register(&self, id: &str, exec_id: &str, entry: ExecEntry) -> ExecGuard {
        let key = (id.to_string(), exec_id.to_string());
        self.map().insert(key.clone(), entry);
        ExecGuard {
            execs: self.clone(),
            key,
        }
    }

    /// A copy of the entry (the map's lock is released before anything waits).
    pub(crate) fn get(&self, id: &str, exec_id: &str) -> Option<ExecEntry> {
        self.map().get(&(id.to_string(), exec_id.to_string())).cloned()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map().len()
    }
}

/// Takes its exec off [`ActiveExecs`] when dropped: a normal end, an error, the session's task aborted or panicking.
pub(crate) struct ExecGuard {
    execs: ActiveExecs,
    key: (String, String),
}

impl Drop for ExecGuard {
    fn drop(&mut self) {
        self.execs.map().remove(&self.key);
    }
}

/// The router's own state: the public [`AppState`] and what only the API itself keeps.
#[derive(Clone)]
struct ApiState {
    app: AppState,
    execs: ActiveExecs,
}

impl FromRef<ApiState> for AppState {
    fn from_ref(s: &ApiState) -> AppState {
        s.app.clone()
    }
}

impl FromRef<ApiState> for ActiveExecs {
    fn from_ref(s: &ApiState) -> ActiveExecs {
        s.execs.clone()
    }
}

pub struct ApiErr(StatusCode, &'static str, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error": {"code": self.1, "message": self.2}})),
        )
            .into_response()
    }
}

impl From<Fail> for ApiErr {
    fn from(f: Fail) -> Self {
        match f {
            Fail::BadRequest(m) => ApiErr(StatusCode::BAD_REQUEST, "bad_request", m),
            Fail::NotFound(m) => ApiErr(StatusCode::NOT_FOUND, "not_found", m),
            Fail::Conflict(m) => ApiErr(StatusCode::CONFLICT, "conflict", m),
            Fail::Capacity(m) => ApiErr(StatusCode::SERVICE_UNAVAILABLE, "capacity_exhausted", m),
            Fail::Storage(m) => ApiErr(StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage", m),
            Fail::Agent(m) => ApiErr(StatusCode::BAD_GATEWAY, "agent_unavailable", m),
            Fail::Internal(m) => ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "internal", m),
            Fail::Coded(s, c, m) => ApiErr(
                StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                c,
                m,
            ),
            Fail::Detailed(s, c, m, _) => ApiErr(
                StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                c,
                m,
            ),
            Fail::Quota { message, .. } => ApiErr(
                StatusCode::INSUFFICIENT_STORAGE,
                crate::manager::ERR_PERSISTENT_QUOTA_EXCEEDED,
                message,
            ),
        }
    }
}

/// OSS Phase 2: the error of a handler that may fail with details beyond `code` / `message` (a
/// [`Fail::Quota`]'s `used_bytes` and `cap_bytes`, inside the `error` object); every other error is an [`ApiErr`].
pub enum ApiFail {
    Fail(Fail),
    Api(ApiErr),
}

impl From<Fail> for ApiFail {
    fn from(f: Fail) -> Self {
        ApiFail::Fail(f)
    }
}

impl From<ApiErr> for ApiFail {
    fn from(e: ApiErr) -> Self {
        ApiFail::Api(e)
    }
}

impl IntoResponse for ApiFail {
    fn into_response(self) -> Response {
        match self {
            ApiFail::Fail(Fail::Quota {
                used_bytes,
                cap_bytes,
                message,
            }) => (
                StatusCode::INSUFFICIENT_STORAGE,
                Json(json!({"error": {
                    "code": crate::manager::ERR_PERSISTENT_QUOTA_EXCEEDED,
                    "message": message,
                    "used_bytes": used_bytes,
                    "cap_bytes": cap_bytes,
                }})),
            )
                .into_response(),
            ApiFail::Fail(f) => fail_response(f),
            ApiFail::Api(e) => e.into_response(),
        }
    }
}

/// A [`Fail`] as a response, with a [`Fail::Detailed`]'s extra fields inside the error object
/// (`{"error": {"code", "message", ...extra}}`); every other `Fail` exactly as [`ApiErr`] renders it.
fn fail_response(f: Fail) -> Response {
    match f {
        Fail::Detailed(s, c, m, mut extra) => {
            extra.insert("code".into(), json!(c));
            extra.insert("message".into(), json!(m));
            (
                StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(json!({ "error": extra })),
            )
                .into_response()
        }
        f => ApiErr::from(f).into_response(),
    }
}

fn bad(m: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::BAD_REQUEST, "bad_request", m.into())
}

fn agent_err(m: impl std::fmt::Display) -> ApiErr {
    ApiErr(StatusCode::BAD_GATEWAY, "agent_unavailable", m.to_string())
}

fn agent_timeout(m: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::GATEWAY_TIMEOUT, "agent_timeout", m.into())
}

fn no_space(m: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage", m.into())
}

/// `statvfs` of the pool off the async workers, bounded; any failure reads as "below the floor".
async fn pool_free_pct(mgr: &Manager) -> Result<f64, String> {
    let (probe, root) = (mgr.probe.clone(), mgr.cfg.pool_root.clone());
    match tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || probe.disk_free_pct(&root)),
    )
    .await
    {
        Ok(Ok(Ok(p))) => Ok(p),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        _ => Err("pool statvfs timed out".into()),
    }
}

async fn require_floor(mgr: &Manager) -> Result<(), ApiErr> {
    let floor = mgr.cfg.disk_floor_pct;
    match pool_free_pct(mgr).await {
        Ok(p) if p >= floor && mgr.pool_ok() => Ok(()),
        Ok(p) => Err(no_space(format!(
            "{} has {p:.1}% free, below the {floor}% floor",
            mgr.cfg.pool_root.display()
        ))),
        Err(e) => Err(no_space(format!("cannot check the pool floor: {e}"))),
    }
}

/// Hand one frame to a streaming response, giving up (client gone or not reading) after `t`.
pub async fn send_bounded<T>(tx: &mpsc::Sender<T>, v: T, t: Duration) -> bool {
    matches!(tokio::time::timeout(t, tx.send(v)).await, Ok(Ok(())))
}

async fn ws_send(tx: &mut futures_util::stream::SplitSink<WebSocket, WsMsg>, m: WsMsg, t: Duration) -> bool {
    matches!(tokio::time::timeout(t, tx.send(m)).await, Ok(Ok(())))
}

fn parse<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, ApiErr> {
    let b: &[u8] = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(b).map_err(|e| bad(format!("invalid JSON body: {e}")))
}

/// OSS Phase 2: every `(METHOD, path)` the API serves, in axum's path syntax (which is also OpenAPI's): the canonical
/// route table `api/openapi.yaml` documents. `tests_openapi` proves it both ways: against [`router`] (each entry is
/// served, every other method of its path is `405`, and the `.route(...)` calls below name exactly these) and against
/// the YAML's `paths` (no undocumented route, no ghost route).
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1/health"),
    ("GET", "/v1/sandboxes"),
    ("POST", "/v1/sandboxes"),
    ("GET", "/v1/sandboxes/count"),
    ("GET", "/v1/sandboxes/{id}"),
    ("DELETE", "/v1/sandboxes/{id}"),
    ("PATCH", "/v1/sandboxes/{id}"),
    ("POST", "/v1/sandboxes/{id}/exec"),
    ("GET", "/v1/sandboxes/{id}/exec/ws"),
    ("POST", "/v1/sandboxes/{id}/exec/{exec_id}/signal"),
    ("POST", "/v1/sandboxes/{id}/sync"),
    ("POST", "/v1/sandboxes/{id}/export"),
    ("POST", "/v1/sandboxes/{id}/rebase"),
    ("POST", "/v1/sandboxes/{id}/stop"),
    ("POST", "/v1/sandboxes/{id}/kill"),
    ("POST", "/v1/sandboxes/{id}/resume"),
    ("POST", "/v1/sandboxes/{id}/endpoints"),
    ("GET", "/v1/bases"),
    ("DELETE", "/v1/bases/gc"),
    ("GET", "/v1/warm-bases"),
    ("POST", "/v1/warm-bases"),
    ("DELETE", "/v1/warm-bases/{name}"),
];

pub fn router(state: AppState) -> Router {
    router_with(state, ActiveExecs::default())
}

/// [`router`] with the registry of running execs given (tests look into it).
pub(crate) fn router_with(state: AppState, execs: ActiveExecs) -> Router {
    // OSS Phase 2: a sandbox name in place of its id is resolved before the routes match (a `Router::layer` runs
    // after), by an outer router whose only service is the API itself: every `/v1/sandboxes/{id}...` route, present
    // or added later, takes a name.
    let inner = Router::new()
        .route("/v1/health", get(health))
        .route("/v1/sandboxes", get(list).post(create))
        .route("/v1/sandboxes/count", get(count))
        .route("/v1/sandboxes/{id}", get(show).delete(destroy).patch(update))
        .route("/v1/sandboxes/{id}/exec", post(exec))
        .route("/v1/sandboxes/{id}/exec/ws", get(exec_ws))
        .route("/v1/sandboxes/{id}/exec/{exec_id}/signal", post(exec_signal))
        .route("/v1/sandboxes/{id}/sync", post(sync))
        .route("/v1/sandboxes/{id}/stop", post(stop))
        .route("/v1/sandboxes/{id}/kill", post(kill))
        .route("/v1/sandboxes/{id}/resume", post(resume))
        .route("/v1/sandboxes/{id}/endpoints", post(endpoints))
        .route("/v1/bases", get(bases))
        .route("/v1/bases/gc", axum::routing::delete(bases_gc))
        .route("/v1/sandboxes/{id}/export", post(export))
        .route("/v1/sandboxes/{id}/rebase", post(rebase))
        .route("/v1/warm-bases", get(warm_list).post(warm_save))
        .route("/v1/warm-bases/{name}", axum::routing::delete(warm_delete))
        .fallback(|| async { ApiErr(StatusCode::NOT_FOUND, "not_found", "no such route".into()) })
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .with_state(ApiState {
            app: state.clone(),
            execs,
        });
    Router::new()
        .fallback_service(inner)
        .layer(middleware::from_fn_with_state(state, resolve_name))
}

/// OSS Phase 2: rewrite `/v1/sandboxes/<name>[/...]` to `/v1/sandboxes/<id>[/...]` when `<name>` is a valid sandbox
/// name (never an id, never `count`) and the request carries the right token (an unauthenticated caller can never
/// probe which names exist: it is passed on as it is and refused by [`auth`]). A name no non-destroyed sandbox has
/// is `404 not_found`. Anything else passes through untouched.
async fn resolve_name(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let rewritten = {
        let path = req.uri().path();
        let Some(rest) = path.strip_prefix("/v1/sandboxes/") else {
            return next.run(req).await;
        };
        let (seg, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if crate::storage::valid_id(seg) || !crate::storage::valid_sandbox_name(seg) {
            return next.run(req).await;
        }
        let authed = s.token.check(
            req.headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
        );
        if !authed {
            return next.run(req).await;
        }
        let id = match s.mgr.resolve_id(seg) {
            Ok(id) => id,
            Err(f) => return ApiErr::from(f).into_response(),
        };
        let mut pq = format!("/v1/sandboxes/{id}{tail}");
        if let Some(q) = req.uri().query() {
            pq.push('?');
            pq.push_str(q);
        }
        pq
    };
    let mut parts = req.uri().clone().into_parts();
    match axum::http::uri::PathAndQuery::try_from(rewritten) {
        Ok(pq) => parts.path_and_query = Some(pq),
        Err(e) => return ApiErr(StatusCode::BAD_REQUEST, "bad_request", e.to_string()).into_response(),
    }
    match axum::http::Uri::from_parts(parts) {
        Ok(u) => *req.uri_mut() = u,
        Err(e) => return ApiErr(StatusCode::BAD_REQUEST, "bad_request", e.to_string()).into_response(),
    }
    next.run(req).await
}

async fn auth(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let h = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if s.token.check(h) {
        next.run(req).await
    } else {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or wrong bearer token".into(),
        )
        .into_response()
    }
}

fn sandbox_json(r: &Row) -> Value {
    let since = r.started_at.unwrap_or(r.created_at);
    let up = if matches!(r.state.as_str(), "starting" | "running" | "stopping") {
        (now() - since).max(0)
    } else {
        0
    };
    let gb = f64::from(r.mem_mib) / 1024.0;
    // Plugin v1 lists both `ram_gb` and `mem_gb`; both are the VM's RAM allocation. `disk_gb` is the cap. `cpu` is kept
    // for Phase 2/3 clients; `vcpu` is the plugin's name for the same allocation.
    json!({
        "id": r.id, "state": r.state, "thread": r.thread, "project": r.project, "image": r.image,
        "up_s": up, "cpu": r.vcpu, "vcpu": r.vcpu, "ram_gb": gb, "mem_gb": gb, "disk_gb": r.disk_gib, "error": r.error,
        "ttl_s": r.ttl_s, "inbound": r.inbound, "isolated": r.isolated,
        // OSS Phase 2 (additive).
        "persistent": r.persistent, "needs_fsck": r.needs_fsck, "name": r.name, "labels": r.labels,
        "base": r.base_image(),
    })
}

async fn health(State(s): State<AppState>) -> Result<Json<Value>, ApiErr> {
    let m = &s.mgr;
    // Phase 5e: the uppers' allocations are read before (outside) the DB lock, as admission reads them.
    let allocated = m.upper_allocations()?;
    let (hs, acct, (persistent_vms, persistent_used)) = {
        let db = m.db();
        (
            db.host_state().map_err(Fail::Internal)?,
            m.disk_accounting_now(&db, &allocated).map_err(Fail::Internal)?,
            m.persistent_usage(&db, &allocated)?,
        )
    };
    let disk = Probe::disk_free_pct(m.probe.as_ref(), &m.cfg.pool_root).ok();
    let mem = Probe::mem_available_mib(m.probe.as_ref()).ok();
    let paused = m.paused();
    let ok = disk.is_some_and(|d| d >= m.cfg.disk_floor_pct)
        && mem.is_some()
        && hs.active_vms < m.cfg.max_vms
        && m.pool_ok()
        && !paused;
    let (ep_private, ep_public) = m.endpoints.counts();
    let total = Probe::disk(m.probe.as_ref(), &m.cfg.pool_root)
        .map(|d| d.total_bytes)
        .unwrap_or(0);
    // Tier 2 exactly as admission counts it (Phase 5e): live caps + dormant allocations + bases + the OCI reserve.
    let active_committed = acct
        .uppers_bytes()
        .saturating_add(crate::storage::bases_bytes(&m.cfg))
        .saturating_add(m.cfg.oci_cache_reserve_gib.saturating_mul(crate::config::GIB));
    let (resume_max_vms, resume_ram, resume_vcpu) = crate::admission::AdmitMode::Resume.ceilings(&m.cfg);
    let bc = &m.balloon.counters;
    use std::sync::atomic::Ordering::SeqCst;
    let mut health = json!({
        "ok": ok,
        "paused": paused,
        "pool_ok": m.pool_ok(),
        "endpoints_enabled": m.endpoints.enabled(),
        "endpoints_private": ep_private,
        "endpoints_public": ep_public,
        "vcpu_allocated": hs.allocated_vcpu,
        "vcpu_budget": m.cfg.vcpu_budget,
        "active_vms": hs.active_vms,
        "max_vms": m.cfg.max_vms,
        // Phase 5e: the resume burst reserve. `max_vms` / `ok` stay the create ceiling; a resume is admitted up to
        // `resume_max_vms` VMs, `resume_vcpu_budget` vCPUs and `resume_ram_budget_mib` of nominal RAM.
        "resume_reserve_vms": m.cfg.resume_reserve_vms,
        "resume_max_vms": resume_max_vms,
        "resume_vcpu_budget": resume_vcpu,
        "resume_ram_budget_mib": resume_ram,
        "ram_allocated_mib": hs.allocated_mib,
        "ram_budget_mib": m.cfg.ram_budget_mib,
        "mem_available_mib": mem,
        // Phase 5: the live RAM guard's inputs. `mem_admittable_mib` is MemAvailable - HOST_RESERVE_MIB - what the VMs
        // still starting are charged; one more VM of `m` MiB is admitted (RAM-wise) when m + vmm_overhead_mib fits.
        "host_reserve_mib": m.cfg.host_reserve_mib,
        "vmm_overhead_mib": m.cfg.vmm_overhead_mib,
        "ram_starting_mib": hs.starting_mib,
        "starting_vms": hs.starting_vms,
        "mem_admittable_mib": mem.map(|a| crate::admission::mem_admittable_mib(&m.cfg, a, &hs)),
        "balloon_free_page_reporting": m.cfg.balloon_free_page_reporting,
        // Phase 5f: the page-cache reclaim controller (additive; `ok` never depends on it).
        "balloon_reclaim_enabled": m.balloon.enabled(),
        "balloon_reclaim_active": bc.active.load(SeqCst),
        "balloon_reclaim_pulses_total": bc.pulses_total.load(SeqCst),
        "balloon_reclaim_reclaimed_mib_total": bc.reclaimed_mib_total.load(SeqCst),
        "balloon_reclaim_errors_total": bc.errors_total.load(SeqCst),
        // Unix seconds of the controller's last tick; null until it first ticks (or when it is off).
        "balloon_reclaim_last_tick_at": Some(bc.last_tick_at.load(SeqCst)).filter(|t| *t > 0),
        "disk_free_pct": disk.map(|d| (d * 10.0).round() / 10.0),
        "disk_floor_pct": m.cfg.disk_floor_pct,
        "snapshots_bytes": m.store.used_bytes(),
        "snapshots_budget_bytes": crate::admission::snap_budget_bytes(&m.cfg, total),
        "snap_budget_pct": m.cfg.snap_budget_pct,
        "warm_base_count": m.store.count().map_err(|e| Fail::Internal(e.to_string()))?,
        "active_committed_bytes": active_committed,
        // Phase 5e: its uppers split: live caps, and what the dormant (stopped, and kept failed) uppers allocate.
        "stopped_vms": acct.stopped_vms,
        "active_caps_bytes": acct.active_caps_bytes,
        "stopped_allocated_bytes": acct.stopped_allocated_bytes,
        "active_budget_bytes": crate::admission::active_budget_bytes(&m.cfg, total),
        "active_budget_pct": m.cfg.active_budget_pct,
    });
    // Phase 5g: proactive tier-2 eviction (percent of `active_budget_bytes`; 0 / 0: off) and the serialized unlink
    // worker of evicted uppers (additive; `ok` never depends on them). Added after the literal above, which is at
    // `json!`'s recursion limit.
    if let Some(o) = health.as_object_mut() {
        o.insert("tier2_evict_high_pct".into(), json!(m.cfg.tier2_evict_high_pct));
        o.insert("tier2_evict_low_pct".into(), json!(m.cfg.tier2_evict_low_pct));
        o.insert("trash_pending".into(), json!(m.trash_pending()));
        o.insert("trash_unlinked_total".into(), json!(m.trash_unlinked_total()));
        o.insert(
            "proactive_evictions_total".into(),
            json!(m.proactive_evictions_total()),
        );
        // OSS Phase 2: persistent sandboxes (count, what their uppers allocate now, the ceiling), the pool's file
        // system and the daemon's version.
        o.insert("persistent_vms".into(), json!(persistent_vms));
        o.insert("persistent_used_bytes".into(), json!(persistent_used));
        o.insert(
            "persistent_cap_bytes".into(),
            json!(crate::admission::persistent_cap_bytes(&m.cfg, total)),
        );
        // `e2fsck` runs on stopped uppers before a resume, rebase or export: all, those that repaired something, and
        // those that could not.
        o.insert("fsck_runs_total".into(), json!(m.fsck.runs_total.load(SeqCst)));
        o.insert(
            "fsck_repairs_total".into(),
            json!(m.fsck.repairs_total.load(SeqCst)),
        );
        o.insert(
            "fsck_failures_total".into(),
            json!(m.fsck.failures_total.load(SeqCst)),
        );
        o.insert("fs_type".into(), json!(crate::storage::pool_fs_type_str(&m.cfg)));
        o.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
    }
    Ok(Json(health))
}

async fn bases(State(s): State<AppState>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(s.mgr.bases_json().await?))
}

async fn warm_list(State(s): State<AppState>, Query(q): Query<ListQ>) -> Result<Json<Value>, ApiErr> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = s
        .mgr
        .store
        .list(q.cursor.as_deref(), limit + 1)
        .map_err(|e| Fail::Internal(e.to_string()))?;
    let more = rows.len() > limit as usize;
    let gib = |b: u64| (b as f64 / crate::config::GIB as f64 * 100.0).round() / 100.0;
    // Plugin v1 `warm list`: name, gb (what the warm base costs in the cold store), saved_at; the rest is extra.
    let page: Vec<Value> = rows
        .iter()
        .take(limit as usize)
        .map(|w| {
            json!({
                "name": w.name, "base_image": w.base_image, "gb": gib(w.compressed_bytes),
                "logical_bytes": w.logical_bytes, "allocated_bytes": w.allocated_bytes,
                "compressed_bytes": w.compressed_bytes, "saved_at": w.saved_at, "last_used_at": w.last_used_at,
            })
        })
        .collect();
    let next = if more {
        rows.get(limit as usize - 1).map(|w| w.name.clone())
    } else {
        None
    };
    Ok(Json(json!({"bases": page, "next": next})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WarmSaveBody {
    name: String,
    sandbox_id: String,
    #[serde(default)]
    replace: bool,
    /// OSS Phase 2: accept a long guest freeze when a running sandbox's big upper cannot be reflinked.
    #[serde(default)]
    allow_slow_freeze: bool,
}

async fn warm_save(State(s): State<AppState>, body: Bytes) -> Result<Response, ApiErr> {
    let b: WarmSaveBody = parse(&body)?;
    // OSS Phase 2: `sandbox_id` may be a sandbox name too (anything else is checked by the save as before).
    let sandbox_id = if crate::storage::valid_sandbox_name(&b.sandbox_id) {
        s.mgr.resolve_id(&b.sandbox_id)?
    } else {
        b.sandbox_id
    };
    let res = s
        .mgr
        .save_warm(crate::manager::SaveReq {
            name: b.name,
            sandbox_id,
            replace: b.replace,
            allow_slow_freeze: b.allow_slow_freeze,
        })
        .await;
    Ok(match res {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        // `409 snapshot_requires_stop` carries `allocated_bytes` / `limit_bytes`.
        Err(f) => fail_response(f),
    })
}

async fn warm_delete(State(s): State<AppState>, Path(name): Path<String>) -> Result<Json<Value>, ApiErr> {
    let existed = s.mgr.delete_warm(&name).await?;
    Ok(Json(
        json!({"name": name, "state": "deleted", "existed": existed}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    image: String,
    /// OSS Phase 2: optional (empty).
    #[serde(default)]
    thread: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    vcpu: Option<u32>,
    #[serde(default)]
    mem_mib: Option<u32>,
    #[serde(default)]
    disk_gib: Option<u32>,
    #[serde(default)]
    ttl_s: Option<u64>,
    #[serde(default)]
    inbound: Option<String>,
    #[serde(default)]
    isolated: Option<bool>,
    /// `create --from`: `image` must be a warm base (#77 #15).
    #[serde(default)]
    warm_only: bool,
    /// With `isolated` only: home-relative paths the isolation pass also scrubs (`storage::valid_isolate_rel_path`, at
    /// most 32; `400 invalid_input` otherwise).
    #[serde(default)]
    isolate_scrub_extra: Vec<String>,
    /// With `isolated` only: paths strictly inside an `isolate_scrub_extra` entry its scrub keeps (real dirs only).
    #[serde(default)]
    isolate_preserve: Vec<String>,
    /// OSS Phase 2.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    persistent: bool,
}

async fn create(State(s): State<AppState>, body: Bytes) -> Result<Response, ApiFail> {
    // The pause sentinel answers before anything is parsed or counted.
    if s.mgr.paused() {
        return Err(Fail::Coded(
            503,
            "provider_paused",
            "home-sandboxd is paused by operator".into(),
        )
        .into());
    }
    let b: CreateBody = parse(&body)?;
    let row = s
        .mgr
        .create(CreateReq {
            image: b.image,
            thread: b.thread,
            project: b.project,
            vcpu: b.vcpu,
            mem_mib: b.mem_mib,
            disk_gib: b.disk_gib,
            ttl_s: b.ttl_s,
            inbound: b.inbound,
            isolated: b.isolated.unwrap_or(false),
            warm_only: b.warm_only,
            isolate_scrub_extra: b.isolate_scrub_extra,
            isolate_preserve: b.isolate_preserve,
            name: b.name,
            labels: b.labels,
            persistent: b.persistent,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": row.id, "state": row.state, "name": row.name, "persistent": row.persistent})),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ListQ {
    cursor: Option<String>,
    limit: Option<u32>,
}

/// OSS Phase 2: `GET /v1/sandboxes`'s query: `cursor`, `limit` and the filters `state`, `persistent`, `base`, `name`
/// and `label=key=value` (repeatable; every one must match). Unknown keys are ignored, as before.
fn list_query(pairs: &[(String, String)]) -> Result<(ListQ, crate::db::ListFilter), ApiErr> {
    let invalid = |m: String| ApiErr(StatusCode::BAD_REQUEST, crate::manager::ERR_INVALID_INPUT, m);
    let mut q = ListQ {
        cursor: None,
        limit: None,
    };
    let mut f = crate::db::ListFilter::default();
    for (k, v) in pairs {
        match k.as_str() {
            "cursor" => q.cursor = Some(v.clone()),
            "limit" => {
                q.limit = Some(
                    v.parse()
                        .map_err(|_| bad(format!("limit must be a number, not {v:?}")))?,
                )
            }
            "state" => {
                if !["starting", "running", "stopping", "stopped", "failed"].contains(&v.as_str()) {
                    return Err(invalid(format!(
                        "state must be starting, running, stopping, stopped or failed, not {v:?}"
                    )));
                }
                f.state = Some(v.clone());
            }
            "persistent" => {
                f.persistent = Some(match v.as_str() {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(invalid(format!("persistent must be true or false, not {v:?}"))),
                })
            }
            "base" => f.base = Some(v.clone()),
            "name" => f.name = Some(v.clone()),
            "label" => {
                let (lk, lv) = v
                    .split_once('=')
                    .ok_or_else(|| invalid(format!("label must be key=value, not {v:?}")))?;
                let one = BTreeMap::from([(lk.to_string(), lv.to_string())]);
                crate::storage::valid_labels(&one).map_err(invalid)?;
                f.labels.push((lk.to_string(), lv.to_string()));
            }
            _ => {}
        }
    }
    Ok((q, f))
}

async fn list(
    State(s): State<AppState>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiErr> {
    let (q, filter) = list_query(&pairs)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = s
        .mgr
        .db()
        .list_filtered(&filter, q.cursor.as_deref(), limit + 1)
        .map_err(Fail::Internal)?;
    let more = rows.len() > limit as usize;
    let page: Vec<Value> = rows.iter().take(limit as usize).map(sandbox_json).collect();
    let next = if more {
        rows.get(limit as usize - 1).map(|r| r.id.clone())
    } else {
        None
    };
    Ok(Json(json!({"sandboxes": page, "next": next})))
}

async fn count(State(s): State<AppState>) -> Result<Json<Value>, ApiErr> {
    // OSS Phase 2: a strict superset of `{"active": N}`.
    let c = s.mgr.db().counts().map_err(Fail::Internal)?;
    let (resume_max_vms, _, _) = crate::admission::AdmitMode::Resume.ceilings(&s.mgr.cfg);
    Ok(Json(json!({
        "active": c.active,
        "stopped": c.stopped,
        "persistent": c.persistent,
        "ephemeral": c.ephemeral,
        "max_vms": s.mgr.cfg.max_vms,
        "resume_max_vms": resume_max_vms,
    })))
}

async fn show(State(s): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(sandbox_json(&s.mgr.get(&id)?)))
}

#[derive(Deserialize)]
struct DestroyQ {
    #[serde(default)]
    force: bool,
}

async fn destroy(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<DestroyQ>,
) -> Result<Json<Value>, ApiErr> {
    s.mgr.destroy_with(&id, q.force).await?;
    Ok(Json(json!({"id": id, "state": "destroyed"})))
}

/// Deserialize a present field as `Some(value)` (`null` -> `Some(None)`); with `#[serde(default)]` an absent one is
/// `None`, so `PATCH` can tell "clear it" from "leave it".
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    #[serde(default)]
    persistent: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    name: Option<Option<String>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "present")]
    ttl_s: Option<Option<u64>>,
}

/// OSS Phase 2 `PATCH /v1/sandboxes/{id}` (see [`Manager::update`]): `200` with the updated sandbox.
async fn update(
    State(s): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiFail> {
    let b: PatchBody = parse(&body)?;
    let r = s
        .mgr
        .update(
            &id,
            PatchReq {
                persistent: b.persistent,
                name: b.name,
                labels: b.labels,
                ttl_s: b.ttl_s,
            },
        )
        .await?;
    Ok(Json(sandbox_json(&r)))
}

async fn stop(State(s): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, ApiErr> {
    let r = s.mgr.stop(&id, true).await?;
    Ok(Json(json!({"id": r.id, "state": r.state})))
}

async fn kill(State(s): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, ApiErr> {
    let r = s.mgr.stop(&id, false).await?;
    Ok(Json(json!({"id": r.id, "state": r.state})))
}

async fn resume(State(s): State<AppState>, Path(id): Path<String>) -> Result<Response, ApiFail> {
    use crate::manager::Resumed;
    let (status, state) = match s.mgr.resume(&id).await? {
        Resumed::Running => (StatusCode::OK, "running"),
        Resumed::Starting => (StatusCode::OK, "starting"),
        Resumed::Accepted => (StatusCode::ACCEPTED, "starting"),
    };
    Ok((status, Json(json!({"id": id, "state": state}))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointBody {
    port: u64,
    #[serde(default)]
    public: bool,
}

async fn endpoints(
    State(s): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiErr> {
    let b: EndpointBody = serde_json::from_slice(&body).map_err(|e| {
        ApiErr(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            format!("body must be {{\"port\": 1..=65535, \"public\": bool}}: {e}"),
        )
    })?;
    let port = u16::try_from(b.port).ok().filter(|p| *p != 0).ok_or_else(|| {
        ApiErr(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "port must be 1..=65535".into(),
        )
    })?;
    let o = s.mgr.open_endpoint(&id, port, b.public).await?;
    // The URL is the key of a private endpoint: it is answered here and nowhere else (never logged).
    Ok(Json(
        json!({"url": o.url, "port": o.port, "public": o.public, "private": !o.public}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecBody {
    cmd: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    stdin_b64: Option<String>,
    #[serde(default)]
    timeout_s: Option<u64>,
}

fn exec_start(
    cmd: Vec<String>,
    env: BTreeMap<String, String>,
    cwd: Option<String>,
) -> Result<ExecStart, ApiErr> {
    if cmd.is_empty() || cmd.len() > 4096 {
        return Err(bad("cmd must have 1..=4096 arguments"));
    }
    Ok(ExecStart {
        cmd,
        env,
        cwd,
        exec_id: Some(new_exec_id()),
        ..Default::default()
    })
}

/// A fresh exec id for out-of-band control: `ex_<32 lowercase hex>`, 16 bytes of `/dev/urandom`. Should that read
/// ever fail, a unique (though guessable) id from a counter, the pid and the clock: the id only has to name one exec
/// among the guest's active ones, and only the host can reach the guest agent's port.
pub(crate) fn new_exec_id() -> String {
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};
    let mut b = [0u8; 16];
    let hex = match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)) {
        Ok(()) => b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
        Err(_) => {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst) as u32;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            format!("{:08x}{n:08x}{nanos:016x}", std::process::id())
        }
    };
    format!("ex_{hex}")
}

fn ndjson(v: Value) -> Result<Bytes, std::io::Error> {
    let mut s = v.to_string();
    s.push('\n');
    Ok(Bytes::from(s))
}

/// OSS Phase 2: the client's `Accept` asks for Server-Sent Events: `text/event-stream` is named (any case) with a
/// non-zero quality, and at least as high as `application/x-ndjson`'s when that is named too (a tie keeps SSE, as
/// before). Absent, `application/x-ndjson`, `*/*`, `text/*` or `text/event-stream;q=0` (RFC 9110 §12.4.2: not
/// acceptable, M10) answer NDJSON as `exec` always did.
pub(crate) fn wants_sse(h: &HeaderMap) -> bool {
    match accept_quality(h, "text/event-stream") {
        Some(q) if q > 0.0 => match accept_quality(h, "application/x-ndjson") {
            Some(n) => q >= n,
            None => true,
        },
        _ => false,
    }
}

/// The highest quality any `Accept` media range naming exactly `media` (case-insensitive, parameters aside) gives it;
/// `None` when none names it. Wildcard ranges are not matches here: they never pick a streaming format. A missing or
/// malformed `q` is 1 (RFC 9110 §12.4.2's default), and a value outside `0..=1` is clamped into it.
fn accept_quality(h: &HeaderMap, media: &str) -> Option<f32> {
    h.get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|range| {
            let mut parts = range.split(';');
            let ty = parts.next()?.trim();
            if !ty.eq_ignore_ascii_case(media) {
                return None;
            }
            let q = parts
                .filter_map(|p| p.split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
                .and_then(|(_, v)| v.trim().parse::<f32>().ok())
                .filter(|q| q.is_finite())
                .map_or(1.0, |q| q.clamp(0.0, 1.0));
            Some(q)
        })
        .reduce(f32::max)
}

/// One `exec` frame: an NDJSON line, or with `sse` the same JSON as an SSE event named by its `type`
/// (`event: <type>\ndata: <json>\n\n`; the JSON is one line, so one `data:` field).
fn exec_frame(sse: bool, v: Value) -> Result<Bytes, std::io::Error> {
    if !sse {
        return ndjson(v);
    }
    let ty = v["type"].as_str().unwrap_or("message").to_string();
    Ok(Bytes::from(format!("event: {ty}\ndata: {v}\n\n")))
}

/// Read frames on their own task so the consumer can `select!` on a cancel-safe channel. Abort the handle
/// when done: a hostile agent may never send another byte.
fn frame_reader(
    mut rd: tokio::net::unix::OwnedReadHalf,
) -> (mpsc::Receiver<Result<Message, String>>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(16);
    let h = tokio::spawn(async move {
        loop {
            let m = read_msg(&mut rd).await.map_err(|e| e.to_string());
            let end = !matches!(
                m,
                Ok(Message::Stdout(_)) | Ok(Message::Stderr(_)) | Ok(Message::SyncChunk(_))
            );
            if tx.send(m).await.is_err() || end {
                return;
            }
        }
    });
    (rx, h)
}

type SharedWr = Arc<tokio::sync::Mutex<tokio::net::unix::OwnedWriteHalf>>;

/// Write one frame, giving up after `t`.
async fn write_within(wr: &SharedWr, m: &Message, t: Duration) -> bool {
    match tokio::time::timeout(t, async {
        let mut w = wr.lock().await;
        write_msg(&mut *w, m).await
    })
    .await
    {
        Ok(r) => r.is_ok(),
        Err(_) => false,
    }
}

async fn exec(
    State(s): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiErr> {
    let b: ExecBody = parse(&body)?;
    // OSS Phase 2: the same frames as Server-Sent Events when the client asks for them.
    let sse = wants_sse(&headers);
    let enc = move |v: Value| exec_frame(sse, v);
    let stdin = match b.stdin_b64.as_deref() {
        Some(x) => base64::engine::general_purpose::STANDARD
            .decode(x)
            .map_err(|_| bad("stdin_b64 is not base64"))?,
        None => vec![],
    };
    let timeout = Duration::from_secs(b.timeout_s.unwrap_or(3600).clamp(1, 86400));
    let deadline = Instant::now() + timeout;
    let grace = Duration::from_secs(s.mgr.cfg.kill_grace_s);
    let start = exec_start(b.cmd, b.env, b.cwd)?;
    let exec_id = start.exec_id.clone().unwrap_or_default();
    let uds = s.mgr.agent_uds(&id)?;
    let conn = vsock::connect(&uds).await.map_err(agent_err)?;
    let (rd, wr) = conn.into_split();
    let wr: SharedWr = Arc::new(tokio::sync::Mutex::new(wr));
    if !write_within(&wr, &Message::ExecStart(start), Duration::from_secs(10)).await {
        return Err(agent_err("the agent did not accept the exec request"));
    }
    let started = Instant::now();
    // P2-5: the reader runs before (and while) stdin is written.
    let (mut frames, reader) = frame_reader(rd);
    let w2 = wr.clone();
    let stdin_task = tokio::spawn(async move {
        for m in chunked(&stdin, Message::Stdin) {
            let mut w = w2.lock().await;
            if write_msg(&mut *w, &m).await.is_err() {
                return;
            }
        }
        let mut w = w2.lock().await;
        let _ = write_msg(&mut *w, &Message::StdinEof).await;
    });
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let st = Duration::from_secs(s.mgr.cfg.client_send_timeout_s);
    tokio::spawn(async move {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let timer = tokio::time::sleep_until(deadline);
        tokio::pin!(timer);
        let mut timed_out = false;
        // The guest answered the exec for good (its exit, or an error instead of running it).
        let mut guest_exited = false;
        loop {
            let line = tokio::select! {
                m = frames.recv() => match m {
                    Some(Ok(Message::Stdout(b))) => json!({"type": "stdout", "b64": b64(&b)}),
                    Some(Ok(Message::Stderr(b))) => json!({"type": "stderr", "b64": b64(&b)}),
                    Some(Ok(Message::ExecExit { code })) => {
                        guest_exited = true;
                        let _ = send_bounded(&tx, enc(json!({"type": "exit", "code": code, "timed_out": timed_out})), st).await;
                        break;
                    }
                    Some(Ok(Message::Error { code, message })) => {
                        guest_exited = true;
                        let _ = send_bounded(&tx, enc(json!({"type": "error", "code": code, "message": message})), st).await;
                        break;
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => {
                        let _ = send_bounded(&tx, enc(json!({"type": "error", "code": "agent_lost", "message": e})), st).await;
                        break;
                    }
                    None => break,
                },
                _ = &mut timer => {
                    if timed_out {
                        let _ = send_bounded(&tx, enc(json!({"type": "error", "code": "agent_unresponsive",
                            "message": format!("no exit {}s after SIGKILL: vsock closed (the guest kills the process group)", grace.as_secs())})), st).await;
                        break;
                    }
                    timed_out = true;
                    let _ = send_bounded(&tx, enc(json!({"type": "timeout", "after_s": timeout.as_secs()})), st).await;
                    // Out of band first: the stdin writer may be stuck in a write the guest never reads, and an in-band
                    // SIGKILL would wait behind it.
                    let sent = match vsock::exec_signal_retrying(&uds, &exec_id, libc::SIGKILL, started).await {
                        // NotFound: the exec has already ended; its exit is on the way.
                        vsock::ExecControlResult::Ok | vsock::ExecControlResult::NotFound => {
                            stdin_task.abort();
                            true
                        }
                        other => {
                            if let vsock::ExecControlResult::Err(e) = &other {
                                eprintln!("home-sandboxd: {id}: exec timeout: ExecSignal failed, SIGKILL in band: kind={e}");
                            }
                            // An agent without out-of-band control: in band. Take the writer only between frames,
                            // never mid-frame.
                            match tokio::time::timeout(Duration::from_secs(1), wr.clone().lock_owned()).await {
                                Ok(mut w) => {
                                    stdin_task.abort();
                                    matches!(
                                        tokio::time::timeout(Duration::from_secs(2), write_msg(&mut *w, &Message::Signal(libc::SIGKILL))).await,
                                        Ok(Ok(()))
                                    )
                                }
                                Err(_) => false,
                            }
                        }
                    };
                    if !sent {
                        let _ = send_bounded(&tx, enc(json!({"type": "error", "code": "agent_unresponsive",
                            "message": "the agent stopped reading: vsock closed (the guest kills the process group)"})), st).await;
                        break;
                    }
                    timer.as_mut().reset(Instant::now() + grace);
                    continue;
                }
                // The client hung up while the command printed nothing: stop now, not at its next output.
                _ = tx.closed() => break,
            };
            if !send_bounded(&tx, enc(line), st).await {
                break; // client gone or not reading: closing the connection kills the process group in the guest
            }
        }
        // The client's stream ends here; the cleanup below never holds it.
        drop(tx);
        stdin_task.abort();
        reader.abort();
        drop(wr);
        // Timed out, or the client left before the exit: kill and reap the whole group now (out of band, so even
        // behind unread stdin on Firecracker vsock, where the guest may never see this hangup). After a normal exit the
        // group keeps the guest's SESSION_END_GRACE for `setsid` children.
        if !guest_exited || timed_out {
            if let vsock::ExecControlResult::Err(e) = vsock::exec_kill(&uds, &exec_id).await {
                eprintln!("home-sandboxd: {id}: exec: ExecKill failed: kind={e}");
            }
        }
    });
    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    if sse {
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    } else {
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        );
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct WsStart {
    cmd: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    cwd: Option<String>,
    /// Run the command on a pseudo-terminal (see the module docs).
    #[serde(default)]
    pty: bool,
    /// The terminal's initial width (`pty` only).
    #[serde(default)]
    cols: Option<u16>,
    /// The terminal's initial height (`pty` only).
    #[serde(default)]
    rows: Option<u16>,
}

impl WsStart {
    /// The guest's request: a terminal and its size only when `pty` (without it, the frame is what it always was).
    fn into_exec_start(self) -> Result<ExecStart, ApiErr> {
        let mut start = exec_start(self.cmd, self.env, self.cwd)?;
        if self.pty {
            start.pty = true;
            start.cols = self.cols;
            start.rows = self.rows;
        }
        Ok(start)
    }
}

async fn exec_ws(
    ws: WebSocketUpgrade,
    State(s): State<AppState>,
    State(execs): State<ActiveExecs>,
    Path(id): Path<String>,
) -> Result<Response, ApiErr> {
    let uds = s.mgr.agent_uds(&id)?;
    let (ping, idle, st) = (
        Duration::from_secs(s.mgr.cfg.ws_ping_s),
        Duration::from_secs(s.mgr.cfg.ws_idle_s),
        Duration::from_secs(s.mgr.cfg.client_send_timeout_s),
    );
    Ok(ws.on_upgrade(move |sock| ws_session(sock, id, uds, execs, ping, idle, st)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalBody {
    signal: i64,
}

/// How long after its `ExecStart` a guest's `not_found` may still mean "not read yet" rather than "ended" (as for the
/// session's own out-of-band signals): the endpoint keeps asking until then while the exec is still registered.
const EXEC_START_WINDOW: Duration = Duration::from_secs(2);

/// `POST /v1/sandboxes/{id}/exec/{exec_id}/signal`: see the module docs.
async fn exec_signal(
    State(s): State<AppState>,
    State(execs): State<ActiveExecs>,
    Path((id, exec_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiErr> {
    let b: SignalBody = parse(&body)?;
    if !(1..=64).contains(&b.signal) {
        return Err(bad("signal must be 1..=64"));
    }
    let signal = b.signal as i32;
    if !sbx_proto::valid_exec_id(&exec_id) {
        return Err(bad("exec_id must be 1..=128 of [A-Za-z0-9_-]"));
    }
    s.mgr.agent_uds(&id)?;
    let not_found = || {
        ApiErr(
            StatusCode::NOT_FOUND,
            "exec_not_found",
            "no such exec running in this sandbox".into(),
        )
    };
    let entry = execs.get(&id, &exec_id).ok_or_else(not_found)?;
    let r = {
        let _one_at_a_time = entry.sig_lock.lock().await;
        let mut r = vsock::exec_signal_retrying(&entry.uds, &exec_id, signal, entry.started).await;
        while r == vsock::ExecControlResult::NotFound
            && entry.started.elapsed() < EXEC_START_WINDOW
            && execs.get(&id, &exec_id).is_some()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
            r = vsock::exec_signal(&entry.uds, &exec_id, signal).await;
        }
        r
    };
    match r {
        vsock::ExecControlResult::Ok => Ok(Json(
            json!({"id": id, "exec_id": exec_id, "signal": signal, "delivered": true}),
        )),
        vsock::ExecControlResult::NotFound => Err(ApiErr(
            StatusCode::NOT_FOUND,
            "exec_not_found",
            "exec not found in guest".into(),
        )),
        vsock::ExecControlResult::Unsupported => Err(ApiErr(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported",
            "guest agent does not support out-of-band signals".into(),
        )),
        vsock::ExecControlResult::Err(kind) => Err(ApiErr(
            StatusCode::BAD_GATEWAY,
            "agent_unavailable",
            format!("the guest agent did not take the signal (kind={kind})"),
        )),
    }
}

type WsTx = futures_util::stream::SplitSink<WebSocket, WsMsg>;

/// Send one JSON text message, giving up after 10 s; false if it did not go out.
async fn ws_text(tx: &mut WsTx, v: Value) -> bool {
    ws_send(tx, WsMsg::Text(v.to_string().into()), Duration::from_secs(10)).await
}

/// A payload-free name for why a vsock read or write failed, for the journal: the variant, or an I/O error's kind.
/// Never the message (a bad payload's quotes what the guest sent).
pub(crate) fn proto_err_kind(e: &ProtoError) -> String {
    match e {
        ProtoError::Io(io) => format!("io:{:?}", io.kind()),
        ProtoError::Closed => "closed".into(),
        ProtoError::TooLarge(_) => "too_large".into(),
        ProtoError::Empty => "empty".into(),
        ProtoError::UnknownTag(_) => "unknown_tag".into(),
        ProtoError::BadPayload(_) => "bad_payload".into(),
        ProtoError::Handshake(_) => "handshake".into(),
    }
}

/// A payload-free name for why reading the client's WebSocket failed, for the journal: an I/O error's kind anywhere in
/// the chain, else the variant name of the WebSocket error under axum's wrapper (`ws:Protocol`, `ws:Capacity`, ...).
/// Never the message or the variant's fields (they may quote what the client sent).
pub(crate) fn ws_err_kind(e: &axum::Error) -> String {
    use std::error::Error as _;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(x) = cur {
        if let Some(io) = x.downcast_ref::<std::io::Error>() {
            return format!("io:{:?}", io.kind());
        }
        cur = x.source();
    }
    let inner = e.source().map(|s| format!("{s:?}")).unwrap_or_default();
    let name: String = inner
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(32)
        .collect();
    if name.is_empty() {
        "ws".into()
    } else {
        format!("ws:{name}")
    }
}

fn ws_frame(stream: u8, b: &[u8]) -> WsMsg {
    let mut f = Vec::with_capacity(b.len() + 1);
    f.push(stream);
    f.extend_from_slice(b);
    WsMsg::Binary(f.into())
}

/// How a WebSocket exec ended, for the journal and the Close frame. `branch` is a short ASCII tag naming the exact
/// place in `ws_session` that ended it (`guest_exit` is the only normal one); the counts are what reached the
/// client. Nothing of the command (argv, env, output) is ever in here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WsEnd {
    pub(crate) branch: &'static str,
    pub(crate) elapsed_ms: u128,
    /// Output messages sent (stdout and stderr).
    pub(crate) frames: u64,
    pub(crate) stdout_bytes: u64,
    pub(crate) stderr_bytes: u64,
    /// Why the read or write that ended it failed, payload-free (`proto_err_kind`, `ws_err_kind`, `timeout`), for
    /// `exec_start_write_failed`, `up_client_err` and `up_vsock_write_err`; `None` for every other branch,
    /// `agent_unavailable`, `frame_reader_err` and `ws_send_*` included. The journal line only. For
    /// `up_vsock_write_err` it may also be `writer_gone` (the stdin writer task ended without reporting a write error,
    /// which only a panic does) or `signal_task_gone` (the signal task ended, likewise).
    pub(crate) kind: Option<String>,
}

impl WsEnd {
    /// The Close frame's code: 1000 after the guest's exit, 1008 for a bad first message, 1011 otherwise.
    pub(crate) fn code(&self) -> u16 {
        match self.branch {
            "guest_exit" => 1000,
            "bad_request" => 1008,
            _ => 1011,
        }
    }

    /// The Close frame's reason: the branch and the counts, at most 123 bytes (the protocol's limit).
    pub(crate) fn reason(&self) -> String {
        let mut r = format!(
            "{} elapsed_ms={} frames={}",
            self.branch, self.elapsed_ms, self.frames
        );
        r.truncate(123); // ASCII only: never splits a character
        r
    }

    /// The one journal line for an exec that did not end with the guest's exit.
    pub(crate) fn log_line(&self, id: &str) -> String {
        let mut l = format!(
            "home-sandboxd: {id}: exec_ws ended: branch={} elapsed_ms={} frames={} stdout_bytes={} stderr_bytes={}",
            self.branch, self.elapsed_ms, self.frames, self.stdout_bytes, self.stderr_bytes
        );
        if let Some(k) = &self.kind {
            l.push_str(" kind=");
            l.push_str(k);
        }
        l
    }
}

/// Output counts while a session runs.
#[derive(Default)]
struct WsSent {
    frames: u64,
    stdout_bytes: u64,
    stderr_bytes: u64,
}

/// What the WebSocket session hands its stdin writer, in order: the client's stdin (zero-copy slices of the client's
/// messages, at most `CHUNK` each), its EOF, (for a guest agent without out-of-band control) a signal in band, and
/// (for a `pty` exec whose out-of-band resize could not be used, see the module docs) a resize in band.
enum StdinCmd {
    Data(Bytes),
    Eof,
    FallbackSignal(i32),
    FallbackResize { cols: u16, rows: u16 },
}

/// Bytes of client stdin the session queues for its vsock writer (1 MiB). While the guest does not read, the queue
/// fills and the session stops reading the client (backpressure, nothing dropped); until then the client's signals
/// behind that stdin are still read and sent out of band. The bound is in bytes, not entries, so a client that sends
/// many tiny messages (a line at a time) gets the same headroom as one that sends 64 KiB ones.
pub(crate) const HOST_STDIN_QUEUE_BYTES: usize = 1 << 20;

/// What one queue entry costs beyond its payload, so a flood of 1-byte messages is bounded in memory too (at most
/// `HOST_STDIN_QUEUE_BYTES / 64` entries).
const HOST_STDIN_ENTRY_COST: usize = 64;

impl StdinCmd {
    /// Its share of `HOST_STDIN_QUEUE_BYTES` (at most `CHUNK + HOST_STDIN_ENTRY_COST`).
    fn cost(&self) -> u32 {
        let payload = match self {
            StdinCmd::Data(b) => b.len(),
            _ => 0,
        };
        (payload + HOST_STDIN_ENTRY_COST) as u32
    }
}

/// The session's stdin queue: a channel whose entries each hold their share of a byte budget, released once the
/// writer has written them.
#[derive(Clone)]
struct StdinQueue {
    tx: mpsc::UnboundedSender<(StdinCmd, tokio::sync::OwnedSemaphorePermit)>,
    budget: Arc<tokio::sync::Semaphore>,
}

impl StdinQueue {
    /// Queue `c` once the budget has room for it (waits while the guest does not read). `false` when the writer is
    /// gone.
    async fn push(&self, c: StdinCmd) -> bool {
        let Ok(permit) = self.budget.clone().acquire_many_owned(c.cost()).await else {
            return false;
        };
        self.tx.send((c, permit)).is_ok()
    }
}

/// A WebSocket exec, start to end: a journal line unless the guest exited, then a Close frame naming the branch that
/// ended it (so a client that got no exit code can say why), each step bounded so a stalled peer cannot hold teardown.
/// An exec that did not end with the guest's answer is then `ExecKill`ed (after the Close, so the client never waits
/// on it).
async fn ws_session(
    sock: WebSocket,
    id: String,
    uds: std::path::PathBuf,
    execs: ActiveExecs,
    ping: Duration,
    idle: Duration,
    st: Duration,
) {
    let t0 = Instant::now();
    let (mut tx, rx) = sock.split();
    let mut sent = WsSent::default();
    let mut kill = None;
    let (branch, kind) = ws_run(
        &mut tx,
        rx,
        (&id, &execs),
        &uds,
        ping,
        idle,
        st,
        &mut sent,
        &mut kill,
    )
    .await;
    let end = WsEnd {
        branch,
        kind,
        elapsed_ms: t0.elapsed().as_millis(),
        frames: sent.frames,
        stdout_bytes: sent.stdout_bytes,
        stderr_bytes: sent.stderr_bytes,
    };
    if end.branch != "guest_exit" {
        eprintln!("{}", end.log_line(&id));
    }
    let close = axum::extract::ws::CloseFrame {
        code: end.code(),
        reason: end.reason().into(),
    };
    let bound = Duration::from_secs(2);
    let _ = ws_send(&mut tx, WsMsg::Close(Some(close)), bound).await;
    let _ = tokio::time::timeout(bound, tx.close()).await;
    drop(tx);
    if let Some(exec_id) = kill {
        if let vsock::ExecControlResult::Err(e) = vsock::exec_kill(&uds, &exec_id).await {
            eprintln!("home-sandboxd: {id}: exec_ws: ExecKill failed: kind={e}");
        }
    }
}

/// How the client side (`up`) ended because the stdin writer's vsock write failed.
fn up_write_err(
    r: Result<ProtoError, tokio::sync::oneshot::error::RecvError>,
) -> (&'static str, Option<String>) {
    match r {
        Ok(e) => ("up_vsock_write_err", Some(proto_err_kind(&e))),
        // The writer is gone without an error (it cannot be, short of a panic): the vsock write side is gone with it.
        Err(_) => ("up_vsock_write_err", Some("writer_gone".into())),
    }
}

/// Runs the exec; returns the branch that ended it and, for `exec_start_write_failed`, `up_client_err` and
/// `up_vsock_write_err`, its error's payload-free kind (see `WsEnd::kind`). Sets `kill` to the exec's id when the
/// session ends with the exec started and the guest's answer (exit or error) not in. While it runs, the exec is in
/// `execs` under `(sandbox id, exec id)` (`reg`) for the out-of-band signal endpoint.
#[allow(clippy::too_many_arguments)]
async fn ws_run(
    tx: &mut WsTx,
    mut rx: futures_util::stream::SplitStream<WebSocket>,
    reg: (&str, &ActiveExecs),
    uds: &std::path::Path,
    ping: Duration,
    idle: Duration,
    st: Duration,
    sent: &mut WsSent,
    kill: &mut Option<String>,
) -> (&'static str, Option<String>) {
    let start = match tokio::time::timeout(idle, rx.next()).await {
        Ok(Some(Ok(WsMsg::Text(t)))) => serde_json::from_str::<WsStart>(t.as_str())
            .map_err(|e| e.to_string())
            .and_then(|w| w.into_exec_start().map_err(|e| e.2)),
        _ => Err("first message must be a text JSON exec request".into()),
    };
    let start = match start {
        Ok(s) => s,
        Err(e) => {
            ws_text(tx, json!({"type": "error", "code": "bad_request", "message": e})).await;
            return ("bad_request", None);
        }
    };
    let exec_id = start.exec_id.clone().unwrap_or_default();
    let pty = start.pty;
    let conn = match vsock::connect(uds).await {
        Ok(c) => c,
        Err(e) => {
            ws_text(
                tx,
                json!({"type": "error", "code": "agent_unavailable", "message": e}),
            )
            .await;
            return ("agent_unavailable", None);
        }
    };
    let (rd, mut wr) = conn.into_split();
    match tokio::time::timeout(
        Duration::from_secs(10),
        write_msg(&mut wr, &Message::ExecStart(start)),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return ("exec_start_write_failed", Some(proto_err_kind(&e))),
        Err(_) => return ("exec_start_write_failed", Some("timeout".into())),
    }
    let started = Instant::now();
    // Registered before the client hears the id, so its first out-of-band signal finds the exec; off again however
    // this ends (the guard drops on every return, an abort or a panic of the session's task).
    let sig_lock = Arc::new(tokio::sync::Mutex::new(()));
    let _registered = reg.1.register(
        reg.0,
        &exec_id,
        ExecEntry {
            uds: uds.to_path_buf(),
            started,
            sig_lock: sig_lock.clone(),
        },
    );
    if !ws_text(tx, json!({"type": "started", "exec_id": exec_id})).await {
        *kill = Some(exec_id);
        return ("ws_send_started", None);
    }
    let (mut frames, reader) = frame_reader(rd);

    // Client stdin -> vsock, on its own task behind a byte-bounded queue. Its first write error is handed to `up`,
    // which ends the session with it. When it ends (or is aborted) `wr` goes, which closes our side of the vsock.
    let (queue_tx, mut queue_rx) = mpsc::unbounded_channel();
    let stdin_q = StdinQueue {
        tx: queue_tx,
        budget: Arc::new(tokio::sync::Semaphore::new(HOST_STDIN_QUEUE_BYTES)),
    };
    let (werr_tx, mut werr_rx) = tokio::sync::oneshot::channel::<ProtoError>();
    let stdin_writer = tokio::spawn(async move {
        while let Some((c, permit)) = queue_rx.recv().await {
            let r = match c {
                StdinCmd::Data(b) => sbx_proto::asyncio::write_stdin(&mut wr, &b).await,
                StdinCmd::Eof => write_msg(&mut wr, &Message::StdinEof).await,
                StdinCmd::FallbackSignal(sig) => write_msg(&mut wr, &Message::Signal(sig)).await,
                StdinCmd::FallbackResize { cols, rows } => {
                    write_msg(&mut wr, &Message::Resize { cols, rows }).await
                }
            };
            // Written (or failed): its bytes leave the budget.
            drop(permit);
            if let Err(e) = r {
                let _ = werr_tx.send(e);
                return;
            }
        }
    });

    // Client signals, one after another, out of band (a fresh vsock connection each, never behind the stdin). Once
    // one has had to go in band (an agent without `ExecSignal`, or one out of band failed), all later ones go in band
    // too, through the stdin queue: a later signal must never overtake an earlier one. Each out-of-band one takes the
    // exec's `sig_lock` (shared with the HTTP signal endpoint) for its vsock request only, never while it waits for
    // room in the stdin queue.
    let (sig_tx, mut sig_rx) = mpsc::channel::<i32>(64);
    let (sig_uds, sig_id, fallback_q) = (uds.to_path_buf(), exec_id.clone(), stdin_q.clone());
    let sig_task = tokio::spawn(async move {
        let mut oob = true;
        while let Some(sig) = sig_rx.recv().await {
            if oob {
                let r = {
                    let _one_at_a_time = sig_lock.lock().await;
                    vsock::exec_signal_retrying(&sig_uds, &sig_id, sig, started).await
                };
                match r {
                    vsock::ExecControlResult::Ok => continue,
                    // Not (yet) known this early: the guest may not have registered the exec; in band, which it
                    // reads after the ExecStart. Later, NotFound means the exec has ended: nothing left to signal.
                    vsock::ExecControlResult::NotFound if started.elapsed() < Duration::from_secs(2) => {}
                    vsock::ExecControlResult::NotFound => continue,
                    vsock::ExecControlResult::Unsupported | vsock::ExecControlResult::Err(_) => oob = false,
                }
            }
            if !fallback_q.push(StdinCmd::FallbackSignal(sig)).await {
                return;
            }
        }
    });

    // A `pty` exec's resizes: the client's latest size, forwarded by its own task (see `forward_resizes`).
    let (resize_tx, resize_task) = if pty {
        let (rtx, rrx) = tokio::sync::watch::channel(None);
        let task = tokio::spawn(forward_resizes(
            rrx,
            uds.to_path_buf(),
            exec_id.clone(),
            stdin_q.clone(),
            started,
        ));
        (Some(rtx), Some(task))
    } else {
        (None, None)
    };

    // Client gone or idle: returning ends the session (the vsock closes and the exec is killed).
    let mut up = tokio::spawn(async move {
        loop {
            // Any client message (data, pong) counts as life; `idle` of silence ends the session. Waiting for room in
            // the stdin queue (a guest that does not read) is not silence: that wait has no idle limit.
            let m = tokio::select! {
                biased;
                r = &mut werr_rx => return up_write_err(r),
                r = tokio::time::timeout(idle, rx.next()) => match r {
                    Ok(Some(Ok(m))) => m,
                    Ok(Some(Err(e))) => return ("up_client_err", Some(ws_err_kind(&e))),
                    Ok(None) => return ("up_client_eof", None),
                    Err(_) => return ("up_idle_timeout", None),
                },
            };
            let mut cmds: Vec<StdinCmd> = Vec::new();
            match m {
                // Zero-copy: each chunk is a slice of the client's message.
                WsMsg::Binary(b) => cmds.extend(
                    (0..b.len())
                        .step_by(CHUNK)
                        .map(|off| StdinCmd::Data(b.slice(off..(off + CHUNK).min(b.len())))),
                ),
                WsMsg::Text(t) => match serde_json::from_str::<Value>(t.as_str()) {
                    Ok(v) if v["type"] == "eof" => cmds.push(StdinCmd::Eof),
                    Ok(v) if v["type"] == "signal" => match v["signal"].as_i64() {
                        Some(sig) if (1..=64).contains(&sig) => {
                            tokio::select! {
                                biased;
                                r = &mut werr_rx => return up_write_err(r),
                                r = sig_tx.send(sig as i32) => if r.is_err() {
                                    return ("up_vsock_write_err", Some("signal_task_gone".into()));
                                },
                            }
                        }
                        _ => {}
                    },
                    // Never waits: a newer size replaces one not yet forwarded.
                    Ok(v) if v["type"] == "resize" => {
                        if let (Some(r), Some(size)) = (&resize_tx, ws_resize_size(&v)) {
                            r.send_replace(Some(size));
                        }
                    }
                    _ => {}
                },
                WsMsg::Close(_) => return ("up_client_close", None),
                _ => {}
            }
            for c in cmds {
                tokio::select! {
                    biased;
                    r = &mut werr_rx => return up_write_err(r),
                    queued = stdin_q.push(c) => if !queued {
                        return ("up_vsock_write_err", Some("writer_gone".into()));
                    },
                }
            }
        }
    });
    let mut pinger = tokio::time::interval_at(Instant::now() + ping, ping);
    // A frame the session does not expect ends the frame reader: the `None` after it is no plain end of stream.
    let mut unexpected = false;
    // The guest answered the exec for good (its exit, or an error): nothing left to kill.
    let mut guest_exited = false;
    let branch = loop {
        tokio::select! {
            m = frames.recv() => match m {
                Some(Ok(Message::Stdout(b))) | Some(Ok(Message::Stderr(b))) if b.is_empty() => {}
                Some(Ok(Message::Stdout(b))) => {
                    if !ws_send(tx, ws_frame(1, &b), st).await {
                        break ("ws_send_stdout", None);
                    }
                    sent.frames += 1;
                    sent.stdout_bytes += b.len() as u64;
                }
                Some(Ok(Message::Stderr(b))) => {
                    if !ws_send(tx, ws_frame(2, &b), st).await {
                        break ("ws_send_stderr", None);
                    }
                    sent.frames += 1;
                    sent.stderr_bytes += b.len() as u64;
                }
                Some(Ok(Message::ExecExit { code })) => {
                    guest_exited = true;
                    if !ws_text(tx, json!({"type": "exit", "code": code})).await {
                        // The guest exited, but the client never got the exit code: not a normal end, so it is
                        // journaled and closed 1011 like any other.
                        break ("ws_send_exit", None);
                    }
                    break ("guest_exit", None);
                }
                Some(Ok(Message::Error { code, message })) => {
                    guest_exited = true;
                    ws_text(tx, json!({"type": "error", "code": code, "message": message})).await;
                    break ("agent_error", None);
                }
                Some(Ok(_)) => unexpected = true,
                // The vsock read failed: the guest or its VM went away, or a frame did not decode.
                // A clean vsock EOF is one of these too (`ProtoError::Closed`, "peer closed the stream").
                Some(Err(e)) => {
                    ws_text(tx, json!({"type": "error", "code": "agent_lost", "message": e})).await;
                    break ("frame_reader_err", None);
                }
                None if unexpected => break ("frame_reader_unexpected", None),
                // The reader task ends only after passing on a frame that ends the session (or an error), which
                // breaks above; a plain `None` means it died (panicked or was aborted) without one.
                None => break ("frame_reader_gone", None),
            },
            _ = pinger.tick() => {
                if !ws_send(tx, WsMsg::Ping(Bytes::new()), st).await {
                    break ("ws_send_ping", None);
                }
            }
            r = &mut up => {
                // The client left or went silent: stop here, which closes the vsock connection.
                break r.unwrap_or(("up_panicked", None));
            }
        }
    };
    up.abort();
    sig_task.abort();
    if let Some(t) = resize_task {
        t.abort();
    }
    stdin_writer.abort();
    reader.abort();
    // The vsock read already failed for `frame_reader_err` (the guest or its VM is gone): no kill to send.
    if !guest_exited && branch.0 != "frame_reader_err" {
        *kill = Some(exec_id);
    }
    branch
}

/// A client's `{"type":"resize","cols":C,"rows":R}`: `(C, R)` when both are integers in `1..=1000`, else nothing (the
/// message is ignored).
pub(crate) fn ws_resize_size(v: &Value) -> Option<(u16, u16)> {
    let dim = |k: &str| {
        v[k].as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (1..=sbx_proto::MAX_WINSIZE).contains(n))
    };
    Some((dim("cols")?, dim("rows")?))
}

/// How a session's resizes reach the guest (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResizePath {
    /// `ExecResize` on a fresh connection; `known_new` once the agent has answered one (it reads tag 23).
    OutOfBand { known_new: bool },
    /// In band, on the exec's stream, for the rest of the session.
    InBand,
}

/// Where a resize goes after an out-of-band attempt came to `r`, `since_start` after the `ExecStart`: `Some(path)` for
/// this and later resizes (with `InBand`: this one is sent in band too), `None` to stop forwarding resizes for the
/// session (an agent without PTY support).
pub(crate) fn next_resize_path(
    r: &vsock::ExecControlResult,
    known_new: bool,
    since_start: Duration,
) -> Option<ResizePath> {
    use vsock::ExecControlResult as R;
    match r {
        R::Ok => Some(ResizePath::OutOfBand { known_new: true }),
        // A new agent (an old one says `bad_frame`) that has not registered the exec yet: in band, after the ExecStart.
        R::NotFound if since_start < EXEC_START_WINDOW => Some(ResizePath::InBand),
        // The exec has ended: nothing to resize.
        R::NotFound => Some(ResizePath::OutOfBand { known_new: true }),
        // Never in band: the old agent would end the exec's stream on a frame it cannot decode.
        R::Unsupported => None,
        // Refused by the guest (a size or an exec it will not resize): drop this one.
        R::Err(kind) if kind.starts_with("agent:") => Some(ResizePath::OutOfBand { known_new }),
        // The request failed on the way: in band only to an agent known to read it.
        R::Err(_) if known_new => Some(ResizePath::InBand),
        R::Err(_) => Some(ResizePath::OutOfBand { known_new }),
    }
}

/// A `pty` WebSocket session's resize task: forwards the client's latest size (a `watch`, so a burst collapses to its
/// last size) out of band, falling back as [`next_resize_path`] says. Aborted with the session.
async fn forward_resizes(
    mut rx: tokio::sync::watch::Receiver<Option<(u16, u16)>>,
    uds: PathBuf,
    exec_id: String,
    fallback_q: StdinQueue,
    started: Instant,
) {
    let mut path = ResizePath::OutOfBand { known_new: false };
    while rx.changed().await.is_ok() {
        let Some((cols, rows)) = *rx.borrow_and_update() else {
            continue;
        };
        if let ResizePath::OutOfBand { known_new } = path {
            let r = vsock::exec_resize(&uds, &exec_id, cols, rows).await;
            match next_resize_path(&r, known_new, started.elapsed()) {
                Some(next) => path = next,
                None => return,
            }
            if path != ResizePath::InBand {
                continue;
            }
        }
        if !fallback_q.push(StdinCmd::FallbackResize { cols, rows }).await {
            return;
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncBody {
    #[serde(default)]
    path: Option<String>,
}

async fn sync(State(s): State<AppState>, Path(id): Path<String>, body: Bytes) -> Result<Response, ApiErr> {
    let b: SyncBody = parse(&body)?;
    let m = s.mgr.clone();
    let row = m.get(&id)?;
    let uds = m.agent_uds(&id)?;
    let cfg = &m.cfg;
    let permit = m.syncs.clone().try_acquire_owned().map_err(|_| {
        ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "capacity_exhausted",
            format!(
                "{} syncs are already running; retry later",
                cfg.max_concurrent_syncs
            ),
        )
    })?;
    let cap = (u64::from(row.disk_gib) * crate::config::GIB).min(cfg.sync_max_bytes);
    require_floor(&m).await?;
    std::fs::create_dir_all(&cfg.spool_dir).map_err(|e| Fail::Internal(format!("spool dir: {e}")))?;
    // Spool to an already-unlinked file: the size must be known for X-Sync-Bytes, a crash leaves nothing,
    // and dropping the handle (any error below) frees the space at once.
    let spool_path = cfg
        .spool_dir
        .join(format!(".sync-{}.tar", crate::storage::new_id()));
    let f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&spool_path)
            .map_err(|e| Fail::Internal(format!("spool: {e}")))?
    };
    let _ = std::fs::remove_file(&spool_path);
    let mut f = tokio::fs::File::from_std(f);
    let idle = Duration::from_secs(cfg.sync_idle_timeout_s);
    let total = Instant::now() + Duration::from_secs(cfg.sync_timeout_s);
    let mut conn = vsock::connect(&uds).await.map_err(agent_err)?;
    match tokio::time::timeout(idle, write_msg(&mut conn, &Message::SyncStart { path: b.path })).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(agent_err(e)),
        Err(_) => return Err(agent_timeout("the agent did not accept the sync request")),
    }
    let mut written: u64 = 0;
    let mut next_check = cfg.sync_check_every_bytes;
    loop {
        let until = (Instant::now() + idle).min(total);
        let msg = match tokio::time::timeout_at(until, read_msg(&mut conn)).await {
            Ok(r) => r.map_err(agent_err)?,
            Err(_) if Instant::now() >= total => {
                return Err(agent_timeout(format!(
                    "sync took longer than {} s",
                    cfg.sync_timeout_s
                )))
            }
            Err(_) => {
                return Err(agent_timeout(format!(
                    "the agent sent nothing for {} s",
                    cfg.sync_idle_timeout_s
                )))
            }
        };
        match msg {
            Message::SyncChunk(c) => {
                if written + c.len() as u64 > cap {
                    return Err(ApiErr(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "sync_too_large",
                        format!(
                            "the workspace tar exceeds {cap} bytes (min of the VM's {} GiB disk and SBX_SYNC_MAX_BYTES); \
                             sync a smaller path",
                            row.disk_gib
                        ),
                    ));
                }
                f.write_all(&c)
                    .await
                    .map_err(|e| Fail::Internal(format!("spool: {e}")))?;
                written += c.len() as u64;
                if written >= next_check {
                    next_check = written + cfg.sync_check_every_bytes;
                    require_floor(&m).await?;
                }
            }
            Message::SyncDone { bytes } => {
                if bytes != written {
                    return Err(agent_err(format!(
                        "sync size mismatch: agent {bytes}, received {written}"
                    )));
                }
                break;
            }
            Message::Error { code, message } if code == "bad_path" => return Err(bad(message)),
            Message::Error { message, .. } => return Err(agent_err(message)),
            other => return Err(agent_err(format!("unexpected frame {other:?}"))),
        }
    }
    drop(conn);
    f.flush().await.map_err(|e| Fail::Internal(e.to_string()))?;
    f.seek(std::io::SeekFrom::Start(0))
        .await
        .map_err(|e| Fail::Internal(e.to_string()))?;
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let st = Duration::from_secs(cfg.client_send_timeout_s);
    tokio::spawn(async move {
        let _permit = permit; // the spool's space stays counted until it is streamed out
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match f.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    // A client that stops reading frees the spool (and the sync slot) after the send timeout.
                    if !send_bounded(&tx, Ok(Bytes::copy_from_slice(&buf[..n])), st).await {
                        break;
                    }
                }
                Err(e) => {
                    let _ = send_bounded(&tx, Err(e), st).await;
                    break;
                }
            }
        }
    });
    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-tar"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(written));
    h.insert("x-sync-bytes", HeaderValue::from(written));
    Ok(resp)
}

/// OSS Phase 2 `DELETE /v1/bases/gc`.
async fn bases_gc(State(s): State<AppState>) -> Result<Json<Value>, ApiErr> {
    Ok(Json(s.mgr.gc_bases().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportBody {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

/// OSS Phase 2 `POST /v1/sandboxes/{id}/export`: a streamed `tar.zst` (see [`crate::bases`]).
async fn export(State(s): State<AppState>, Path(id): Path<String>, body: Bytes) -> Result<Response, ApiFail> {
    let b: ExportBody = parse(&body)?;
    let format = b.format.as_deref().unwrap_or(crate::bases::EXPORT_FORMAT);
    if format != crate::bases::EXPORT_FORMAT {
        return Err(Fail::Coded(
            400,
            crate::manager::ERR_INVALID_INPUT,
            format!("format must be {}, not {format:?}", crate::bases::EXPORT_FORMAT),
        )
        .into());
    }
    let rx = s.mgr.export(&id, b.path.as_deref()).await?;
    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zstd"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{id}-export.tar.zst\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert("x-export-format", HeaderValue::from_static("tar.zst"));
    Ok(resp)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RebaseBody {
    target_base: String,
    #[serde(default)]
    mode: Option<String>,
}

/// OSS Phase 2 `POST /v1/sandboxes/{id}/rebase`: the rebased sandbox, with what it was on before.
async fn rebase(
    State(s): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiFail> {
    let b: RebaseBody = parse(&body)?;
    let mode = crate::bases::RebaseMode::parse(b.mode.as_deref())?;
    let r = s.mgr.rebase(&id, &b.target_base, mode).await?;
    let mut v = sandbox_json(&r.row);
    if let Some(o) = v.as_object_mut() {
        o.insert("rebased".into(), json!(true));
        o.insert("mode".into(), json!(r.mode.as_str()));
        o.insert("previous_base".into(), json!(r.previous_base));
        o.insert("previous_base_sha256".into(), json!(r.previous_base_sha256));
        o.insert("base".into(), json!(r.row.base_image()));
        o.insert("base_sha256".into(), json!(r.row.base_sha256));
    }
    Ok(Json(v))
}

#[cfg(test)]
mod accept_tests {
    use super::wants_sse;
    use axum::http::{header, HeaderMap, HeaderValue};

    fn sse(values: &[&str]) -> bool {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(header::ACCEPT, HeaderValue::from_str(v).unwrap());
        }
        wants_sse(&h)
    }

    /// M10: `Accept` is parsed as media ranges with qualities, not substring-matched: `q=0` means "not acceptable".
    #[test]
    fn exec_accept_honours_media_ranges_and_q_zero() {
        for yes in [
            "text/event-stream",
            "Text/Event-Stream",
            "application/json, text/event-stream",
            "text/event-stream;q=0.5",
            "text/event-stream ; Q=0.001",
            "text/event-stream;charset=utf-8;q=1",
            "text/event-stream;q=bogus",
            "application/x-ndjson;q=0.5, text/event-stream",
            "application/x-ndjson, text/event-stream",
            "text/event-stream;q=0, text/event-stream;q=0.2",
        ] {
            assert!(sse(&[yes]), "{yes:?} must select SSE");
        }
        for no in [
            "",
            "*/*",
            "text/*",
            "application/x-ndjson",
            "text/event-stream;q=0",
            "text/event-stream; q=0.000",
            "text/event-stream;q=-1",
            "application/x-ndjson, text/event-stream;q=0.9",
            "application/x-ndjson;q=1, text/event-stream;q=0.5",
            "text/event-streamx",
            "application/text/event-stream",
        ] {
            assert!(!sse(&[no]), "{no:?} must not select SSE");
        }
        // Several Accept headers are one list.
        assert!(sse(&["application/json", "text/event-stream"]));
        assert!(!sse(&["text/event-stream;q=0", "*/*"]));
        assert!(!sse(&[]));
    }
}
