//! `/v1/sandboxes/{id}/processes...`: detached processes. They run in the guest and belong to it: neither the request
//! that started one nor the daemon has to stay for it to go on, and it ends with the sandbox. Its output is kept by the
//! guest agent (its `procs` module) in a ring buffer and read here by cursor, as Server-Sent Events, as often as wanted.

use crate::api::{bad, parse, random_hex, read_body, whole, ApiErr, AppState};
use crate::auth::Principal;
use crate::files::typed;
use crate::guest::{ask, first, open, query, step, unexpected, Event, Live, Streams};
use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, QueryRejection};
use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sbx_proto::{
    Message, ProcAttachReq, ProcInfo, ProcStart, ProcStdin, PROC_MAX_STDIN_BYTES, STREAM_STDOUT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

/// The body of a stdin write: `PROC_MAX_STDIN_BYTES` in base64, and room for the JSON around it.
const MAX_STDIN_BODY: usize = 512 * 1024;
/// How long that body may take (a scoped token's is here already).
const STDIN_BODY_DEADLINE: Duration = Duration::from_secs(60);

type Q<T> = Result<Query<T>, QueryRejection>;
type Out = Result<Json<Value>, ApiErr>;
type B = Result<Bytes, BytesRejection>;

fn yes() -> bool {
    true
}

fn check_id(proc_id: &str) -> Result<(), ApiErr> {
    match sbx_proto::valid_proc_id(proc_id) {
        true => Ok(()),
        false => Err(bad("proc_id must be 1..=64 of [A-Za-z0-9_-]")),
    }
}

/// The guest's description of the process asked about.
fn info(m: Message, proc_id: &str) -> Result<ProcInfo, ApiErr> {
    match m {
        Message::ProcInfo(i) if i.id == proc_id => Ok(i),
        m => Err(unexpected(&m)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody {
    cmd: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    buffer_bytes: Option<u32>,
    #[serde(default)]
    retain_s: Option<u32>,
    #[serde(default = "yes")]
    stdin_open: bool,
}

pub(crate) async fn start(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    body: B,
) -> Result<Response, ApiErr> {
    let b: StartBody = parse(&whole(body)?)?;
    if b.cmd.is_empty() || b.cmd.len() > 4096 {
        return Err(bad("cmd must have 1..=4096 arguments"));
    }
    let proc_id = format!("proc_{}", random_hex());
    let m = Message::ProcStart(ProcStart {
        proc_id: proc_id.clone(),
        cmd: b.cmd,
        env: b.env,
        cwd: b.cwd,
        buffer_bytes: b.buffer_bytes,
        retain_s: b.retain_s,
        stdin_open: b.stdin_open,
    });
    let i = info(ask(&s, who, &id, m, step(&s)).await?, &proc_id)?;
    Ok((StatusCode::CREATED, Json(json!(i))).into_response())
}

#[derive(Deserialize)]
pub(crate) struct ListQ {
    #[serde(default = "yes")]
    include_exited: bool,
}

pub(crate) async fn list(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    q: Q<ListQ>,
) -> Out {
    let include_exited = query(q)?.include_exited;
    match ask(&s, who, &id, Message::ProcList { include_exited }, step(&s)).await? {
        Message::ProcListOk { processes } => Ok(Json(json!({"processes": processes}))),
        m => Err(unexpected(&m)),
    }
}

pub(crate) async fn status(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path((id, proc_id)): Path<(String, String)>,
) -> Out {
    check_id(&proc_id)?;
    let m = Message::ProcStatus {
        proc_id: proc_id.clone(),
    };
    Ok(Json(json!(info(
        ask(&s, who, &id, m, step(&s)).await?,
        &proc_id
    )?)))
}

#[derive(Deserialize)]
pub(crate) struct OutputQ {
    #[serde(default)]
    cursor: u64,
    #[serde(default = "yes")]
    follow: bool,
}

pub(crate) async fn output(
    State(s): State<AppState>,
    State(streams): State<Streams>,
    Extension(who): Extension<Principal>,
    Path((id, proc_id)): Path<(String, String)>,
    q: Q<OutputQ>,
) -> Result<Response, ApiErr> {
    let q = query(q)?;
    check_id(&proc_id)?;
    s.mgr.agent_uds(&id)?;
    let slot = streams.outputs.take(&id)?;
    let (caller, mut conn) = open(&s, who, &id).await?;
    let m = Message::ProcAttach(ProcAttachReq {
        proc_id,
        cursor: q.cursor,
        follow: q.follow,
    });
    let head = match first(&caller, &id, &mut conn, &m, step(&s)).await? {
        Message::ProcAttachHead(h) => typed("attached", json!(h)),
        m => return Err(unexpected(&m)),
    };
    let live = Live {
        caller,
        id,
        conn,
        slot,
    };
    Ok(live.respond(head, |m| match m {
        Message::ProcOutput(o) => Ok(Event::More(json!({
            "type": "output",
            "stream": if o.stream == STREAM_STDOUT { "stdout" } else { "stderr" },
            "offset": o.offset,
            "next_offset": o.offset.saturating_add(o.data.len() as u64),
            "b64": STANDARD.encode(&o.data),
        }))),
        Message::ProcTruncated(t) => Ok(Event::More(typed("truncated", json!(t)))),
        Message::ProcAttachEnd(e) if e.exited => Ok(Event::Last(
            json!({"type": "exit", "exit_code": e.exit_code, "next_cursor": e.next_cursor}),
        )),
        Message::ProcAttachEnd(e) => Ok(Event::Last(json!({"type": "end", "next_cursor": e.next_cursor}))),
        m => Err(unexpected(&m)),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StdinBody {
    #[serde(default)]
    b64: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    eof: bool,
}

pub(crate) async fn stdin(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path((id, proc_id)): Path<(String, String)>,
    req: Request,
) -> Out {
    check_id(&proc_id)?;
    s.mgr.agent_uds(&id)?;
    let b: StdinBody = parse(&read_body(req.into_body(), MAX_STDIN_BODY, STDIN_BODY_DEADLINE).await?)?;
    let data = match (b.b64, b.text) {
        (Some(_), Some(_)) => return Err(bad("b64 and text exclude each other")),
        (Some(x), None) => STANDARD.decode(x).map_err(|_| bad("b64 is not base64"))?,
        (None, Some(t)) => t.into_bytes(),
        (None, None) if b.eof => vec![],
        (None, None) => return Err(bad("pass b64, text or eof")),
    };
    if data.len() > PROC_MAX_STDIN_BYTES {
        return Err(ApiErr(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("at most {PROC_MAX_STDIN_BYTES} bytes of stdin at once"),
        ));
    }
    let m = Message::ProcStdin(ProcStdin {
        proc_id,
        eof: b.eof,
        data,
    });
    match ask(&s, who, &id, m, step(&s)).await? {
        Message::ProcStdinOk { written, eof } => Ok(Json(json!({"written": written, "eof": eof}))),
        m => Err(unexpected(&m)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalBody {
    signal: i64,
}

pub(crate) async fn signal(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path((id, proc_id)): Path<(String, String)>,
    body: B,
) -> Out {
    let b: SignalBody = parse(&whole(body)?)?;
    if !(1..=64).contains(&b.signal) {
        return Err(bad("signal must be 1..=64"));
    }
    check_id(&proc_id)?;
    let m = Message::ProcSignal {
        proc_id: proc_id.clone(),
        signal: b.signal as i32,
    };
    match ask(&s, who, &id, m, step(&s)).await? {
        Message::Pong => Ok(Json(
            json!({"id": id, "proc_id": proc_id, "signal": b.signal, "delivered": true}),
        )),
        m => Err(unexpected(&m)),
    }
}

#[derive(Deserialize)]
pub(crate) struct RemoveQ {
    #[serde(default)]
    force: bool,
}

pub(crate) async fn remove(
    State(s): State<AppState>,
    Extension(who): Extension<Principal>,
    Path((id, proc_id)): Path<(String, String)>,
    q: Q<RemoveQ>,
) -> Out {
    let force = query(q)?.force;
    check_id(&proc_id)?;
    let m = Message::ProcDelete {
        proc_id: proc_id.clone(),
        force,
    };
    match ask(&s, who, &id, m, step(&s)).await? {
        Message::ProcDeleted { killed, .. } => {
            Ok(Json(json!({"id": id, "proc_id": proc_id, "killed": killed})))
        }
        m => Err(unexpected(&m)),
    }
}
