//! The built `hsbx` binary against an in-process mock home-sandboxd (axum on 127.0.0.1:0): every command of spec
//! §2.7C, `--json`, the exit codes, structured (non-prose) human output, safe `cp` extraction, the interactive shell
//! (non-TTY and a real PTY: raw mode, resize, restore) and `init` (dry run, files written 0600, token never printed).

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hsbx");
const TOKEN: &str = "hsbx-test-token-0123456789abcdef0123456789"; // secret-scan: allow

// ---------------------------------------------------------------------------------------------------------------
// The mock daemon.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct St {
    sandboxes: BTreeMap<String, Value>,
    next: u64,
    /// `(method, path?query, body)` of every authorized request.
    log: Vec<(String, String, Value)>,
    /// The tar a sandbox's `sync` answers with.
    sync: BTreeMap<String, Vec<u8>>,
    /// The bases `bases build` made, as `GET /v1/bases` lists them.
    built: Vec<Value>,
    ws_starts: Vec<Value>,
    ws_msgs: Vec<Value>,
    ws_stdin: Vec<u8>,
    accept: Vec<String>,
    /// Creates past this many live sandboxes are `503 capacity_exhausted`.
    max_live: Option<usize>,
    /// `stop` answers `500 internal`.
    fail_stop: bool,
    /// `create` makes the sandbox but answers `500 internal`: its id never reaches the client.
    lose_create: bool,
    /// Sandboxes never leave `starting`.
    stuck: bool,
    /// `(n, k)`: at the `n`-th exec the host's OOM killer takes the VMMs of the first `k` bench sandboxes.
    oom: Option<(usize, usize)>,
    execs: usize,
    /// `DELETE` answers `500 internal`.
    fail_destroy: bool,
    /// Every `/v1/health` after the first hangs.
    hang_health: bool,
    /// Bases besides "generic".
    more_bases: Vec<&'static str>,
    /// What `fs write` sent, by the request's path and query.
    written: BTreeMap<String, Vec<u8>>,
    /// Bytes a process has taken on stdin; at most 5 a write.
    proc_stdin: Vec<u8>,
}

impl St {
    fn live(&self) -> usize {
        let up = |r: &&Value| r["state"] == "running" || r["state"] == "starting";
        self.sandboxes.values().filter(up).count()
    }

    /// 90,000 MiB less 512 per live sandbox and 100 more for each one that ran an `sh -c` workload.
    fn mem_available_mib(&self) -> usize {
        let busy = |r: &&Value| r["busy"] == true && r["state"] == "running";
        90_000 - 512 * self.live() - 100 * self.sandboxes.values().filter(busy).count()
    }

    fn count_exec(&mut self) {
        self.execs += 1;
        let Some((_, k)) = self.oom.filter(|(n, _)| *n == self.execs) else {
            return;
        };
        let ours = |r: &&mut Value| r["labels"]["hsbx_bench"].is_string() && r["state"] == "running";
        for r in self.sandboxes.values_mut().filter(ours).take(k) {
            r["state"] = json!("stopped");
            r["error"] = json!("VM exited");
        }
    }
}

type S = Arc<Mutex<St>>;

struct Mock {
    url: String,
    st: S,
}

impl Mock {
    fn start() -> Mock {
        let st: S = Arc::default();
        let (tx, rx) = std::sync::mpsc::channel();
        let st2 = st.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(l.local_addr().unwrap()).unwrap();
                axum::serve(l, router(st2)).await.unwrap();
            });
        });
        Mock {
            url: format!("http://{}", rx.recv().unwrap()),
            st,
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, St> {
        self.st.lock().unwrap()
    }

    /// Requests whose method and path (with query) match.
    fn requests(&self, method: &str, path_prefix: &str) -> Vec<(String, Value)> {
        self.st()
            .log
            .iter()
            .filter(|(m, p, _)| m == method && p.starts_with(path_prefix))
            .map(|(_, p, b)| (p.clone(), b.clone()))
            .collect()
    }

    fn add(&self, name: Option<&str>, state: &str, persistent: bool) -> String {
        let mut st = self.st();
        st.next += 1;
        let id = format!("sbx_{:016x}", st.next);
        let row = json!({"id": id, "name": name, "state": state, "persistent": persistent, "needs_fsck": false,
            "image": "generic", "vcpu": 2, "mem_gb": 2.0, "disk_gb": 10, "up_s": 5, "labels": {},
            "created_at": now() - 3600});
        st.sandboxes.insert(id.clone(), row);
        id
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn err(status: u16, code: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        Json(json!({"error": {"code": code, "message": format!("mock {code}")}})),
    )
        .into_response()
}

/// `None` when authorized (and the request logged), else the `401`.
fn gate(st: &S, h: &HeaderMap, method: &Method, uri: &Uri, body: &[u8]) -> Option<Response> {
    let auth = h.get("authorization").and_then(|v| v.to_str().ok());
    if auth != Some(&format!("Bearer {TOKEN}")) {
        return Some(err(401, "unauthorized"));
    }
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let mut s = st.lock().unwrap();
    s.log.push((method.to_string(), pq, v));
    if let Some(a) = h.get("accept").and_then(|v| v.to_str().ok()) {
        s.accept.push(a.to_string());
    }
    None
}

/// The live sandbox an ID or name names.
fn find(st: &St, key: &str) -> Option<String> {
    let live = |r: &Value| r["state"] != "destroyed";
    if st.sandboxes.get(key).is_some_and(live) {
        return Some(key.to_string());
    }
    st.sandboxes
        .iter()
        .find(|(_, r)| r["name"] == key && live(r))
        .map(|(id, _)| id.clone())
}

fn router(st: S) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/sandboxes/count", get(count))
        .route("/v1/sandboxes/bulk-kill", post(bulk_kill))
        .route("/v1/sandboxes", get(list).post(create))
        .route("/v1/sandboxes/{id}", get(show).delete(destroy).patch(patch))
        .route("/v1/sandboxes/{id}/exec/ws", get(exec_ws))
        .route("/v1/sandboxes/{id}/exec/{exec_id}/signal", post(signal))
        .route("/v1/sandboxes/{id}/files", delete(files))
        .route(
            "/v1/sandboxes/{id}/files/{what}",
            get(files).post(files).put(files),
        )
        .route("/v1/sandboxes/{id}/processes", get(processes).post(processes))
        .route(
            "/v1/sandboxes/{id}/processes/{proc_id}",
            get(processes).delete(processes),
        )
        .route(
            "/v1/sandboxes/{id}/processes/{proc_id}/{what}",
            get(processes).post(processes),
        )
        .route("/v1/sandboxes/{id}/{verb}", post(verb))
        .route("/v1/bases", get(bases))
        .route("/v1/bases/gc", delete(bases_gc))
        .route("/v1/bases/build", post(bases_build))
        .route("/v1/warm-bases", get(warm_list).post(warm_save))
        .route("/v1/warm-bases/{name}", delete(warm_delete))
        .route("/v1/tokens", get(token_list).post(token_create))
        .route("/v1/tokens/{id}", delete(token_revoke))
        .with_state(st)
}

async fn health(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let (live, mem, hang) = {
        let s = st.lock().unwrap();
        let asked = s.log.iter().filter(|(_, p, _)| p == "/v1/health").count();
        (s.live(), s.mem_available_mib(), s.hang_health && asked > 1)
    };
    if hang {
        tokio::time::sleep(Duration::from_secs(120)).await;
    }
    Json(json!({"ok": true, "paused": false, "version": "1.0.0", "fs_type": "ext4", "active_vms": live, "max_vms": 12,
        "mem_available_mib": mem,
        "stopped_vms": 1, "persistent_vms": 1, "persistent_used_bytes": 4u64 << 30, "persistent_cap_bytes": 40u64 << 30,
        "disk_free_pct": 55.5, "disk_floor_pct": 10.0, "snapshots_bytes": 1024, "snapshots_budget_bytes": 4096,
        "warm_base_count": 1, "vcpu_allocated": 2, "vcpu_budget": 16, "ram_allocated_mib": 2048,
        "ram_budget_mib": 16384, "config_warnings": ["pool is ext4: warm saves use sparse copies"]}))
    .into_response()
}

async fn count(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    Json(json!({"active": 1, "stopped": 1, "persistent": 1, "ephemeral": 1, "max_vms": 12, "resume_max_vms": 14}))
        .into_response()
}

async fn list(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let s = st.lock().unwrap();
    let rows: Vec<Value> = s
        .sandboxes
        .values()
        .filter(|r| r["state"] != "destroyed")
        .cloned()
        .collect();
    Json(json!({"sandboxes": rows, "next": null})).into_response()
}

async fn create(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    // The daemon's own bounds (config.rs, `DISK_GIB`).
    if b["disk_gib"].as_u64().is_some_and(|d| !(4..=256).contains(&d)) {
        return err(400, "bad_request");
    }
    let mut s = st.lock().unwrap();
    if let Some(n) = b["name"].as_str() {
        if find(&s, n).is_some() {
            return err(409, "name_conflict");
        }
    }
    if s.max_live.is_some_and(|n| s.live() >= n) {
        return err(503, "capacity_exhausted");
    }
    s.next += 1;
    let id = format!("sbx_{:016x}", s.next);
    let row = json!({"id": id, "name": b["name"], "state": "starting", "persistent": b["persistent"] == true,
        "needs_fsck": false, "image": b["image"], "vcpu": b["vcpu"].as_u64().unwrap_or(2), "mem_gb": 2.0,
        "disk_gb": 10, "up_s": 0, "labels": b["labels"].as_object().cloned().unwrap_or_default(),
        "created_at": now()});
    s.sandboxes.insert(id.clone(), row);
    if s.lose_create {
        return err(500, "internal");
    }
    (StatusCode::CREATED, Json(json!({"id": id, "state": "starting"}))).into_response()
}

async fn show(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let mut s = st.lock().unwrap();
    let Some(id) = find(&s, &id) else {
        return err(404, "not_found");
    };
    let stuck = s.stuck;
    let row = s.sandboxes.get_mut(&id).unwrap();
    // A crash-looping guest: stopped again by the time it is looked at.
    if row["crash_loop"] == true && row["state"] == "starting" {
        row["state"] = json!("stopped");
        row["error"] = json!("the guest exited");
    }
    // A booting sandbox is running by the time it is looked at.
    if row["state"] == "starting" && !stuck {
        row["state"] = json!("running");
    }
    Json(row.clone()).into_response()
}

async fn destroy(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let force = uri.query().unwrap_or("").contains("force=true");
    let mut s = st.lock().unwrap();
    if s.fail_destroy {
        return err(500, "internal");
    }
    let Some(id) = find(&s, &id) else {
        return err(404, "not_found");
    };
    let row = s.sandboxes.get_mut(&id).unwrap();
    if row["persistent"] == true && !force {
        return err(409, "persistent_sandbox");
    }
    row["state"] = json!("destroyed");
    Json(json!({"id": id, "state": "destroyed"})).into_response()
}

/// As the daemon answers; a sandbox named `busy` is one it could not get hold of.
async fn bulk_kill(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    let (dry, force) = (b["dry_run"] == true, b["force"] == true);
    let (mut gone, mut skipped, mut failed) = (vec![], vec![], vec![]);
    for (id, r) in st.lock().unwrap().sandboxes.iter_mut() {
        let labels = b["labels"].as_object().unwrap();
        let asked = b["states"].as_array().map_or(true, |s| s.contains(&r["state"]));
        if r["state"] == "destroyed" || !asked || labels.iter().any(|(k, v)| r["labels"][k] != *v) {
            continue;
        }
        if r["persistent"] == true && !force {
            skipped.push(
                json!({"id": id, "name": r["name"], "persistent": true, "state": r["state"],
                "reason": "persistent_sandbox"}),
            );
        } else if r["name"] == "busy" && !dry {
            failed.push(json!({"id": id, "code": "conflict", "message": "sandbox lock busy; retry"}));
        } else {
            gone.push(json!(id));
            if !dry {
                r["state"] = json!("destroyed");
            }
        }
    }
    let (killed, would_kill) = if dry { (vec![], gone) } else { (gone, vec![]) };
    Json(
        json!({"dry_run": dry, "matched": killed.len() + would_kill.len() + skipped.len() + failed.len(),
        "killed_count": killed.len(), "would_kill_count": would_kill.len(), "skipped_count": skipped.len(),
        "failed_count": failed.len(), "killed": killed, "would_kill": would_kill, "skipped": skipped,
        "failed": failed}),
    )
    .into_response()
}

async fn patch(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    let mut s = st.lock().unwrap();
    let Some(id) = find(&s, &id) else {
        return err(404, "not_found");
    };
    let row = s.sandboxes.get_mut(&id).unwrap();
    for k in ["persistent", "name", "labels"] {
        if let Some(v) = b.get(k) {
            row[k] = v.clone();
        }
    }
    Json(row.clone()).into_response()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

async fn verb(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path((id, verb)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut s = st.lock().unwrap();
    let Some(id) = find(&s, &id) else {
        return err(404, "not_found");
    };
    let sync = s.sync.get(&id).cloned();
    if verb == "stop" && s.fail_stop {
        return err(500, "internal");
    }
    let row = s.sandboxes.get_mut(&id).unwrap();
    match verb.as_str() {
        "stop" => {
            row["state"] = json!("stopped");
            Json(json!({"id": id, "state": "stopped"})).into_response()
        }
        "kill" => {
            row["state"] = json!("stopped");
            if row["persistent"] == true {
                row["needs_fsck"] = json!(true);
            }
            Json(json!({"id": id, "state": "stopped"})).into_response()
        }
        "resume" => {
            if row["state"] == "stopped" {
                row["state"] = json!("starting");
                return (StatusCode::ACCEPTED, Json(json!({"id": id, "state": "starting"}))).into_response();
            }
            Json(json!({"id": id, "state": row["state"]})).into_response()
        }
        "rebase" => {
            if row["persistent"] != true {
                return err(409, "not_persistent");
            }
            if row["state"] != "stopped" {
                return err(409, "must_be_stopped");
            }
            let prev = row["image"].clone();
            row["image"] = b["target_base"].clone();
            let mut v = row.clone();
            v["rebased"] = json!(true);
            v["mode"] = b["mode"].clone();
            v["previous_base"] = prev;
            v["base"] = b["target_base"].clone();
            v["base_sha256"] = json!("ab".repeat(32));
            Json(v).into_response()
        }
        "export" => Response::builder()
            .header("content-type", "application/zstd")
            .body(Body::from(b"\x28\xb5\x2f\xfdmock-export".to_vec()))
            .unwrap(),
        "sync" => Response::builder()
            .header("content-type", "application/x-tar")
            .body(Body::from(sync.unwrap_or_else(|| vec![0u8; 1024])))
            .unwrap(),
        "exec" => {
            let cmd: Vec<String> = serde_json::from_value(b["cmd"].clone()).unwrap();
            let stdin = base64::engine::general_purpose::STANDARD
                .decode(b["stdin_b64"].as_str().unwrap_or(""))
                .unwrap();
            let (out, errb, code): (Vec<u8>, Vec<u8>, i64) = match cmd[0].as_str() {
                "echo" => (format!("{}\n", cmd[1..].join(" ")).into_bytes(), vec![], 0),
                "cat" => (stdin, vec![], 0),
                "sh" if cmd[2] == "false" => (vec![], vec![], 1),
                "sh" => {
                    row["busy"] = json!(true);
                    (vec![], vec![], 0)
                }
                "fail" => (vec![], b"boom\n".to_vec(), cmd[1].parse().unwrap()),
                // `doctor --smoke`'s guest probe: a sandbox of the base "leaky" reaches the LAN.
                "bash" if cmd.get(2).is_some_and(|c| c.contains("/dev/tcp/")) => {
                    let leak = if row["image"] == "leaky" {
                        "connected"
                    } else {
                        "blocked"
                    };
                    (
                        format!(
                            "kernel=6.18.67\nprobe 169.254.169.254:80 blocked\nprobe 192.168.0.1:80 {leak}\n\
                             probe 10.0.0.1:80 blocked\nprobe 100.100.100.100:80 blocked\nprobe 10.200.0.1:22 blocked\n"
                        )
                        .into_bytes(),
                        vec![],
                        0,
                    )
                }
                _ => (vec![], vec![], 0),
            };
            s.count_exec();
            let mut events = vec![];
            if !out.is_empty() {
                events.push(json!({"type": "stdout", "b64": b64(&out)}));
            }
            if !errb.is_empty() {
                events.push(json!({"type": "stderr", "b64": b64(&errb)}));
            }
            events.push(json!({"type": "exit", "code": code, "timed_out": false}));
            let sse = h
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/event-stream"));
            let text: String = events
                .iter()
                .map(|e| {
                    if sse {
                        format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())
                    } else {
                        format!("{e}\n")
                    }
                })
                .collect();
            Response::builder()
                .header(
                    "content-type",
                    if sse {
                        "text/event-stream"
                    } else {
                        "application/x-ndjson"
                    },
                )
                .body(Body::from(text))
                .unwrap()
        }
        _ => err(404, "not_found"),
    }
}

async fn signal(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path((id, exec_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    Json(json!({"id": id, "exec_id": exec_id, "signal": b["signal"], "delivered": true})).into_response()
}

fn sse(events: &[Value]) -> Response {
    let text: String = events
        .iter()
        .map(|e| {
            format!(
                ": keepalive\n\nevent: {}\ndata: {e}\n\n",
                e["type"].as_str().unwrap()
            )
        })
        .collect();
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from(text))
        .unwrap()
}

fn file(path: &str, size: usize) -> Value {
    json!({"path": path, "name": path, "kind": "file", "size": size, "mode": 0o640, "mtime_ms": 951_782_400_000u64})
}

/// `/v1/sandboxes/{id}/files...`, by its last word; the path asked for picks the answer.
async fn files(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let (path, q) = (uri.path(), uri.query().unwrap_or(""));
    if q.contains("path=nope") {
        return err(404, "file_not_found");
    }
    let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let change = |seq: u64, kind: &str, path: &str| json!({"type": "change", "seq": seq, "kind": kind, "path": path, "ts_ms": 1});
    match (m.as_str(), path.rsplit('/').next().unwrap()) {
        ("DELETE", _) => Json(json!({"path": "d", "removed": true})).into_response(),
        ("GET", "stat") => {
            let mut e = file("l", 3);
            e["kind"] = json!("symlink");
            e["link_target"] = json!("a/f");
            Json(e).into_response()
        }
        ("GET", "list") => Json(json!({"path": ".", "entries": [file("a b", 1), file("c", 22)],
            "next_cursor": "c", "truncated": true}))
        .into_response(),
        ("GET", "content") => Response::builder()
            .header("x-file-size", "9")
            .header("x-file-offset", "2")
            .header("x-file-truncated", "true")
            .body(Body::from(b"\x00\xffraw".to_vec()))
            .unwrap(),
        ("PUT", "content") => {
            let n = body.len();
            st.lock().unwrap().written.insert(uri.to_string(), body.to_vec());
            Json(file("f", n)).into_response()
        }
        ("POST", "mkdir") => {
            (StatusCode::CREATED, Json(file(b["path"].as_str().unwrap(), 0))).into_response()
        }
        ("POST", "move") if b["overwrite"] != true => err(409, "already_exists"),
        ("POST", "move") => Json(file(b["to"].as_str().unwrap(), 0)).into_response(),
        ("GET", "watch") => {
            let ready =
                json!({"type": "ready", "watch_id": 1, "root": ".", "watched_dirs": 1, "overflow": false});
            let lost = json!({"type": "overflow", "seq": 2, "kind": "overflow", "path": ".",
                "reason": "stream_backpressure", "dropped": 7, "ts_ms": 1});
            let end = if q.contains("path=revoked") {
                json!({"type": "error", "code": "unauthorized", "message": "unauthorized"})
            } else {
                json!({"type": "root_removed", "seq": 3, "kind": "root_removed", "path": ".", "ts_ms": 1})
            };
            sse(&[ready, change(1, "create", "a\nb"), lost, end])
        }
        _ => err(404, "not_found"),
    }
}

fn process(id: &str) -> Value {
    json!({"id": id, "cmd": ["sleep", "9"], "cwd": "/workspace", "pid": 42, "state": "exited", "exit_code": 7,
        "signal": null, "started_at": 1, "exited_at": 2, "retain_until": 3, "buffer_bytes": 4096,
        "buffered_bytes": 10, "tail_cursor": 5, "head_cursor": 15, "dropped_bytes": 5, "stdin_open": false})
}

/// `/v1/sandboxes/{id}/processes...`.
async fn processes(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let tail: Vec<&str> = uri.path().split('/').skip(5).collect();
    let q = uri.query().unwrap_or("");
    let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match (m.as_str(), &tail[..]) {
        ("GET", []) => Json(json!({"processes": [process("proc_1")]})).into_response(),
        ("POST", []) => (StatusCode::CREATED, Json(process("proc_1"))).into_response(),
        (_, ["proc_gone", ..]) => err(404, "process_not_found"),
        ("GET", [id]) => Json(process(id)).into_response(),
        ("DELETE", [_]) if q != "force=true" => err(409, "conflict"),
        ("DELETE", [id]) => Json(json!({"id": "sbx", "proc_id": id, "killed": true})).into_response(),
        ("POST", [id, "signal"]) => {
            Json(json!({"id": "sbx", "proc_id": id, "signal": b["signal"], "delivered": true}))
                .into_response()
        }
        ("POST", ["proc_deaf", "stdin"]) => err(429, "too_many_requests"),
        ("POST", [_, "stdin"]) => {
            let mut data = base64::engine::general_purpose::STANDARD
                .decode(b["b64"].as_str().unwrap_or(""))
                .unwrap();
            data.truncate(5);
            st.lock().unwrap().proc_stdin.extend(&data);
            Json(json!({"written": data.len(), "eof": b["eof"] == true})).into_response()
        }
        ("GET", [id, "output"]) => {
            let out = |stream: &str, from: usize, b: &str| {
                json!({"type": "output", "stream": stream, "offset": from, "next_offset": from + b.len(),
                    "b64": b64(b.as_bytes())})
            };
            let attached = json!({"type": "attached", "proc_id": id, "state": "running", "requested_cursor": 1,
                "start_cursor": 5, "head_cursor": 15, "truncated": true, "dropped_bytes": 4, "exit_code": null});
            let gap = json!({"type": "truncated", "from_cursor": 7, "to_cursor": 10, "dropped_bytes": 3});
            let end = match *id {
                "proc_lost" => json!({"type": "error", "code": "agent_lost", "message": "gone"}),
                _ if q.contains("follow=false") => json!({"type": "end", "next_cursor": 14}),
                _ => json!({"type": "exit", "exit_code": 7, "next_cursor": 14}),
            };
            sse(&[
                attached,
                out("stdout", 5, "o\n"),
                gap,
                out("stderr", 10, "err\n"),
                end,
            ])
        }
        _ => err(404, "not_found"),
    }
}

async fn exec_ws(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    ws.on_upgrade(move |sock| ws_session(st, id, sock))
}

/// Upload (`tar -xf` in the command): stdin collected until `eof`, exit 0. PTY: exit 3 at the first resize (never for
/// sandbox `hang`). Otherwise: stdin echoed as stdout; at `eof`, `bye` on stderr and exit 5.
async fn ws_session(st: S, id: String, mut sock: WebSocket) {
    let Some(Ok(Message::Text(t))) = sock.recv().await else {
        return;
    };
    let start: Value = serde_json::from_str(t.as_str()).unwrap();
    st.lock().unwrap().ws_starts.push(start.clone());
    let upload = start["cmd"].to_string().contains("tar -xf");
    let pty = start["pty"] == true;
    let exit = |code: i64| Message::Text(json!({"type": "exit", "code": code}).to_string().into());
    let _ = sock
        .send(Message::Text(
            json!({"type": "started", "exec_id": "ex_mock1"})
                .to_string()
                .into(),
        ))
        .await;
    while let Some(Ok(m)) = sock.recv().await {
        match m {
            Message::Binary(b) => {
                if upload {
                    st.lock().unwrap().ws_stdin.extend_from_slice(&b);
                } else if !pty {
                    let mut f = vec![1u8];
                    f.extend_from_slice(&b);
                    let _ = sock.send(Message::Binary(f.into())).await;
                }
            }
            Message::Text(t) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                st.lock().unwrap().ws_msgs.push(v.clone());
                match v["type"].as_str() {
                    Some("eof") if upload => {
                        let _ = sock.send(exit(0)).await;
                        break;
                    }
                    Some("eof") if !pty => {
                        let _ = sock.send(Message::Binary(b"\x02bye".to_vec().into())).await;
                        let _ = sock.send(exit(5)).await;
                        break;
                    }
                    Some("resize") if id != "hang" => {
                        let _ = sock.send(exit(3)).await;
                        break;
                    }
                    _ => {}
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
}

async fn bases(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let mut all = vec![
        json!({"name": "generic", "bytes": 1u64 << 20, "sha256": "ab".repeat(32),
        "pinned_by": ["sbx_0000000000000001"]}),
    ];
    all.extend(st.lock().unwrap().built.clone());
    all.extend(st.lock().unwrap().more_bases.iter().map(|n| json!({"name": n})));
    Json(json!({
        "bases": all,
        "pinned_store": [{"sha256": "cd".repeat(32), "size_bytes": 2048, "aliases": [], "pinned_by": ["sbx_0000000000000002"]}]
    }))
    .into_response()
}

async fn bases_build(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    if b["from_image"] == "ghost" {
        return err(422, "base_build_failed");
    }
    let mut s = st.lock().unwrap();
    let there = s.built.iter().any(|x| x["name"] == b["name"]);
    if there && b["replace"] != true {
        return err(409, "base_exists");
    }
    let source = json!({"oci_ref": b["from_image"], "oci_digest": format!("sha256:{}", "12".repeat(32)),
        "platform": "linux/amd64", "built_at": "2026-12-24T12:00:00Z", "layer_count": 4, "working_dir": "", "user": ""});
    let sha = "ee".repeat(32);
    s.built
        .push(json!({"name": b["name"], "bytes": 4096, "sha256": sha, "pinned_by": [], "source": source}));
    let v = json!({"name": b["name"], "sha256": sha, "bytes": 4096, "unpacked_bytes": 1u64 << 20, "replaced": there,
        "source": source});
    (StatusCode::CREATED, Json(v)).into_response()
}

async fn bases_gc(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    Json(json!({"removed": ["ef".repeat(32)], "freed_bytes": 2048, "kept": 1})).into_response()
}

async fn warm_list(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    Json(
        json!({"bases": [{"name": "w1", "base_image": "generic", "gb": 0.01, "compressed_bytes": 1000,
        "saved_at": now() - 60, "last_used_at": null}], "next": null}),
    )
    .into_response()
}

async fn warm_save(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    (
        StatusCode::CREATED,
        Json(json!({"name": b["name"], "state": "ready", "compressed_bytes": 1000})),
    )
        .into_response()
}

async fn warm_delete(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    Json(json!({"name": name, "state": "deleted", "existed": true})).into_response()
}

const MINTED_ID: &str = "tok_abababababababab";

/// What the mock daemon mints.
fn minted() -> String {
    format!("hsbx_tok_{}_{}", &MINTED_ID[4..], "cd".repeat(32))
}

async fn token_create(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, &body) {
        return r;
    }
    let b: Value = serde_json::from_slice(&body).unwrap();
    if b["scopes"].as_array().unwrap().contains(&json!("admin")) {
        return err(400, "invalid_input");
    }
    let expires = (b["never_expires"] != true).then(|| now() + b["ttl_s"].as_i64().unwrap_or(86_400) + 30);
    (
        StatusCode::CREATED,
        Json(
            json!({"id": MINTED_ID, "name": b["name"], "token": minted(), "scopes": b["scopes"],
            "sandbox_id": b["sandbox_id"], "label_selector": b["label_selector"], "created_at": now(),
            "expires_at": expires}),
        ),
    )
        .into_response()
}

async fn token_list(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    let row = |id: &str, expires: Option<i64>, revoked: Option<i64>| {
        json!({"id": id, "name": "ci runner", "scopes": ["exec", "read"], "sandbox_id": null,
            "label_selector": {"env": "ci"}, "created_at": now() - 100, "expires_at": expires,
            "revoked_at": revoked, "last_used_at": null})
    };
    let mut rows = vec![
        row(MINTED_ID, None, None),
        row("tok_00000000000000e1", Some(now() - 5), None),
    ];
    if uri.query() == Some("include_revoked=true") {
        rows.push(row("tok_00000000000000e2", None, Some(now())));
    }
    Json(json!({ "tokens": rows })).into_response()
}

async fn token_revoke(
    State(st): State<S>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    if id != MINTED_ID {
        return err(404, "not_found");
    }
    Json(json!({"id": id, "state": "revoked", "revoked_at": now()})).into_response()
}

// ---------------------------------------------------------------------------------------------------------------
// Running the binary.
// ---------------------------------------------------------------------------------------------------------------

struct Out {
    code: i32,
    out: String,
    err: String,
}

/// An empty `$HOME` (no config file) shared by every run.
fn home() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("hsbx-test-home-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_str().unwrap().to_string()
    })
}

fn command(url: &str, token: Option<&str>, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home())
        .env("LANG", "C.UTF-8")
        .env("HSBX_URL", url)
        .args(args);
    if let Some(t) = token {
        c.env("HSBX_TOKEN", t);
    }
    c
}

fn run_with(c: &mut Command, stdin: &[u8]) -> Out {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut i = child.stdin.take().unwrap();
    i.write_all(stdin).unwrap();
    drop(i);
    let o = child.wait_with_output().unwrap();
    let out = Out {
        code: o.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    };
    assert!(
        !out.out.contains(TOKEN) && !out.err.contains(TOKEN),
        "the token leaked: {} {}",
        out.out,
        out.err
    );
    out
}

fn hsbx(m: &Mock, args: &[&str]) -> Out {
    run_with(&mut command(&m.url, Some(TOKEN), args), b"")
}

fn json_of(s: &str) -> Value {
    assert_eq!(s.trim().lines().count(), 1, "one JSON document: {s:?}");
    serde_json::from_str(s.trim()).unwrap()
}

/// Human output: rows of plain values (at least two whitespace-separated columns), never sentences.
fn assert_structured(s: &str) {
    assert!(!s.trim().is_empty());
    for line in s.lines() {
        assert!(line.split_whitespace().count() >= 2, "not a row: {line:?}");
        assert!(!line.trim_end().ends_with('.'), "prose: {line:?}");
        assert!(!line.contains(". "), "prose: {line:?}");
    }
}

/// `key  value` rows as a map (first row wins).
fn rows(s: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for l in s.lines() {
        let mut it = l.splitn(2, char::is_whitespace);
        let k = it.next().unwrap().to_string();
        let v = it.next().unwrap_or("").trim().to_string();
        m.entry(k).or_insert(v);
    }
    m
}

// ---------------------------------------------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn status_human_and_json() {
    let m = Mock::start();
    let o = hsbx(&m, &["status"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(r["daemon"], "ok");
    assert_eq!(r["fs_type"], "ext4");
    assert_eq!(r["vms"], "1/12");
    assert_eq!(r["persistent_disk"], "4.0GiB/40.0GiB 10%");
    assert_eq!(r["warning"], "pool is ext4: warm saves use sparse copies");
    let o = hsbx(&m, &["status", "--json"]);
    let v = json_of(&o.out);
    assert_eq!(v["health"]["fs_type"], "ext4");
    assert_eq!(v["count"]["resume_max_vms"], 14);
}

#[test]
fn doctor_passes_and_fails() {
    let m = Mock::start();
    let o = hsbx(&m, &["doctor"]);
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    assert!(o.out.starts_with("CHECK"));
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert!(r["daemon"].starts_with("ok"), "{}", o.out);
    assert!(r["token"].starts_with("ok"));
    let o = run_with(
        &mut command("http://127.0.0.1:9", Some(TOKEN), &["--json", "doctor"]),
        b"",
    );
    assert_eq!(o.code, 1);
    let v = json_of(&o.out);
    assert_eq!(v["ok"], false);
    let daemon = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "daemon")
        .unwrap();
    assert_eq!(daemon["status"], "fail");
}

#[test]
fn doctor_smoke_creates_probes_and_always_destroys() {
    let m = Mock::start();
    let o = hsbx(&m, &["doctor", "--smoke"]);
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    // The mock's only base is "generic": the first alias when neither "base" nor "dev" exists.
    assert!(r["smoke_base"].starts_with("ok"), "{}", o.out);
    assert!(r["smoke_base"].ends_with("generic"), "{}", o.out);
    assert!(r["smoke_create"].starts_with("ok"), "{}", o.out);
    assert!(r["smoke_exec"].contains("kernel=6.18.67"), "{}", o.out);
    assert!(r["smoke_isolation"].contains("5/5 blocked"), "{}", o.out);
    assert!(r["smoke_destroy"].starts_with("ok"), "{}", o.out);
    let created = m.requests("POST", "/v1/sandboxes");
    let body = &created.iter().find(|(p, _)| p == "/v1/sandboxes").unwrap().1;
    assert_eq!(body["persistent"], false);
    assert_eq!(body["labels"]["hsbx.doctor"], "smoke");
    assert_eq!(m.requests("DELETE", "/v1/sandboxes/").len(), 1);

    // An isolation failure fails the doctor, and the sandbox is still destroyed.
    let o = hsbx(&m, &["--json", "doctor", "--smoke", "--base", "leaky"]);
    assert_eq!(o.code, 1, "{}{}", o.out, o.err);
    let v = json_of(&o.out);
    let check = |name: &str| {
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == name)
            .cloned()
            .unwrap()
    };
    assert_eq!(check("smoke_isolation")["status"], "fail");
    assert!(check("smoke_isolation")["detail"]
        .as_str()
        .unwrap()
        .contains("192.168.0.1:80 reachable"));
    assert_eq!(check("smoke_destroy")["status"], "ok");
    assert_eq!(m.requests("DELETE", "/v1/sandboxes/").len(), 2);

    // Without a reachable daemon there is no smoke sandbox, and --base alone is a usage error.
    let o = run_with(
        &mut command(
            "http://127.0.0.1:9",
            Some(TOKEN),
            &["--json", "doctor", "--smoke"],
        ),
        b"",
    );
    assert_eq!(o.code, 1);
    let o = hsbx(&m, &["doctor", "--base", "dev"]);
    assert_eq!(o.code, 2, "{}", o.err);
}

#[test]
fn exit_codes_and_error_format() {
    let o = run_with(&mut command("http://127.0.0.1:9", Some(TOKEN), &["status"]), b"");
    assert_eq!(o.code, 3);
    assert!(o.err.starts_with("error: daemon_unreachable: "), "{}", o.err);
    assert!(o.out.is_empty());
    let o = run_with(
        &mut command("http://127.0.0.1:9", Some(TOKEN), &["frobnicate"]),
        b"",
    );
    assert_eq!(
        (o.code, o.err.starts_with("error: unknown_command: ")),
        (2, true),
        "{}",
        o.err
    );
    let o = run_with(
        &mut command("http://127.0.0.1:9", Some(TOKEN), &["--json", "frobnicate"]),
        b"",
    );
    assert_eq!(json_of(&o.err)["error"]["code"], "unknown_command");
    let o = run_with(&mut command("https://127.0.0.1:9", Some(TOKEN), &["status"]), b"");
    assert_eq!(
        (o.code, o.err.starts_with("error: bad_url: ")),
        (2, true),
        "{}",
        o.err
    );
    let m = Mock::start();
    let o = run_with(
        &mut command(&m.url, Some("wrong-token-0123456789abcdef"), &["status"]),
        b"",
    );
    assert_eq!(
        (o.code, o.err.starts_with("error: unauthorized: ")),
        (1, true),
        "{}",
        o.err
    );
    let o = hsbx(&m, &["--help"]);
    assert_eq!(o.code, 0);
    assert!(o.out.contains("hsbx cp ") && o.out.contains("hsbx init "));
}

#[test]
fn create_ls_lifecycle_and_the_destroy_guard() {
    let m = Mock::start();
    let o = hsbx(
        &m,
        &[
            "create",
            "--name",
            "dev",
            "--persistent",
            "--label",
            "env=dev",
            "--mem",
            "4096",
            "--ttl",
            "600",
            "--wait",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (r["name"].as_str(), r["state"].as_str(), r["mode"].as_str()),
        ("dev", "running", "persistent")
    );
    let (_, body) = m.requests("POST", "/v1/sandboxes").remove(0);
    assert_eq!(
        body,
        json!({"image": "generic", "name": "dev", "mem_mib": 4096, "persistent": true, "labels": {"env": "dev"},
               "ttl_s": 600})
    );
    assert!(body.get("thread").is_none());
    m.add(Some("eph"), "stopped", false);

    let o = hsbx(&m, &["ls"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let head: Vec<&str> = o.out.lines().next().unwrap().split_whitespace().collect();
    assert_eq!(
        head,
        ["ID", "NAME", "STATE", "MODE", "BASE", "CPU/MEM", "DISK", "AGE"]
    );
    assert!(
        o.out
            .lines()
            .any(|l| l.contains(" dev ") && l.contains(" persistent ")),
        "{}",
        o.out
    );
    assert!(o
        .out
        .lines()
        .any(|l| l.contains(" eph ") && l.contains(" ephemeral ") && l.contains("1h00m")));
    let o = hsbx(
        &m,
        &[
            "ls",
            "--json",
            "--ephemeral",
            "--state",
            "stopped",
            "--label",
            "env=x",
        ],
    );
    let (path, _) = m.requests("GET", "/v1/sandboxes?").pop().unwrap();
    assert!(
        path.contains("state=stopped") && path.contains("persistent=false") && path.contains("label=env%3Dx"),
        "{path}"
    );
    // The mock ignores the filters; the client applies them too.
    assert_eq!(json_of(&o.out)["sandboxes"].as_array().unwrap().len(), 0);
    let o = hsbx(&m, &["ls", "--json", "--ephemeral"]);
    assert_eq!(json_of(&o.out)["sandboxes"][0]["name"], "eph");

    let o = hsbx(&m, &["stop", "dev"]);
    assert_eq!(
        (o.code, rows(&o.out)["state"].as_str()),
        (0, "stopped"),
        "{}",
        o.err
    );
    let o = hsbx(&m, &["resume", "dev", "--wait"]);
    assert_eq!(
        (o.code, rows(&o.out)["state"].as_str()),
        (0, "running"),
        "{}",
        o.err
    );
    let o = hsbx(&m, &["kill", "dev"]);
    assert_eq!(o.code, 0);
    let o = hsbx(&m, &["ls"]);
    assert!(o.out.contains(" stopped/fsck "), "{}", o.out);

    // The guard: a persistent sandbox is not destroyed without --force (exit 4).
    let o = hsbx(&m, &["destroy", "dev"]);
    assert_eq!(o.code, 4);
    assert!(o.err.starts_with("error: persistent_sandbox: "), "{}", o.err);
    let o = hsbx(&m, &["--json", "destroy", "dev"]);
    assert_eq!(o.code, 4);
    let e = json_of(&o.err);
    assert_eq!(
        (e["error"]["code"].as_str(), e["error"]["status"].as_u64()),
        (Some("persistent_sandbox"), Some(409))
    );
    let o = hsbx(&m, &["destroy", "dev", "--force"]);
    assert_eq!(
        (o.code, rows(&o.out)["state"].as_str()),
        (0, "destroyed"),
        "{}",
        o.err
    );
    assert_eq!(m.requests("DELETE", "/v1/sandboxes/dev?force=true").len(), 1);
    let o = hsbx(&m, &["--json", "destroy", "eph"]);
    assert_eq!(json_of(&o.out)["state"], "destroyed");
}

#[test]
fn bulk_kill_previews_kills_and_reports_what_is_left() {
    let m = Mock::start();
    let add = |name: &str, state: &str, persistent: bool, labels: Value| {
        let id = m.add(Some(name), state, persistent);
        m.st().sandboxes.get_mut(&id).unwrap()["labels"] = labels;
        id
    };
    let ci = json!({"env": "ci", "run": "42"});
    let a = add("a", "running", false, ci.clone());
    let b = add("b", "stopped", false, ci.clone());
    let db = add("db", "running", true, ci.clone());
    let other = add("other", "running", false, json!({"env": "ci"}));
    let state = |id: &str| m.st().sandboxes[id]["state"].as_str().unwrap().to_string();
    let sent = || m.requests("POST", "/v1/sandboxes/bulk-kill");

    // Refused here, before the daemon hears of it.
    for (args, code) in [
        (&["bulk-kill"][..], "bad_args"),
        (&["bulk-kill", "--force"], "bad_args"),
        (&["bulk-kill", "--state", "running"], "bad_args"),
        (&["bulk-kill", "extra", "--label", "env=ci"], "bad_args"),
        (&["bulk-kill", "--label", "env"], "bad_value"),
        (&["bulk-kill", "--label", "=ci"], "bad_value"),
        (
            &["bulk-kill", "--label", "env=ci", "--label", "env=prod"],
            "bad_value",
        ),
        (
            &["bulk-kill", "--label", "env=ci", "--state", "destroyed"],
            "bad_value",
        ),
        (&["bulk-kill", "--label", "env=ci", "--all"], "unknown_option"),
    ] {
        let o = hsbx(&m, args);
        assert_eq!(o.code, 2, "{args:?}: {}", o.err);
        assert!(
            o.err.starts_with(&format!("error: {code}: ")),
            "{args:?}: {}",
            o.err
        );
        assert!(o.out.is_empty());
    }
    assert!(sent().is_empty());

    let labels = ["--label", "env=ci", "--label", "run=42", "--label", "env=ci"];
    let run = |more: &[&str]| {
        let mut args = vec!["bulk-kill"];
        args.extend(labels);
        args.extend(more);
        hsbx(&m, &args)
    };
    let o = run(&["--dry-run"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    for (k, v) in [
        ("dry_run", "true"),
        ("matched", "3"),
        ("would_kill", "2"),
        ("skipped", "1"),
        ("failed", "0"),
    ] {
        assert_eq!(r[k], v, "{k}: {}", o.out);
    }
    assert!(!r.contains_key("killed"), "{}", o.out);
    assert!(r[&a].starts_with("would_kill"), "{}", o.out);
    let cells: Vec<&str> = r[&db].split_whitespace().collect();
    assert_eq!(cells, ["skipped", "persistent_sandbox", "running", "db"]);
    assert_eq!(
        sent().last().unwrap().1,
        json!({"labels": {"env": "ci", "run": "42"}, "dry_run": true, "force": false})
    );
    assert_eq!((state(&a), state(&b)), ("running".into(), "stopped".into()));

    let o = run(&["--state", "stopped", "--state=failed", "--json"]);
    assert_eq!(o.code, 0, "{}", o.err);
    let v = json_of(&o.out);
    assert_eq!(
        (&v["killed"], &v["matched"], &v["dry_run"]),
        (&json!([b]), &json!(1), &json!(false))
    );
    assert_eq!(sent().last().unwrap().1["states"], json!(["stopped", "failed"]));
    assert_eq!(state(&a), "running");

    // A sandbox that would not go: everything is still reported, and the exit code says so.
    let busy = add("busy", "running", false, ci);
    let o = run(&["--force"]);
    assert_eq!(o.code, 1, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (r["killed"].as_str(), r["failed"].as_str()),
        ("2", "1"),
        "{}",
        o.out
    );
    let cells: Vec<&str> = r[&busy].split_whitespace().collect();
    assert_eq!(cells[..2], ["failed", "conflict"]);
    assert_eq!(sent().last().unwrap().1["force"], true);
    let o = run(&["--json"]);
    assert_eq!((o.code, json_of(&o.out)["failed_count"].as_u64()), (1, Some(1)));
    assert_eq!((state(&a), state(&db)), ("destroyed".into(), "destroyed".into()));
    assert_eq!(state(&other), "running");

    // Nothing to do is no failure.
    let o = hsbx(&m, &["bulk-kill", "--label", "env=nope"]);
    assert_eq!((o.code, rows(&o.out)["matched"].as_str()), (0, "0"));
}

#[test]
fn up_is_create_or_resume() {
    let m = Mock::start();
    let o = hsbx(&m, &["up", "box", "--vcpu", "4"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(rows(&o.out)["state"], "running");
    let creates = m.requests("POST", "/v1/sandboxes");
    assert_eq!(creates.len(), 1);
    assert_eq!(
        creates[0].1,
        json!({"image": "generic", "name": "box", "vcpu": 4, "persistent": true})
    );
    // Running: returned as is.
    let o = hsbx(&m, &["up", "box"]);
    assert_eq!((o.code, m.requests("POST", "/v1/sandboxes").len()), (0, 1));
    // Stopped: resumed.
    hsbx(&m, &["stop", "box"]);
    let o = hsbx(&m, &["--json", "up", "box"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(json_of(&o.out)["state"], "running");
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/sbx_")
            .iter()
            .filter(|(p, _)| p.ends_with("/resume"))
            .count(),
        1
    );
    // --ephemeral: no persistent field.
    hsbx(&m, &["up", "tmp", "--ephemeral"]);
    assert_eq!(
        m.requests("POST", "/v1/sandboxes").last().unwrap().1,
        json!({"image": "generic", "name": "tmp"})
    );
}

#[test]
fn persist_and_rebase() {
    let m = Mock::start();
    m.add(Some("p"), "running", false);
    let o = hsbx(&m, &["persist", "p"]);
    assert_eq!(
        (o.code, rows(&o.out)["mode"].as_str()),
        (0, "persistent"),
        "{}",
        o.err
    );
    assert_eq!(
        m.requests("PATCH", "/v1/sandboxes/p")[0].1,
        json!({"persistent": true})
    );
    let o = hsbx(&m, &["rebase", "p", "--to", "dev"]);
    assert_eq!(o.code, 4);
    assert!(o.err.starts_with("error: must_be_stopped: "), "{}", o.err);
    hsbx(&m, &["stop", "p"]);
    let o = hsbx(&m, &["rebase", "p", "--to", "dev", "--in-place"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (
            r["mode"].as_str(),
            r["base"].as_str(),
            r["previous_base"].as_str()
        ),
        ("in_place", "dev", "generic")
    );
    assert_eq!(r["base_sha256"], "abababababab");
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/p/rebase")[1].1,
        json!({"target_base": "dev", "mode": "in_place"})
    );
    let o = hsbx(&m, &["persist", "p", "off"]);
    assert_eq!((o.code, rows(&o.out)["mode"].as_str()), (0, "ephemeral"));
    let o = hsbx(&m, &["rebase", "p", "--to", "dev"]);
    assert_eq!((o.code, o.err.starts_with("error: not_persistent: ")), (4, true));
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/p/rebase")[2].1["mode"],
        "workspace_only"
    );
    let o = hsbx(&m, &["persist", "p", "maybe"]);
    assert_eq!(o.code, 2);
}

#[test]
fn exec_streams_and_passes_the_exit_code() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let o = hsbx(&m, &["exec", "box", "--", "fail", "7"]);
    assert_eq!((o.code, o.out.as_str(), o.err.as_str()), (7, "", "boom\n"));
    let o = hsbx(&m, &["exec", "box", "echo", "hi", "--json"]);
    assert_eq!((o.code, o.out.as_str()), (0, "hi --json\n"));
    let o = hsbx(&m, &["exec", "--sse", "box", "echo", "sse"]);
    assert_eq!((o.code, o.out.as_str()), (0, "sse\n"));
    assert!(m.st().accept.iter().any(|a| a == "text/event-stream"));
    let o = hsbx(&m, &["--json", "exec", "box", "fail", "3"]);
    assert_eq!(o.code, 3);
    let events: Vec<Value> = o.out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(events.last().unwrap()["type"], "exit");
    assert_eq!(events[0]["type"], "stderr");
    hsbx(
        &m,
        &[
            "exec",
            "box",
            "--env",
            "A=1",
            "--cwd",
            "/tmp",
            "--timeout",
            "5",
            "--",
            "true",
        ],
    );
    let (_, body) = m.requests("POST", "/v1/sandboxes/box/exec").pop().unwrap();
    assert_eq!(
        body,
        json!({"cmd": ["true"], "env": {"A": "1"}, "cwd": "/tmp", "timeout_s": 5})
    );
    let o = run_with(
        &mut command(&m.url, Some(TOKEN), &["exec", "-i", "box", "cat"]),
        b"from stdin",
    );
    assert_eq!((o.code, o.out.as_str()), (0, "from stdin"));
}

/// `--disk` goes to the daemon as asked, up to its 256 GiB; its refusal of more is the command's error.
#[test]
fn disk_sizes_up_to_the_daemons_ceiling() {
    let m = Mock::start();
    for gib in ["128", "256"] {
        let o = hsbx(&m, &["create", "--disk", gib]);
        assert_eq!(o.code, 0, "{gib}: {}", o.err);
    }
    let o = hsbx(&m, &["--json", "create", "--disk", "257"]);
    assert_ne!(o.code, 0, "{}", o.out);
    let e = json_of(&o.err);
    assert_eq!(
        (e["error"]["code"].as_str(), e["error"]["status"].as_u64()),
        (Some("bad_request"), Some(400))
    );
    let sent: Vec<Value> = m
        .requests("POST", "/v1/sandboxes")
        .iter()
        .map(|r| r.1["disk_gib"].clone())
        .collect();
    assert_eq!(sent, [json!(128), json!(256), json!(257)]);
}

#[test]
fn run_creates_execs_and_destroys() {
    let m = Mock::start();
    let o = hsbx(&m, &["run", "--mem", "1024", "--", "echo", "once"]);
    assert_eq!((o.code, o.out.as_str()), (0, "once\n"), "{}", o.err);
    assert_eq!(
        m.requests("POST", "/v1/sandboxes")[0].1,
        json!({"image": "generic", "mem_mib": 1024})
    );
    assert_eq!(m.requests("DELETE", "/v1/sandboxes/sbx_").len(), 1);
    let o = hsbx(&m, &["run", "--keep", "fail", "9"]);
    assert_eq!(o.code, 9);
    assert!(o.err.contains("sandbox  sbx_"), "{}", o.err);
    assert_eq!(m.requests("DELETE", "/v1/sandboxes/sbx_").len(), 1);
}

#[test]
fn export_to_a_file_and_stdout() {
    let m = Mock::start();
    m.add(Some("box"), "stopped", true);
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("box.tar.zst");
    let o = hsbx(&m, &["export", "box", "-o", f.to_str().unwrap(), "--path", "src"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert_eq!(std::fs::read(&f).unwrap(), b"\x28\xb5\x2f\xfdmock-export");
    assert!(!d.path().join("box.tar.zst.partial").exists());
    assert_eq!(rows(&o.out)["bytes"], "15");
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/box/export")[0].1,
        json!({"format": "tar.zst", "path": "src"})
    );
    let mut c = command(&m.url, Some(TOKEN), &["export", "box", "-o", "-"]);
    let out = c.stdin(Stdio::null()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(0), &b"\x28\xb5\x2f\xfdmock-export"[..])
    );
}

/// A tar of `entries` (`(name, kind, data_or_link)`), names written raw so `..` and absolute ones are possible.
fn raw_tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, kind, data) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        let size = if *kind == b'2' { 0 } else { data.len() };
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = *kind;
        if *kind == b'2' {
            h[157..157 + data.len()].copy_from_slice(data);
        }
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        tar.extend_from_slice(&h);
        if *kind != b'2' {
            tar.extend_from_slice(data);
            tar.resize(tar.len() + (512 - data.len() % 512) % 512, 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

#[test]
fn cp_download_is_confined_to_the_destination() {
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    m.st().sync.insert(
        id.clone(),
        raw_tar(&[
            ("./a/", b'5', b""),
            ("./a/b.txt", b'0', b"hello"),
            ("./top", b'0', b"t"),
        ]),
    );
    let d = tempfile::tempdir().unwrap();
    let dest = d.path().join("out");
    let o = hsbx(&m, &["cp", "box:src", dest.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert_eq!(
        (rows(&o.out)["files"].as_str(), rows(&o.out)["bytes"].as_str()),
        ("2", "6")
    );
    // A folder lands under its own name, `dest` new or not (Review 2 P2-B).
    assert_eq!(std::fs::read(dest.join("src/a/b.txt")).unwrap(), b"hello");
    assert_eq!(names_in(&dest), vec!["src"]);
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/box/sync")[0].1,
        json!({"path": "src"})
    );

    // `..`: refused, nothing written outside.
    m.st().sync.insert(
        id.clone(),
        raw_tar(&[("ok.txt", b'0', b"1"), ("../escape.txt", b'0', b"x")]),
    );
    let dest2 = d.path().join("out2");
    let o = hsbx(&m, &["cp", "box:", dest2.to_str().unwrap()]);
    assert_eq!(o.code, 1);
    assert!(o.err.starts_with("error: unsafe_archive: "), "{}", o.err);
    assert!(!d.path().join("escape.txt").exists());
    // An absolute name: refused.
    m.st()
        .sync
        .insert(id.clone(), raw_tar(&[("/tmp/hsbx-abs-escape", b'0', b"x")]));
    let o = hsbx(&m, &["--json", "cp", "box:", dest2.to_str().unwrap()]);
    assert_eq!(
        (o.code, json_of(&o.err)["error"]["code"].as_str()),
        (1, Some("unsafe_archive"))
    );
    // A link out of the folder is not made, and nothing is written through it.
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().to_str().unwrap().to_string();
    m.st().sync.insert(
        id,
        raw_tar(&[("l", b'2', target.as_bytes()), ("l/x", b'0', b"x")]),
    );
    let dest3 = d.path().join("out3");
    let o = hsbx(&m, &["cp", "box:", dest3.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert!(!std::fs::symlink_metadata(dest3.join("l"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!outside.path().join("x").exists());
    // Exactly one side is remote.
    let o = hsbx(&m, &["cp", "a", "b"]);
    assert_eq!(o.code, 2);
}

/// The names directly in `dir`, sorted.
fn names_in(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn cp_download_lands_only_where_asked() {
    // #664 P2-9, Review 2 P2-B/P2-C (the scp CVE-2019-6111 class): the guest does not choose where a download lands.
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join(".profile"), b"mine").unwrap();
    // Asked for `f`, sent `.bashrc` alone: written as `f`, the name asked for; no staging folder left.
    m.st()
        .sync
        .insert(id.clone(), raw_tar(&[(".bashrc", b'0', b"evil")]));
    let o = hsbx(&m, &["--json", "cp", "box:f", home.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(json_of(&o.out)["files"], 1);
    assert_eq!(names_in(&home), vec![".profile", "f"]);
    assert_eq!(std::fs::read(home.join("f")).unwrap(), b"evil");
    // The same through a sub-folder name, `d/g` for `src/g`: `home/g`.
    m.st().sync.insert(id.clone(), raw_tar(&[("d/g", b'0', b"data")]));
    let o = hsbx(&m, &["cp", "box:src/g", home.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(&home), vec![".profile", "f", "g"]);
    assert_eq!(std::fs::read(home.join("g")).unwrap(), b"data");
    // A file of that name is replaced: the name, never the data of a file another name shares.
    std::fs::hard_link(home.join("g"), d.path().join("other")).unwrap();
    m.st().sync.insert(id.clone(), raw_tar(&[("g", b'0', b"new")]));
    let o = hsbx(&m, &["cp", "box:src/g", home.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(std::fs::read(home.join("g")).unwrap(), b"new");
    assert_eq!(std::fs::read(d.path().join("other")).unwrap(), b"data");
    // A link of that name is replaced, never followed.
    std::fs::write(d.path().join("target"), b"keep").unwrap();
    std::os::unix::fs::symlink(d.path().join("target"), home.join("h")).unwrap();
    m.st().sync.insert(id.clone(), raw_tar(&[("x", b'0', b"new")]));
    let o = hsbx(&m, &["cp", "box:h", home.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert!(std::fs::symlink_metadata(home.join("h")).unwrap().is_file());
    assert_eq!(std::fs::read(home.join("h")).unwrap(), b"new");
    assert_eq!(std::fs::read(d.path().join("target")).unwrap(), b"keep");
    // A lone link is checked again where it lands: `a/b/l -> ../../x` stays inside the staging folder, `l` would not.
    m.st()
        .sync
        .insert(id.clone(), raw_tar(&[("a/b/l", b'2', b"../../x")]));
    let o = hsbx(&m, &["--json", "cp", "box:l", home.to_str().unwrap()]);
    assert_eq!(
        (o.code, json_of(&o.err)["error"]["code"].as_str()),
        (1, Some("unsafe_archive")),
        "{}",
        o.err
    );
    assert_eq!(names_in(&home), vec![".profile", "f", "g", "h"]);
    // Sent as a folder's contents: into `home/sub`, the name asked for.
    m.st().sync.insert(
        id.clone(),
        raw_tar(&[("./", b'5', b""), ("./.bashrc", b'0', b"evil")]),
    );
    let o = hsbx(&m, &["cp", "box:sub", home.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(&home), vec![".profile", "f", "g", "h", "sub"]);
    assert_eq!(std::fs::read(home.join("sub/.bashrc")).unwrap(), b"evil");
    // A folder for a name a file holds: refused, the file left as it is.
    let o = hsbx(&m, &["cp", "box:f", home.to_str().unwrap()]);
    assert_eq!(o.code, 1, "{}", o.err);
    assert!(o.err.starts_with("error: local_io: "), "{}", o.err);
    assert_eq!(std::fs::read(home.join("f")).unwrap(), b"evil");
    assert_eq!(names_in(&home), vec![".profile", "f", "g", "h", "sub"]);
    // A folder's contents into a new destination: into `fresh/src` too (Review 2 P2-B), merged the second time.
    m.st().sync.insert(
        id.clone(),
        raw_tar(&[("./", b'5', b""), ("./a", b'0', b"1"), ("./sub/b", b'0', b"2")]),
    );
    let fresh = d.path().join("fresh");
    let o = hsbx(&m, &["cp", "box:src", fresh.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(&fresh), vec!["src"]);
    let o = hsbx(&m, &["cp", "box:src", fresh.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(&fresh), vec!["src"]);
    assert_eq!(names_in(&fresh.join("src")), vec!["a", "sub"]);
    assert_eq!(std::fs::read(fresh.join("src/sub/b")).unwrap(), b"2");
    // The whole workspace (no path, or `.`): into the destination itself, merged with what is there.
    let o = hsbx(&m, &["cp", "box:.", fresh.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(&fresh), vec!["a", "src", "sub"]);
}

#[test]
fn cp_download_of_a_file_answered_with_a_folder_never_plants_into_the_destination() {
    // Review 2 P2-B: `hsbx cp box:id.pub ~/.ssh` with no (or an empty) `~/.ssh`, answered with `./` and
    // `authorized_keys` by a compromised guest.
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    m.st().sync.insert(
        id,
        raw_tar(&[
            ("./", b'5', b""),
            ("./authorized_keys", b'0', b"ssh-ed25519 AAAA evil"),
        ]),
    );
    let d = tempfile::tempdir().unwrap();
    for existing in [false, true] {
        let ssh = d.path().join(format!("ssh-{existing}"));
        if existing {
            std::fs::create_dir(&ssh).unwrap();
        }
        let o = hsbx(&m, &["cp", "box:id.pub", ssh.to_str().unwrap()]);
        assert_eq!(o.code, 0, "{}", o.err);
        assert_eq!(names_in(&ssh), vec!["id.pub"], "existing: {existing}");
        assert_eq!(names_in(&ssh.join("id.pub")), vec!["authorized_keys"]);
        assert!(!ssh.join("authorized_keys").exists());
    }
}

#[test]
fn cp_download_of_a_link_lands_under_the_name_asked_for() {
    // Review 2 P2-C: `latest.log -> app-1.log`; the guest follows the link and names the entry after its target.
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    m.st()
        .sync
        .insert(id, raw_tar(&[("app-1.log", b'0', b"line 1\n")]));
    let cwd = tempfile::tempdir().unwrap();
    let mut c = command(&m.url, Some(TOKEN), &["cp", "box:latest.log", "."]);
    let o = run_with(c.current_dir(cwd.path()), b"");
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(names_in(cwd.path()), vec!["latest.log"]);
    assert_eq!(std::fs::read(cwd.path().join("latest.log")).unwrap(), b"line 1\n");
    assert_eq!(
        m.requests("POST", "/v1/sandboxes/box/sync")[0].1,
        json!({"path": "latest.log"})
    );
}

#[test]
fn cp_download_into_an_unreadable_destination_fails_closed() {
    // #664 M4: a destination that cannot be read or written fails the copy, and nothing is left in it.
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid(2) only reads the caller's credentials.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root reads and writes any folder");
        return;
    }
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    m.st().sync.insert(
        id,
        raw_tar(&[("./", b'5', b""), ("./a", b'0', b"1"), ("./sub/b", b'0', b"2")]),
    );
    let d = tempfile::tempdir().unwrap();
    let locked = d.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    for path in ["box:src", "box:", "box:f"] {
        let o = hsbx(&m, &["--json", "cp", path, locked.to_str().unwrap()]);
        assert_eq!(
            (o.code, json_of(&o.err)["error"]["code"].as_str()),
            (1, Some("local_io")),
            "{path}: {}",
            o.err
        );
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(names_in(&locked).is_empty(), "{:?}", names_in(&locked));
}

#[test]
fn cp_download_cut_short_fails_and_writes_nothing() {
    // #664 P2-9: an archive that ends at a block boundary without its end-of-archive block.
    let m = Mock::start();
    let id = m.add(Some("box"), "running", false);
    let mut tar = raw_tar(&[("./", b'5', b""), ("./a", b'0', b"1"), ("./b", b'0', b"2")]);
    tar.truncate(tar.len() - 1024);
    m.st().sync.insert(id, tar);
    let d = tempfile::tempdir().unwrap();
    let dest = d.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let o = hsbx(&m, &["--json", "cp", "box:", dest.to_str().unwrap()]);
    assert_eq!(
        (o.code, json_of(&o.err)["error"]["code"].as_str()),
        (1, Some("bad_archive")),
        "{}",
        o.err
    );
    // Neither the entries read before the cut nor the staging folder.
    assert!(names_in(&dest).is_empty(), "{:?}", names_in(&dest));
}

#[test]
fn cp_upload_streams_a_tar_over_the_exec_websocket() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let src = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(src.path().join("d")).unwrap();
    std::fs::write(src.path().join("d/f.txt"), b"data").unwrap();
    std::fs::write(src.path().join("g.txt"), vec![7u8; 100_000]).unwrap();
    let o = hsbx(&m, &["cp", src.path().to_str().unwrap(), "box:/workspace/up"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert_eq!(rows(&o.out)["files"], "2");
    let st = m.st();
    assert_eq!(st.ws_starts[0]["cmd"][4], "/workspace/up");
    assert_eq!(st.ws_starts[0]["cmd"][0], "/bin/sh");
    let mut a = tar::Archive::new(&st.ws_stdin[..]);
    let mut names = BTreeMap::new();
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let mut data = Vec::new();
        e.read_to_end(&mut data).unwrap();
        names.insert(e.path().unwrap().display().to_string(), data.len());
    }
    assert_eq!(names.get("d/f.txt"), Some(&4));
    assert_eq!(names.get("g.txt"), Some(&100_000));
    assert!(st.ws_msgs.iter().any(|v| v["type"] == "eof"));
}

#[test]
fn fs_commands_ask_for_what_was_said() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let last = |method: &str| m.requests(method, "/v1/sandboxes/box/files").pop().unwrap();
    let ok = |args: &[&str]| {
        let o = hsbx(&m, args);
        assert_eq!(o.code, 0, "{args:?}: {}", o.err);
        assert_eq!(o.err, "");
        o.out
    };

    let out = ok(&["fs", "stat", "box", "a b/l", "--follow"]);
    assert_eq!(
        last("GET").0,
        "/v1/sandboxes/box/files/stat?path=a%20b%2Fl&follow_symlinks=true"
    );
    let r = rows(&out);
    assert_eq!(
        (&*r["kind"], &*r["mode"], &*r["target"]),
        ("symlink", "0640", "a/f")
    );
    assert_eq!(r["mtime"], "2000-02-29T00:00:00Z");
    assert_eq!(json_of(&ok(&["fs", "stat", "box", "l", "--json"]))["mode"], 0o640);

    let out = ok(&[
        "fs",
        "ls",
        "box",
        "d",
        "-r",
        "--max-depth",
        "3",
        "--limit",
        "2",
        "--cursor",
        "d/x y",
    ]);
    let want = "/v1/sandboxes/box/files/list?path=d&recursive=true&max_depth=3&limit=2&cursor=d%2Fx%20y";
    assert_eq!(last("GET").0, want);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["KIND", "MODE", "SIZE", "MTIME", "PATH"]
    );
    assert!(lines[1].ends_with("  a b") && lines[2].ends_with("  c"), "{out}");
    assert_eq!(lines[3..], ["next_cursor  c", "truncated  true"]);
    assert_eq!(
        json_of(&ok(&["fs", "ls", "box", "--json"]))["entries"][1]["path"],
        "c"
    );
    assert_eq!(last("GET").0, "/v1/sandboxes/box/files/list?path=.");

    let out = ok(&["fs", "mkdir", "box", "d/e", "-p", "--mode", "700"]);
    assert_eq!(rows(&out)["path"], "d/e");
    assert_eq!(
        last("POST").1,
        json!({"path": "d/e", "parents": true, "mode": "700"})
    );
    let o = hsbx(&m, &["fs", "mv", "box", "a", "b"]);
    assert_eq!(
        (o.code, o.err.starts_with("error: already_exists:")),
        (4, true),
        "{}",
        o.err
    );
    ok(&["fs", "mv", "box", "a", "b", "--overwrite"]);
    assert_eq!(last("POST").1, json!({"from": "a", "to": "b", "overwrite": true}));
    let out = ok(&["fs", "rm", "box", "d", "--recursive", "--force"]);
    assert_eq!(rows(&out)["removed"], "true");
    assert_eq!(
        last("DELETE").0,
        "/v1/sandboxes/box/files?path=d&recursive=true&force=true"
    );
    assert_eq!(
        json_of(&ok(&["fs", "rm", "box", "d", "--json"])),
        json!({"path": "d", "removed": true})
    );

    let o = hsbx(&m, &["fs", "stat", "box", "nope", "--json"]);
    assert_eq!(
        (o.code, &json_of(&o.err)["error"]["code"]),
        (1, &json!("file_not_found"))
    );
    // An option of another action, too few or too many arguments, no such action: nothing is asked.
    let before = m.st().log.len();
    for args in [
        &["fs", "stat", "box", "x", "--force"][..],
        &["fs", "rm", "box"],
        &["fs", "mv", "box", "a"],
        &["fs", "read", "box", "a", "b"],
        &["fs", "chmod", "box", "a"],
        &["proc", "status", "box"],
        &["proc", "ls", "box", "--eof"],
        &["proc", "signal", "box", "proc_1", "WINCH"],
    ] {
        assert_eq!(hsbx(&m, args).code, 2, "{args:?}");
    }
    assert_eq!(m.st().log.len(), before);
}

#[test]
fn fs_read_and_write_carry_any_bytes() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let d = tempfile::tempdir().unwrap();
    let raw = |args: &[&str], stdin: &[u8]| {
        let mut c = command(&m.url, Some(TOKEN), args);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    };
    let o = raw(&["fs", "read", "box", "f", "--offset", "2", "--limit", "5"], b"");
    assert_eq!((o.status.code(), &*o.stdout), (Some(0), &b"\x00\xffraw"[..]));
    let uri = &m.requests("GET", "/v1/sandboxes/box/files/content")[0].0;
    assert!(uri.ends_with("?path=f&offset=2&limit=5"), "{uri}");
    let file = d.path().join("out");
    let o = hsbx(&m, &["fs", "read", "box", "f", "-o", file.to_str().unwrap()]);
    assert_eq!(std::fs::read(&file).unwrap(), b"\x00\xffraw");
    let r = rows(&o.out);
    assert_eq!((&*r["bytes"], &*r["size"], &*r["truncated"]), ("5", "9", "true"));
    let v = json_of(&hsbx(&m, &["fs", "read", "box", "f", "--json"]).out);
    assert_eq!(
        (&v["b64"], &v["offset"]),
        (&json!(b64(b"\x00\xffraw")), &json!(2))
    );

    let bytes: Vec<u8> = (0..=255).cycle().take(100_000).collect();
    let args = [
        "fs",
        "write",
        "box",
        "f",
        "--mode",
        "0600",
        "--parents",
        "--exclusive",
    ];
    let o = raw(&args, &bytes);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let uri = "/v1/sandboxes/box/files/content?path=f&mode=0600&parents=true&exclusive=true";
    assert!(m.st().written[uri] == bytes);
    assert_eq!(rows(&String::from_utf8(o.stdout).unwrap())["size"], "100000");
    std::fs::write(&file, b"from a file").unwrap();
    let o = hsbx(
        &m,
        &[
            "fs",
            "write",
            "box",
            "f",
            "--append",
            "-i",
            file.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(json_of(&o.out)["size"], 11);
    assert_eq!(
        m.st().written["/v1/sandboxes/box/files/content?path=f&append=true"],
        b"from a file"
    );
    // One byte too many is not even sent.
    std::fs::File::create(&file)
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    let before = m.st().log.len();
    let o = hsbx(&m, &["fs", "write", "box", "f", "-i", file.to_str().unwrap()]);
    assert_eq!(
        (o.code, o.err.starts_with("error: input_too_large:")),
        (2, true),
        "{}",
        o.err
    );
    assert_eq!(m.st().log.len(), before);
}

#[test]
fn fs_watch_prints_changes_and_overflows() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let o = hsbx(&m, &["fs", "watch", "box", "--recursive", "--max-depth", "2"]);
    assert_eq!((o.code, &*o.err), (0, ""));
    assert_eq!(
        o.out,
        "1\tcreate\ta b\nOVERFLOW\tstream_backpressure\t.\tdropped=7\n3\troot_removed\t.\n"
    );
    let (uri, _) = &m.requests("GET", "/v1/sandboxes/box/files/watch")[0];
    assert!(uri.ends_with("?path=.&recursive=true&max_depth=2"), "{uri}");
    let o = hsbx(&m, &["fs", "watch", "box", "--json"]);
    let types: Vec<Value> = o.out.lines().map(|l| json_of(l)["type"].clone()).collect();
    assert_eq!(types, ["ready", "change", "overflow", "root_removed"]);
    // Cut off: what came is printed, and the reason is the error.
    let o = hsbx(&m, &["fs", "watch", "box", "revoked"]);
    assert_eq!((o.code, o.out.lines().count()), (1, 2));
    assert!(o.err.starts_with("error: unauthorized:"), "{}", o.err);
}

#[test]
fn proc_commands_ask_for_what_was_said() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let last = |method: &str| m.requests(method, "/v1/sandboxes/box/processes").pop().unwrap();
    let ok = |args: &[&str]| {
        let o = hsbx(&m, args);
        assert_eq!(o.code, 0, "{args:?}: {}", o.err);
        o.out
    };
    let out = ok(&[
        "proc",
        "start",
        "box",
        "--env",
        "A=b",
        "--cwd",
        "/x",
        "--buffer",
        "4096",
        "--retain",
        "9",
        "--no-stdin",
        "sleep",
        "9",
        "--json",
    ]);
    assert_eq!(rows(&out)["id"], "proc_1");
    let want = json!({"cmd": ["sleep", "9", "--json"], "env": {"A": "b"}, "cwd": "/x", "buffer_bytes": 4096,
        "retain_s": 9, "stdin_open": false});
    assert_eq!(last("POST").1, want);
    ok(&["proc", "start", "box", "--", "cat"]);
    assert_eq!(
        last("POST").1,
        json!({"cmd": ["cat"], "env": {}, "stdin_open": true})
    );

    let out = ok(&["proc", "ls", "box", "--running"]);
    let lines: Vec<Vec<&str>> = out.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        lines[0],
        ["ID", "STATE", "PID", "EXIT", "BUFFERED", "DROPPED", "CMD"]
    );
    assert_eq!(lines[1], ["proc_1", "exited", "42", "7", "10", "5", "sleep", "9"]);
    assert!(last("GET").0.ends_with("/processes?include_exited=false"));
    assert_eq!(
        json_of(&ok(&["proc", "ls", "box", "--json"]))["processes"][0]["pid"],
        42
    );
    let r = rows(&ok(&["proc", "status", "box", "proc_1"]));
    assert_eq!(
        (&*r["exit_code"], &*r["head_cursor"], &*r["signal"]),
        ("7", "15", "-")
    );

    for (sig, n) in [("TERM", 15), ("SIGUSR1", 10), ("34", 34)] {
        let v = json_of(&ok(&["proc", "signal", "box", "proc_1", sig, "--json"]));
        assert_eq!((&v["signal"], v["delivered"] == true), (&json!(n), true));
    }
    let o = hsbx(&m, &["proc", "rm", "box", "proc_1"]);
    assert_eq!(
        (o.code, o.err.starts_with("error: conflict:")),
        (4, true),
        "{}",
        o.err
    );
    assert_eq!(
        rows(&ok(&["proc", "rm", "box", "proc_1", "--force"]))["killed"],
        "true"
    );
    let o = hsbx(&m, &["proc", "status", "box", "proc_gone"]);
    assert_eq!(
        (o.code, o.err.starts_with("error: process_not_found:")),
        (1, true),
        "{}",
        o.err
    );
}

#[test]
fn proc_attach_passes_output_gaps_and_the_exit_code() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let o = hsbx(&m, &["proc", "attach", "box", "proc_1", "--cursor", "1"]);
    assert_eq!((o.code, &*o.out), (7, "o\n"));
    assert_eq!(
        o.err,
        "hsbx: output truncated: dropped 4 bytes (cursor 1..5)\n\
         hsbx: output truncated: dropped 3 bytes (cursor 7..10)\nerr\n"
    );
    let (uri, _) = &m.requests("GET", "/v1/sandboxes/box/processes/proc_1/output")[0];
    assert!(uri.ends_with("?cursor=1&follow=true"), "{uri}");
    // What there is and no more: no exit code to pass on.
    let o = hsbx(&m, &["proc", "attach", "box", "proc_1", "--no-follow"]);
    assert_eq!((o.code, &*o.out), (0, "o\n"));
    let o = hsbx(&m, &["--json", "proc", "attach", "box", "proc_1"]);
    let types: Vec<Value> = o.out.lines().map(|l| json_of(l)["type"].clone()).collect();
    assert_eq!(types, ["attached", "output", "truncated", "output", "exit"]);
    assert_eq!((o.code, &*o.err), (7, ""));
    // Lost: the error says where to go on.
    let o = hsbx(&m, &["proc", "attach", "box", "proc_lost"]);
    assert_eq!(o.code, 1);
    assert!(
        o.err.ends_with("error: agent_lost: gone (next --cursor 14)\n"),
        "{}",
        o.err
    );
}

#[test]
fn proc_stdin_sends_everything_a_piece_at_a_time() {
    let m = Mock::start();
    m.add(Some("box"), "running", false);
    let send = |args: &[&str], stdin: &[u8]| run_with(&mut command(&m.url, Some(TOKEN), args), stdin);
    let o = send(&["proc", "stdin", "box", "proc_1", "--eof"], b"hello world");
    assert_eq!(o.code, 0, "{}", o.err);
    let r = rows(&o.out);
    assert_eq!((&*r["written"], &*r["eof"]), ("11", "true"));
    assert_eq!(m.st().proc_stdin, b"hello world");
    let sent = m.requests("POST", "/v1/sandboxes/box/processes/proc_1/stdin");
    assert_eq!(sent.last().unwrap().1, json!({"eof": true}));
    assert!(sent[..sent.len() - 1].iter().all(|(_, b)| b.get("eof").is_none()));
    let o = send(&["proc", "stdin", "box", "proc_1", "--json"], b"x");
    assert_eq!(json_of(&o.out), json!({"written": 1, "eof": false}));
    let o = send(&["proc", "stdin", "box", "proc_deaf", "--json"], b"x");
    let e = &json_of(&o.err)["error"];
    assert_eq!(
        (o.code, &e["code"], &e["written"]),
        (1, &json!("too_many_requests"), &json!(0))
    );
}

#[test]
fn bases_and_warm_bases() {
    let m = Mock::start();
    let o = hsbx(&m, &["bases"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert!(o.out.starts_with("KIND"));
    assert!(o
        .out
        .lines()
        .any(|l| l.starts_with("alias") && l.contains("generic") && l.contains("abababababab")));
    assert!(o
        .out
        .lines()
        .any(|l| l.starts_with("store") && l.contains("cdcdcdcdcdcd") && l.contains("2.0KiB")));
    let o = hsbx(&m, &["bases", "gc"]);
    assert_eq!(o.code, 0);
    assert_structured(&o.out);
    assert_eq!(
        (rows(&o.out)["removed"].as_str(), rows(&o.out)["freed"].as_str()),
        ("1", "2.0KiB")
    );
    assert_eq!(m.requests("DELETE", "/v1/bases/gc").len(), 1);
    let o = hsbx(&m, &["--json", "bases", "list"]);
    assert_eq!(json_of(&o.out)["pinned_store"][0]["size_bytes"], 2048);

    let o = hsbx(&m, &["warm"]);
    assert_eq!(o.code, 0);
    assert_structured(&o.out);
    assert!(
        o.out.lines().any(|l| l.starts_with("w1 ") && l.contains("1m00s")),
        "{}",
        o.out
    );
    let o = hsbx(
        &m,
        &["warm", "save", "box", "w2", "--replace", "--allow-slow-freeze"],
    );
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(
        m.requests("POST", "/v1/warm-bases")[0].1,
        json!({"name": "w2", "sandbox_id": "box", "replace": true, "allow_slow_freeze": true})
    );
    let o = hsbx(&m, &["warm", "delete", "w2"]);
    assert_eq!((o.code, rows(&o.out)["existed"].as_str()), (0, "true"));
    assert_eq!(m.requests("DELETE", "/v1/warm-bases/w2").len(), 1);
    assert_eq!(hsbx(&m, &["warm", "save", "box"]).code, 2);
}

#[test]
fn bases_build_from_an_image() {
    let m = Mock::start();
    assert!(!hsbx(&m, &["bases"]).out.contains("SOURCE"));
    let o = hsbx(&m, &["bases", "build", "--from-image", "python:3.13"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (r["name"].as_str(), r["sha256"].as_str()),
        ("python-3.13", "eeeeeeeeeeee")
    );
    assert_eq!((r["size"].as_str(), r["unpacked"].as_str()), ("4.0KiB", "1.0MiB"));
    assert_eq!(r["digest"], format!("sha256:{}", "12".repeat(32)));
    assert_eq!(
        m.requests("POST", "/v1/bases/build")[0].1,
        json!({"name": "python-3.13", "from_image": "python:3.13"})
    );
    // There already: a guard, unless told to replace.
    let again = ["bases", "build", "my-py", "--from-image", "python:3.13"];
    assert_eq!(hsbx(&m, &again).code, 0);
    let o = hsbx(&m, &again);
    assert_eq!(o.code, 4);
    assert!(o.err.contains("base_exists"), "{}", o.err);
    let o = hsbx(&m, &[&again[..], &["--replace", "--json"]].concat());
    assert_eq!((o.code, &json_of(&o.out)["replaced"]), (0, &json!(true)));
    let o = hsbx(&m, &["--json", "bases", "build", "--from-image", "ghost"]);
    assert_eq!(o.code, 1);
    assert!(o.err.contains("base_build_failed"), "{}", o.err);

    // The list says where such a base came from.
    let o = hsbx(&m, &["bases"]);
    assert_structured(&o.out);
    assert!(o.out.lines().next().unwrap().ends_with("SOURCE"), "{}", o.out);
    assert!(o
        .out
        .lines()
        .any(|l| l.contains("my-py") && l.trim_end().ends_with("python:3.13@sha256:121212121212")));

    // Nothing is sent for a wrong command line.
    let sent = m.requests("POST", "/v1/bases/build").len();
    for bad in [
        &["bases", "build"][..],
        &["bases", "build", "x", "--from-image", "x", "--registry-user", "u"],
        &["bases", "gc", "--replace"],
        &["bases", "list", "x"],
        &["bases", "nope"],
    ] {
        assert_eq!(hsbx(&m, bad).code, 2, "{bad:?}");
    }
    assert_eq!(m.requests("POST", "/v1/bases/build").len(), sent);
}

#[test]
fn registry_credentials_never_show() {
    let m = Mock::start();
    let secret = "hunter2-very-secret";
    let go = |name: &str, extra: &[&str]| {
        let args = [&["bases", "build", name, "--from-image", "r.example/x"], extra].concat();
        let o = run_with(
            &mut command(&m.url, Some(TOKEN), &args),
            format!("{secret}\n").as_bytes(),
        );
        assert_eq!(o.code, 0, "{}", o.err);
        assert!(!o.out.contains(secret) && !o.err.contains(secret));
        m.requests("POST", "/v1/bases/build").pop().unwrap().1["registry_auth"].clone()
    };
    assert_eq!(
        go("a", &["--registry-user", "u", "--registry-pass-stdin"]),
        json!({"username": "u", "password": secret})
    );
    assert_eq!(go("b", &["--registry-token-stdin"]), json!({"token": secret}));
}

#[test]
fn token_create_ls_and_revoke() {
    let m = Mock::start();
    let o = hsbx(
        &m,
        &[
            "token",
            "create",
            "--name",
            "ci runner",
            "--scope",
            "read,exec",
            "--scope",
            "files",
            "--sandbox",
            "box",
            "--label",
            "env=ci",
            "--label",
            "team=core",
            "--ttl",
            "7d",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (r["id"].as_str(), r["token"].as_str()),
        (MINTED_ID, minted().as_str())
    );
    assert_eq!(
        (
            r["scopes"].as_str(),
            r["sandbox"].as_str(),
            r["labels"].as_str(),
            r["expires"].as_str()
        ),
        ("read,exec,files", "box", "env=ci,team=core", "7d00h")
    );
    assert!(!o.err.contains(&minted()));
    assert_eq!(
        m.requests("POST", "/v1/tokens")[0].1,
        json!({"name": "ci runner", "scopes": ["read", "exec", "files"], "sandbox_id": "box",
            "label_selector": {"env": "ci", "team": "core"}, "ttl_s": 604_800})
    );
    // Only what was given is sent: the daemon's default lifetime is the daemon's.
    let o = hsbx(
        &m,
        &["--json", "token", "create", "--name", "a", "--scope", "read"],
    );
    assert_eq!(json_of(&o.out)["token"], minted());
    let o = hsbx(
        &m,
        &[
            "token",
            "create",
            "--name",
            "a",
            "--scope",
            "read",
            "--never-expires",
        ],
    );
    assert_eq!(rows(&o.out)["expires"], "never");
    let sent = m.requests("POST", "/v1/tokens");
    assert_eq!(sent[1].1, json!({"name": "a", "scopes": ["read"]}));
    assert_eq!(
        sent[2].1,
        json!({"name": "a", "scopes": ["read"], "never_expires": true})
    );

    let o = hsbx(&m, &["token", "ls"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert!(o.out.starts_with("ID"));
    assert_eq!(o.out.lines().count(), 3);
    let line = |id: &str, status: &str| {
        o.out.lines().any(|l| {
            l.starts_with(id) && l.contains(status) && l.contains("exec,read") && l.contains("env=ci")
        })
    };
    assert!(
        line(MINTED_ID, "active") && line("tok_00000000000000e1", "expired"),
        "{}",
        o.out
    );
    let o = hsbx(&m, &["token", "ls", "--all"]);
    assert!(o.out.lines().any(|l| l.contains("revoked")), "{}", o.out);
    assert_eq!(
        m.requests("GET", "/v1/tokens")[1].0,
        "/v1/tokens?include_revoked=true"
    );
    let o = hsbx(&m, &["--json", "token"]);
    assert_eq!(json_of(&o.out)["tokens"][0]["id"], MINTED_ID);

    // By id, or by the token itself: its secret is never sent.
    let whole = minted();
    for t in [MINTED_ID, &whole] {
        let o = hsbx(&m, &["token", "revoke", t]);
        assert_eq!(
            (o.code, rows(&o.out)["state"].as_str()),
            (0, "revoked"),
            "{}",
            o.err
        );
        assert!(!o.out.contains(&whole));
    }
    for (path, _) in m.requests("DELETE", "/v1/tokens") {
        assert_eq!(path, format!("/v1/tokens/{MINTED_ID}"));
    }
    assert_eq!(hsbx(&m, &["token", "revoke", "tok_ffffffffffffffff"]).code, 1);

    // Mistakes end here, and never echo what may be a secret.
    let before = m.st().log.len();
    for args in [
        &["token", "create", "--name", "a"][..],
        &["token", "create", "--scope", "read"],
        &["token", "create", "--name", "a", "--scope", ","],
        &[
            "token", "create", "--name", "a", "--scope", "read", "--ttl", "soon",
        ],
        &[
            "token",
            "create",
            "--name",
            "a",
            "--scope",
            "read",
            "--ttl",
            "1h",
            "--never-expires",
        ],
        &[
            "token", "create", "--name", "a", "--scope", "read", "--label", "env",
        ],
        &["token", "create", "--name", "a", "--scope", "read", "--all"],
        &["token", "create", "extra", "--name", "a", "--scope", "read"],
        &["token", "ls", "--sandbox", "box"],
        &["token", "ls", "extra"],
        &["token", "revoke"],
        &["token", "revoke", &whole[9..]],
        &["token", &whole],
    ] {
        let o = hsbx(&m, args);
        assert_eq!(o.code, 2, "{args:?}: {} {}", o.out, o.err);
        assert!(!o.err.contains(&whole[26..]), "{}", o.err);
    }
    assert_eq!(m.st().log.len(), before, "nothing was sent");
    let o = hsbx(&m, &["token", "create", "--name", "a", "--scope", "admin"]);
    assert_eq!(o.code, 1);
    assert!(o.err.starts_with("error: invalid_input:"), "{}", o.err);
}

#[test]
fn shell_without_a_terminal() {
    let m = Mock::start();
    let o = run_with(&mut command(&m.url, Some(TOKEN), &["shell", "box"]), b"hello");
    assert_eq!((o.code, o.out.as_str(), o.err.as_str()), (5, "hello", "bye"));
    let st = m.st();
    let start = &st.ws_starts[0];
    assert!(start.get("pty").is_none(), "{start}");
    assert!(start["cmd"][2].as_str().unwrap().contains("/bin/bash -l"));
    assert!(st.ws_msgs.iter().any(|v| v["type"] == "eof"));
}

/// A PTY pair (master, slave) of `cols` x `rows`.
fn pty(cols: u16, rows: u16) -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd;
    // SAFETY: posix_openpt / grantpt / unlockpt / ptsname_r / open on descriptors and buffers owned here.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0);
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let mut name = [0 as libc::c_char; 128];
        assert_eq!(libc::ptsname_r(m, name.as_mut_ptr(), name.len()), 0);
        let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(libc::ioctl(m, libc::TIOCSWINSZ, &ws), 0);
        (
            std::os::fd::OwnedFd::from_raw_fd(m),
            std::os::fd::OwnedFd::from_raw_fd(s),
        )
    }
}

fn lflag(fd: &std::os::fd::OwnedFd) -> libc::tcflag_t {
    use std::os::fd::AsRawFd;
    // SAFETY: tcgetattr into a struct we own.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd.as_raw_fd(), &mut t), 0);
        t.c_lflag
    }
}

type OnPty = (
    std::process::Child,
    std::os::fd::OwnedFd,
    std::os::fd::OwnedFd,
    libc::tcflag_t,
);

/// Spawns `hsbx shell <id>` on the slave side of a fresh PTY (and the terminal's `c_lflag` before it); waits until
/// the mock has its start message.
fn shell_on_pty(m: &Mock, id: &str) -> OnPty {
    let (master, slave) = pty(100, 30);
    let before = lflag(&slave);
    let child = command(&m.url, Some(TOKEN), &["shell", id])
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while m.st().ws_starts.is_empty() {
        assert!(t.elapsed() < Duration::from_secs(10), "no start message");
        std::thread::sleep(Duration::from_millis(20));
    }
    (child, master, slave, before)
}

fn wait_exit(child: &mut std::process::Child) -> i32 {
    let t = Instant::now();
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s.code().unwrap_or(-1);
        }
        assert!(t.elapsed() < Duration::from_secs(10), "hsbx shell did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn shell_on_a_terminal_is_raw_resizes_and_restores() {
    let m = Mock::start();
    let (mut child, master, slave, before) = shell_on_pty(&m, "box");
    let original = libc::ICANON | libc::ECHO;
    assert_eq!(before & original, original);
    let start = m.st().ws_starts[0].clone();
    assert_eq!(
        (
            start["pty"].as_bool(),
            start["cols"].as_u64(),
            start["rows"].as_u64()
        ),
        (Some(true), Some(100), Some(30))
    );
    // Raw while the session lasts.
    assert_eq!(lflag(&slave) & (libc::ICANON | libc::ECHO), 0);
    // SIGWINCH sends the new size.
    {
        use std::os::fd::AsRawFd;
        let ws = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ on our own master; kill(2) to our own child.
        unsafe {
            assert_eq!(libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws), 0);
            libc::kill(child.id() as i32, libc::SIGWINCH);
        }
    }
    assert_eq!(wait_exit(&mut child), 3);
    let resize = m
        .st()
        .ws_msgs
        .iter()
        .find(|v| v["type"] == "resize")
        .cloned()
        .unwrap();
    assert_eq!(resize, json!({"type": "resize", "cols": 120, "rows": 40}));
    // The terminal is back as it was.
    assert_eq!(lflag(&slave) & original, original);
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(err.is_empty(), "{err}");
}

#[test]
fn shell_on_a_terminal_restores_it_on_sigterm() {
    let m = Mock::start();
    let (mut child, _master, slave, before) = shell_on_pty(&m, "hang");
    let before = before & (libc::ICANON | libc::ECHO);
    assert_ne!(before, 0);
    assert_eq!(lflag(&slave) & before, 0);
    // SAFETY: kill(2) to our own child.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(wait_exit(&mut child), 128 + libc::SIGTERM);
    assert_eq!(lflag(&slave) & before, before);
}

#[test]
fn shell_on_a_terminal_restores_it_on_sigquit() {
    // #664 M9: SIGQUIT's default action would end the process with the terminal still raw.
    let m = Mock::start();
    let (mut child, _master, slave, before) = shell_on_pty(&m, "hang");
    let before = before & (libc::ICANON | libc::ECHO);
    assert_eq!(lflag(&slave) & before, 0);
    // SAFETY: kill(2) to our own child.
    unsafe { libc::kill(child.id() as i32, libc::SIGQUIT) };
    assert_eq!(wait_exit(&mut child), 128 + libc::SIGQUIT);
    assert_eq!(lflag(&slave) & before, before);
}

#[test]
fn shell_restores_the_terminal_on_sigquit_with_stdout_stalled() {
    // #670 M5: nobody reads the terminal (a paused or stuck one), so hsbx's own write(2) to stdout blocks under an
    // output flood; SIGQUIT must still restore the terminal and end the process (128 + 3), not hang or leave it raw.
    let url = flood_daemon();
    let (master, slave) = pty(100, 30);
    let before = lflag(&slave) & (libc::ICANON | libc::ECHO);
    assert_ne!(before, 0);
    let mut child = command(&url, Some(TOKEN), &["shell", "box"])
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while lflag(&slave) & before != 0 {
        assert!(t.elapsed() < Duration::from_secs(10), "never went raw");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The flood fills the PTY's buffer within milliseconds; hsbx then sits in write(2).
    std::thread::sleep(Duration::from_millis(1500));
    assert!(child.try_wait().unwrap().is_none());
    // SAFETY: kill(2) to our own child.
    unsafe { libc::kill(child.id() as i32, libc::SIGQUIT) };
    assert_eq!(wait_exit(&mut child), 128 + libc::SIGQUIT);
    assert_eq!(lflag(&slave) & before, before, "terminal restored");
    drop(master);
}

/// One unmasked server WebSocket frame (`0x81` text, `0x82` binary) of a payload under 64 KiB.
fn ws_frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![op];
    if payload.len() < 126 {
        f.push(payload.len() as u8);
    } else {
        f.push(126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    f.extend_from_slice(payload);
    f
}

/// A daemon whose every exec floods: after `started` it writes 1 KiB stdout frames in 64 KiB batches (one write(2)
/// for dozens of frames, far faster than hsbx writes them out one by one, so hsbx's socket never runs dry), until the exec gets stdin (then exit 42) or an
/// out-of-band signal is posted (then exit 130). Its URL.
fn flood_daemon() -> String {
    use std::sync::atomic::{AtomicI64, Ordering};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let exit = Arc::new(AtomicI64::new(-1));
        for conn in l.incoming() {
            let Ok(mut c) = conn else { return };
            let mut method = [0u8; 4];
            if c.peek(&mut method).is_err() {
                continue;
            }
            let exit = exit.clone();
            if &method != b"GET " {
                // `POST .../signal`: delivered, and the exec ends as a SIGINT would end it.
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                        head.push(b[0]);
                    }
                    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    let len: usize = text
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    let _ = c.read_exact(&mut body);
                    let answer = r#"{"delivered":true}"#;
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                    if text.contains("/signal") {
                        exit.store(130, Ordering::SeqCst);
                    }
                });
                continue;
            }
            exit.store(-1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let Ok(mut ws) = tungstenite::accept(c) else {
                    return;
                };
                let mut raw = ws.get_ref().try_clone().unwrap();
                let exit2 = exit.clone();
                // The client's messages: the start, then stdin (which ends the exec) or nothing.
                std::thread::spawn(move || {
                    while let Ok(m) = ws.read() {
                        if m.is_binary() {
                            exit2.store(42, Ordering::SeqCst);
                        }
                    }
                });
                let started = json!({"type": "started", "exec_id": "ex_flood"}).to_string();
                if raw.write_all(&ws_frame(0x81, started.as_bytes())).is_err() {
                    return;
                }
                let mut payload = vec![b'y'; 1024];
                payload[0] = 1;
                let one = ws_frame(0x82, &payload);
                let batch: Vec<u8> = one
                    .iter()
                    .copied()
                    .cycle()
                    .take(one.len() * (64 * 1024 / one.len()))
                    .collect();
                loop {
                    let code = exit.load(Ordering::SeqCst);
                    if code >= 0 {
                        let end = json!({"type": "exit", "code": code}).to_string();
                        let _ = raw.write_all(&ws_frame(0x81, end.as_bytes()));
                        std::thread::sleep(Duration::from_secs(5));
                        return;
                    }
                    if raw.write_all(&batch).is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

/// `hsbx shell flood` with its output drained on another thread (its byte count, and how the output ended); returns
/// once the output flows.
fn flooding_shell(
    url: &str,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    std::thread::JoinHandle<(u64, String)>,
) {
    let mut child = command(url, Some(TOKEN), &["shell", "flood"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let drain = std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        let mut told = false;
        loop {
            match out.read(&mut buf) {
                Ok(0) => return (total, "eof".to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return (total, e.to_string()),
                Ok(n) => total += n as u64,
            }
            if !told && total > 256 * 1024 {
                told = true;
                let _ = tx.send(());
            }
        }
    });
    if let Err(e) = rx.recv_timeout(Duration::from_secs(20)) {
        std::thread::sleep(Duration::from_millis(300));
        let status = child.try_wait();
        let _ = child.kill();
        let mut err = String::new();
        let _ = child.stderr.take().unwrap().read_to_string(&mut err);
        let drained = drain.join();
        panic!("no output flood ({e:?}): status {status:?}, output {drained:?}, stderr {err:?}");
    }
    (child, stdin, drain)
}

#[test]
fn shell_under_an_output_flood_still_takes_signals_and_stdin() {
    // #664 P2-8: a command that never stops writing must not starve the input and the signals.
    let url = flood_daemon();
    for (sig, want) in [(libc::SIGTERM, 128 + libc::SIGTERM), (libc::SIGINT, 130)] {
        let (mut child, _stdin, drain) = flooding_shell(&url);
        // SAFETY: kill(2) to our own child.
        unsafe { libc::kill(child.id() as i32, sig) };
        assert_eq!(wait_exit(&mut child), want, "signal {sig}");
        drain.join().unwrap();
    }
    // Stdin, too: the daemon ends the exec (42) as soon as it gets any.
    let (mut child, mut stdin, drain) = flooding_shell(&url);
    stdin.write_all(b"q").unwrap();
    stdin.flush().unwrap();
    assert_eq!(wait_exit(&mut child), 42);
    drain.join().unwrap();
}

#[test]
fn up_does_not_resume_a_crash_loop_forever() {
    // #664 M8: the first resume and one retry for a racing stop, then an error.
    let m = Mock::start();
    let id = m.add(Some("loop"), "stopped", true);
    m.st().sandboxes.get_mut(&id).unwrap()["crash_loop"] = json!(true);
    let o = hsbx(&m, &["--json", "up", "loop"]);
    assert_eq!(
        (o.code, json_of(&o.err)["error"]["code"].as_str()),
        (1, Some("sandbox_failed")),
        "{}",
        o.err
    );
    let resumes = m
        .requests("POST", "/v1/sandboxes/")
        .iter()
        .filter(|(p, _)| p.ends_with("/resume"))
        .count();
    assert_eq!(resumes, 2);
}

/// A fake `home-sandboxd` for `init`: logs its argv, prints a plan (JSON or env), answers `--check-config`.
fn fake_daemon(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let log = dir.join("argv.log");
    let bin = dir.join("home-sandboxd");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in\n  *--check-config*) echo 'config ok: bind 127.0.0.1:7420'; exit 0 ;;\n  \
         *'--format json'*) echo '{{\"profile\":\"workstation\",\"max_vms\":12,\"hardware\":{{\"cpu_cores\":8}}}}' ;;\n  \
         *'--format env'*) printf 'SBX_MAX_VMS=12\\nSBX_PERSISTENT_CAP_PCT=60\\n' ;;\n  *) exit 2 ;;\nesac\n",
        log.display()
    );
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A file just written may be briefly busy (ETXTBSY) while another test thread forks.
    for _ in 0..100 {
        match Command::new(&bin).arg("probe").output() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => break,
        }
    }
    (bin, log)
}

#[test]
fn init_dry_run_writes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let (bin, log) = fake_daemon(d.path());
    let out_dir = d.path().join("etc");
    let mut c = command(
        "http://127.0.0.1:9",
        None,
        &[
            "init",
            "--dry-run",
            "--profile",
            "workstation",
            "--pool",
            "/srv/pool",
            "--output-dir",
            out_dir.to_str().unwrap(),
        ],
    );
    c.env("HSBX_DAEMON_BIN", &bin);
    let o = run_with(&mut c, b"");
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let r = rows(&o.out);
    assert_eq!(
        (
            r["profile"].as_str(),
            r["max_vms"].as_str(),
            r["hardware.cpu_cores"].as_str()
        ),
        ("workstation", "12", "8")
    );
    assert!(r["daemon_env"].ends_with(" skip"));
    assert!(r.contains_key("check.kvm"));
    assert!(!out_dir.exists());
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(
        argv.contains("--autosize --profile workstation --pool /srv/pool --format json"),
        "{argv}"
    );
    assert!(!argv.contains("--format env") && !argv.contains("--check-config"));
    let mut c = command(
        "http://127.0.0.1:9",
        None,
        &[
            "--json",
            "init",
            "--dry-run",
            "--output-dir",
            out_dir.to_str().unwrap(),
        ],
    );
    c.env("HSBX_DAEMON_BIN", &bin);
    let v = json_of(&run_with(&mut c, b"").out);
    assert_eq!(
        (v["dry_run"].as_bool(), v["plan"]["max_vms"].as_u64()),
        (Some(true), Some(12))
    );
    // No daemon binary: a clean error.
    let mut c = command("http://127.0.0.1:9", None, &["init", "--dry-run"]);
    c.env("HSBX_DAEMON_BIN", d.path().join("missing"));
    let o = run_with(&mut c, b"");
    assert_eq!(
        (o.code, o.err.starts_with("error: daemon_bin: ")),
        (1, true),
        "{}",
        o.err
    );
}

#[test]
fn init_writes_private_files_and_never_prints_the_token() {
    let d = tempfile::tempdir().unwrap();
    let (bin, log) = fake_daemon(d.path());
    let out_dir = d.path().join("etc/home-sandbox");
    let run = |extra: &[&str]| {
        let mut args = vec!["init", "--output-dir", out_dir.to_str().unwrap()];
        args.extend_from_slice(extra);
        let mut c = command("http://127.0.0.1:9", None, &args);
        c.env("HSBX_DAEMON_BIN", &bin);
        run_with(&mut c, b"")
    };
    let o = run(&[]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    let token_path = out_dir.join("api-token");
    let env_path = out_dir.join("daemon.env");
    let token = std::fs::read_to_string(&token_path).unwrap().trim().to_string();
    assert_eq!(token.len(), 48);
    assert!(token.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert!(!o.out.contains(&token) && !o.err.contains(&token));
    for p in [&token_path, &env_path] {
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600,
            "{}",
            p.display()
        );
    }
    let env = std::fs::read_to_string(&env_path).unwrap();
    assert!(env.contains("SBX_MAX_VMS=12\n"));
    assert!(env.contains(&format!("SBX_TOKEN_FILE={}\n", token_path.display())));
    let r = rows(&o.out);
    assert!(r["check_config"].starts_with("ok "), "{}", o.out);
    assert!(r["api_token"].ends_with(" 0600"));
    assert!(std::fs::read_to_string(&log)
        .unwrap()
        .contains(&format!("--config {} --check-config", env_path.display())));
    // Never replaced without --yes.
    let o = run(&[]);
    assert_eq!(o.code, 4);
    assert!(o.err.starts_with("error: exists: "), "{}", o.err);
    assert_eq!(std::fs::read_to_string(&token_path).unwrap().trim(), token);
    let o = run(&["--yes", "--json"]);
    assert_eq!(o.code, 0, "{}", o.err);
    let fresh = std::fs::read_to_string(&token_path).unwrap().trim().to_string();
    assert_ne!(fresh, token);
    assert!(!o.out.contains(&fresh) && !o.err.contains(&fresh));
    assert_eq!(json_of(&o.out)["check_config"]["status"], "ok");
}

#[test]
fn init_makes_a_relative_output_dir_absolute() {
    // #664 M9: daemon.env names the token file by an absolute path, whatever folder `hsbx init` ran in.
    let d = tempfile::tempdir().unwrap();
    let (bin, _log) = fake_daemon(d.path());
    let mut c = command("http://127.0.0.1:9", None, &["init", "--output-dir", "rel/conf"]);
    c.env("HSBX_DAEMON_BIN", &bin).current_dir(d.path());
    let o = run_with(&mut c, b"");
    assert_eq!(o.code, 0, "{}", o.err);
    // The working folder as getcwd(3) gives it (TMPDIR may name it through a link).
    let abs = d.path().canonicalize().unwrap().join("rel/conf");
    let env = std::fs::read_to_string(abs.join("daemon.env")).unwrap();
    assert!(
        env.contains(&format!("SBX_TOKEN_FILE={}\n", abs.join("api-token").display())),
        "{env}"
    );
    assert!(
        rows(&o.out)["daemon_env"].starts_with(&abs.display().to_string()),
        "{}",
        o.out
    );
}

#[test]
fn a_config_profile_supplies_url_and_token() {
    let m = Mock::start();
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/hsbx");
    std::fs::create_dir_all(&cfg).unwrap();
    let tf = home.path().join("token");
    std::fs::write(&tf, format!("{TOKEN}\n")).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        format!(
            "default_profile = \"lab\"\n\n[profiles.lab]\nurl = \"{}\"\ntoken_file = \"{}\"\n",
            m.url,
            tf.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(cfg.join("config.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .arg("status");
    let o = run_with(&mut c, b"");
    assert_eq!(o.code, 0, "{}", o.err);
    // A config file others can read: a warning, on stderr only.
    assert!(o.err.starts_with("warning: config_permissions: "), "{}", o.err);
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .args(["--profile", "nope", "status"]);
    let o = run_with(&mut c, b"");
    assert_eq!(
        (o.code, o.err.contains("error: unknown_profile: ")),
        (2, true),
        "{}",
        o.err
    );
}

// ----- bench -----

/// The bench sandboxes still there, by their label.
fn bench_left(m: &Mock) -> Vec<String> {
    let st = m.st();
    let left = |r: &&Value| r["labels"]["hsbx_bench"].is_string() && r["state"] != "destroyed";
    st.sandboxes
        .values()
        .filter(left)
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect()
}

/// Someone else's sandbox. The mock's list ignores every filter, as an older daemon does, so a cleanup that trusted
/// the daemon's `label=` would destroy it.
fn bystander(m: &Mock) -> impl Fn(&Mock) {
    let id = m.add(Some("work"), "running", false);
    move |m| {
        assert_eq!(
            m.st().sandboxes[&id]["state"],
            "running",
            "a bystander was touched"
        )
    }
}

fn creates(m: &Mock) -> Vec<Value> {
    let all = m.requests("POST", "/v1/sandboxes");
    all.into_iter()
        .filter(|(p, _)| p == "/v1/sandboxes")
        .map(|(_, b)| b)
        .collect()
}

fn f(v: &Value) -> f64 {
    v.as_f64().unwrap_or_else(|| panic!("not a number: {v}"))
}

#[test]
fn bench_lifecycle_reports_and_destroys() {
    let m = Mock::start();
    let untouched = bystander(&m);
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("report.json");
    // Longer than the report: what was there before must not survive behind it.
    std::fs::write(&file, "x".repeat(200_000)).unwrap();
    let args = ["bench", "--iterations", "3", "--vcpu", "4", "--json", "--out"];
    let o = hsbx(&m, &[&args[..], &[file.to_str().unwrap()]].concat());
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    let v = json_of(&o.out);
    let on_disk = std::fs::read_to_string(&file).unwrap();
    assert!(!on_disk.contains(TOKEN));
    assert_eq!(serde_json::from_str::<Value>(&on_disk).unwrap(), v);

    assert_eq!((&v["schema_version"], &v["ok"]), (&json!(1), &json!(true)));
    assert_eq!(v["boot_mode"], "cold_kernel_boot");
    assert_eq!(v["quantile_method"], "nearest_rank");
    assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        (&v["daemon_version"], &v["server_url"]),
        (&json!("1.0.0"), &json!(m.url))
    );
    assert_eq!(v["config"]["poll_interval_ms"], 25);
    assert_eq!(v["config"]["active_cmd_set"], false);
    assert_eq!(
        v["host"]["before"]["mem_available_mib"],
        v["host"]["after"]["mem_available_mib"]
    );
    assert_eq!(v["suites"].as_object().unwrap().len(), 1);

    let s = &v["suites"]["lifecycle"];
    assert_eq!(
        (&s["requested"], &s["succeeded"], &s["errors"]),
        (&json!(3), &json!(3), &json!(0))
    );
    let raw = s["raw"].as_array().unwrap();
    assert_eq!(raw.len(), 3);
    for r in raw {
        assert!(f(&r["ready_ms"]) >= f(&r["create_api_ms"]), "{r}");
        assert!(f(&r["first_command_ms"]) >= f(&r["ready_ms"]), "{r}");
        assert!(
            f(&r["resume_first_command_ms"]) >= f(&r["resume_ready_ms"]),
            "{r}"
        );
        assert_eq!((&r["clean_stop"], &r["error"]), (&json!(true), &Value::Null));
    }
    for metric in [
        "create_api_ms",
        "ready_ms",
        "first_command_ms",
        "exec_only_ms",
        "stop_ms",
        "resume_ready_ms",
        "resume_first_command_ms",
        "destroy_ms",
    ] {
        let q = &s["summary"][metric];
        assert_eq!(q["n"], 3, "{metric}");
        assert!(
            f(&q["min"]) <= f(&q["p50"]) && f(&q["p50"]) <= f(&q["max"]),
            "{metric}: {q}"
        );
    }

    let sent = creates(&m);
    assert_eq!(sent.len(), 3);
    for b in &sent {
        // The mock's only base is "generic": the first alias when "base" does not exist.
        assert_eq!(
            (&b["image"], &b["vcpu"], &b["mem_mib"]),
            (&json!("generic"), &json!(4), &json!(2048))
        );
        assert_eq!(
            (&b["disk_gib"], &b["ttl_s"], &b["persistent"]),
            (&json!(16), &json!(600), &json!(false))
        );
        assert_eq!(b["labels"], json!({"hsbx_bench": v["run_id"]}));
    }
    assert!(bench_left(&m).is_empty());
    untouched(&m);

    m.st().more_bases = vec!["dev"];
    let o = hsbx(&m, &["bench", "--iterations", "1", "--base", "dev"]);
    assert_eq!(o.code, 0, "{}", o.err);
    assert_structured(&o.out);
    assert_eq!(rows(&o.out)["boot_mode"], "cold_kernel_boot");
    assert!(o.out.contains("first_command_ms"), "{}", o.out);
    assert_eq!(creates(&m).last().unwrap()["image"], "dev");
}

#[test]
fn bench_lifecycle_cleans_up_after_an_error() {
    let m = Mock::start();
    let untouched = bystander(&m);
    m.st().fail_stop = true;
    let o = hsbx(&m, &["bench", "--json"]);
    assert_eq!(o.code, 1, "{}", o.err);
    assert_eq!(json_of(&o.err)["error"]["code"], "internal");
    // What was measured before the failure is still reported, as a failed run.
    let v = json_of(&o.out);
    assert_eq!(
        (&v["ok"], &v["failure"]["code"]),
        (&json!(false), &json!("internal"))
    );
    let s = &v["suites"]["lifecycle"];
    assert_eq!(
        (&s["attempted"], &s["succeeded"], &s["errors"]),
        (&json!(1), &json!(0), &json!(1))
    );
    assert_eq!(
        (&s["summary"]["ready_ms"]["n"], &s["summary"]["stop_ms"]),
        (&json!(1), &Value::Null)
    );
    assert!(bench_left(&m).is_empty());
    untouched(&m);

    let o = hsbx(&m, &["bench", "--json", "--keep-on-error"]);
    assert_eq!(o.code, 1, "{}", o.err);
    let kept = bench_left(&m);
    assert_eq!(kept.len(), 1);
    assert_eq!(json_of(&o.out)["cleanup"]["kept"], json!(kept));
    assert!(
        o.err.contains("sandboxes_kept") && o.err.contains(&kept[0]),
        "{}",
        o.err
    );
}

#[test]
fn bench_destroys_a_sandbox_whose_create_answer_was_lost() {
    let m = Mock::start();
    let untouched = bystander(&m);
    m.st().lose_create = true;
    let o = hsbx(&m, &["bench", "--json"]);
    assert_eq!(o.code, 1, "{}", o.err);
    assert_eq!(creates(&m).len(), 1);
    assert_eq!(json_of(&o.out)["cleanup"], json!({"kept": [], "leftover": []}));
    assert!(bench_left(&m).is_empty());
    untouched(&m);

    // Kept on error, it is named all the same: only its label tells of it.
    let o = hsbx(&m, &["bench", "--json", "--keep-on-error"]);
    assert_eq!(o.code, 1, "{}", o.err);
    let kept = bench_left(&m);
    assert_eq!(kept.len(), 1);
    assert_eq!(json_of(&o.out)["cleanup"], json!({"kept": kept, "leftover": []}));
    assert!(
        o.err.contains("sandboxes_kept") && o.err.contains(&kept[0]),
        "{}",
        o.err
    );
    untouched(&m);
}

#[test]
fn bench_burst_counts_refusals() {
    let m = Mock::start();
    m.st().max_live = Some(5);
    let o = hsbx(&m, &["bench", "--suite", "burst", "--concurrency", "8", "--json"]);
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    let v = json_of(&o.out);
    let s = &v["suites"]["burst"];
    assert_eq!((&s["attempted"], &s["succeeded"]), (&json!(8), &json!(5)));
    assert_eq!((&s["refused_503"], &s["errors"]), (&json!(3), &json!(0)));
    assert_eq!(s["failures_by_code"], json!({"capacity_exhausted": 3}));
    // The quantiles are of the VMs that booted, and the rate counts only those.
    assert_eq!(s["summary"]["first_command_ms"]["n"], 5);
    let rate = 5.0 * 1000.0 / f(&s["batch_wall_ms"]);
    assert!((f(&s["effective_vms_per_sec"]) - rate).abs() < 0.01 * rate, "{s}");
    assert!(f(&s["batch_wall_ms"]) >= f(&s["summary"]["first_command_ms"]["max"]));
    assert_eq!(s["raw"].as_array().unwrap().len(), 8);
    assert!(bench_left(&m).is_empty());

    // Nothing admitted: nothing measured, and that is a failure.
    m.st().max_live = Some(0);
    let o = hsbx(&m, &["bench", "--suite", "burst", "--json"]);
    assert_eq!(o.code, 1);
    let v = json_of(&o.out);
    assert_eq!(v["failure"]["code"], "nothing_measured");
    assert_eq!(v["suites"]["burst"]["refused_503"], 8);
    assert_eq!(v["suites"]["burst"]["effective_vms_per_sec"], Value::Null);
}

#[test]
fn bench_density_idle_and_active() {
    let m = Mock::start();
    let untouched = bystander(&m);
    let density = ["bench", "--suite", "density", "--density-count", "4", "--json"];
    let o = hsbx(&m, &density);
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    let v = json_of(&o.out);
    let s = &v["suites"]["density"];
    assert_eq!(
        (&s["guest_mode"], &s["ramp_ended"]),
        (&json!("idle"), &json!("complete"))
    );
    assert_eq!(
        (&s["running_before"], &s["running_after"]),
        (&json!(1), &json!(5))
    );
    // The mock charges 512 MiB for each live VM.
    assert_eq!(s["mem_avail_before_mib"], 90_000 - 512);
    assert_eq!(s["mem_avail_after_mib"], 90_000 - 5 * 512);
    assert_eq!(
        (&s["delta_mem_avail_mib"], &s["avg_mem_per_vm_mib"]),
        (&json!(2048), &json!(512.0))
    );
    assert!(f(&s["last_quartile_vms_per_sec"]) > 0.0 && f(&s["first_quartile_vms_per_sec"]) > 0.0);
    assert!(bench_left(&m).is_empty());

    let secret = "WORKLOAD_KEY=abc123 ./load"; // secret-scan: allow
    let o = hsbx(&m, &[&density[..], &["--active-cmd", secret]].concat());
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    assert!(!o.out.contains("abc123") && !o.err.contains("abc123"));
    let v = json_of(&o.out);
    let s = &v["suites"]["density"];
    assert_eq!(
        (&s["guest_mode"], &v["config"]["active_cmd_set"]),
        (&json!("active"), &json!(true))
    );
    assert_eq!(s["avg_mem_per_vm_mib"], 612.0);
    assert!(s["raw"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["active_ok"] == true));

    // A workload that fails is an error: its VM was not under the load the report claims.
    let o = hsbx(&m, &[&density[..], &["--active-cmd", "false"]].concat());
    assert_eq!(o.code, 1);
    let v = json_of(&o.out);
    assert_eq!(
        v["suites"]["density"]["failures_by_code"],
        json!({"command_failed": 4})
    );
    assert!(bench_left(&m).is_empty());
    untouched(&m);
}

/// The daemon only moves a sandbox whose VMM was OOM-killed to `stopped`; its commands had already succeeded.
#[test]
fn bench_density_counts_only_vms_still_up() {
    // Active: the last of 8 loads costs 4 VMs. Idle: the 4th VM's first command costs the first.
    for (n, lost, active, avg) in [("8", 4, true, 612.0), ("4", 1, false, 512.0)] {
        let m = Mock::start();
        let count: usize = n.parse().unwrap();
        m.st().oom = Some((if active { 2 * count } else { count }, lost));
        let mut args = vec!["bench", "--suite", "density", "--density-count", n, "--json"];
        if active {
            args.extend(["--active-cmd", "load"]);
        }
        let o = hsbx(&m, &args);
        assert_eq!(o.code, 1, "{}{}", o.out, o.err);
        let v = json_of(&o.out);
        assert_eq!(
            (&v["ok"], &v["failure"]["code"]),
            (&json!(false), &json!("vm_lost"))
        );
        let s = &v["suites"]["density"];
        assert_eq!(
            (&s["live"], &s["succeeded"], &s["errors"]),
            (&json!(count - lost), &json!(count - lost), &json!(lost)),
            "{s}"
        );
        assert_eq!(s["failures_by_code"], json!({ "vm_lost": lost }));
        assert_eq!(s["running_after"], count - lost);
        assert_eq!(s["avg_mem_per_vm_mib"], avg);
        // They did boot: the ramp's own numbers stand.
        assert_eq!(
            (&s["ramp_ended"], &s["summary"]["ready_ms"]["n"]),
            (&json!("complete"), &json!(count))
        );
        let rate = count as f64 * 1000.0 / f(&s["ramp_wall_ms"]);
        assert!((f(&s["vms_per_sec"]) - rate).abs() < 0.01 * rate, "{s}");
        for (i, r) in s["raw"].as_array().unwrap().iter().enumerate() {
            let code = if i < lost { json!("vm_lost") } else { Value::Null };
            assert_eq!(r["error"]["code"], code, "{r}");
        }
        assert!(bench_left(&m).is_empty());
    }
}

#[test]
fn bench_density_stops_at_the_first_refusal() {
    let m = Mock::start();
    m.st().max_live = Some(3);
    let o = hsbx(
        &m,
        &["bench", "--suite", "density", "--density-count", "10", "--json"],
    );
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    let v = json_of(&o.out);
    let s = &v["suites"]["density"];
    assert_eq!((&s["requested"], &s["live"]), (&json!(10), &json!(3)));
    assert_eq!(
        (&s["ramp_ended"], &s["refused_503"]),
        (&json!("refused"), &json!(1))
    );
    assert_eq!(s["avg_mem_per_vm_mib"], 512.0);
    assert_eq!(creates(&m).len(), 4);
    assert!(bench_left(&m).is_empty());
}

#[test]
fn bench_interrupted_destroys_its_sandboxes() {
    for (sig, suite) in [(libc::SIGINT, "lifecycle"), (libc::SIGTERM, "burst")] {
        let m = Mock::start();
        let untouched = bystander(&m);
        m.st().stuck = true;
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("report.json");
        // Kept on error, never on an interrupt.
        let args = [
            "bench",
            "--suite",
            suite,
            "--keep-on-error",
            "--out",
            file.to_str().unwrap(),
        ];
        let child = command(&m.url, Some(TOKEN), &args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let want = if suite == "burst" { 8 } else { 1 };
        let deadline = Instant::now() + Duration::from_secs(20);
        while bench_left(&m).len() < want {
            assert!(Instant::now() < deadline, "no sandbox to interrupt");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: signalling our own, unreaped child.
        unsafe { libc::kill(child.id() as i32, sig) };
        let o = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(128 + sig), "{err}");
        assert!(
            o.stdout.is_empty() && err.contains("error: interrupted: "),
            "{err}"
        );
        assert!(bench_left(&m).is_empty(), "{suite}: left behind");
        assert!(!file.exists(), "an empty report was left");
        untouched(&m);
    }
}

/// A bench whose stderr is read as it runs, to signal it at a known point.
struct Bench {
    child: std::process::Child,
    err: std::io::BufReader<std::process::ChildStderr>,
}

impl Bench {
    fn start(c: &mut Command) -> Bench {
        let mut child = c
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let err = std::io::BufReader::new(child.stderr.take().unwrap());
        Bench { child, err }
    }

    fn signal(&self, sig: i32) {
        // SAFETY: signalling our own, unreaped child.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, sig) }, 0);
    }

    /// Reads stderr up to the line with `what`.
    fn until(&mut self, what: &str) {
        let mut seen = String::new();
        while !seen.contains(what) {
            let n = std::io::BufRead::read_line(&mut self.err, &mut seen).unwrap();
            assert!(n > 0, "ended without {what:?}: {seen}");
        }
    }

    /// The exit status and stdout; fails if it takes `secs`.
    fn end(mut self, secs: u64) -> (std::process::ExitStatus, String) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while self.child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                panic!("still running after {secs} s");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let o = self.child.wait_with_output().unwrap();
        (o.status, String::from_utf8(o.stdout).unwrap())
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "no {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The suite's own DELETE is the first; a second one is the final cleanup at work.
fn in_final_cleanup(m: &Mock) {
    wait_for("final cleanup", || {
        m.requests("DELETE", "/v1/sandboxes/").len() >= 2
    });
}

#[test]
fn bench_interrupted_in_the_final_cleanup_finishes_it_and_prints_no_report() {
    let m = Mock::start();
    let untouched = bystander(&m);
    m.st().fail_destroy = true;
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("report.json");
    let args = ["bench", "--iterations", "1", "--out", file.to_str().unwrap()];
    let mut b = Bench::start(&mut command(&m.url, Some(TOKEN), &args));
    in_final_cleanup(&m);
    b.signal(libc::SIGINT);
    b.until("interrupted");
    m.st().fail_destroy = false;
    let (status, out) = b.end(20);
    assert_eq!((status.code(), out.as_str()), (Some(128 + libc::SIGINT), ""));
    assert!(bench_left(&m).is_empty(), "the cleanup was not finished");
    assert!(!file.exists(), "an empty report was left");
    untouched(&m);
}

#[test]
fn bench_second_signal_in_the_final_cleanup_ends_it_at_once() {
    use std::os::unix::process::ExitStatusExt;
    let m = Mock::start();
    m.st().fail_destroy = true;
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("report.json");
    let args = ["bench", "--iterations", "1", "--out", file.to_str().unwrap()];
    let mut b = Bench::start(&mut command(&m.url, Some(TOKEN), &args));
    in_final_cleanup(&m);
    b.signal(libc::SIGINT);
    b.until("interrupted");
    b.signal(libc::SIGTERM);
    let (status, out) = b.end(2);
    assert_eq!((status.signal(), out.as_str()), (Some(libc::SIGTERM), ""));
    assert!(!file.exists(), "an empty report was left");
}

#[test]
fn bench_interrupted_in_the_closing_health_call() {
    for keep in [false, true] {
        let m = Mock::start();
        let untouched = bystander(&m);
        {
            let mut s = m.st();
            s.hang_health = true;
            // A failed run, so that `--keep-on-error` keeps its sandbox: an interrupt still destroys it.
            s.fail_stop = keep;
        }
        let mut args = vec!["bench", "--iterations", "1"];
        if keep {
            args.push("--keep-on-error");
        }
        let b = Bench::start(&mut command(&m.url, Some(TOKEN), &args));
        wait_for("closing health call", || {
            m.requests("GET", "/v1/health").len() == 2
        });
        assert_eq!(bench_left(&m).len(), usize::from(keep));
        b.signal(libc::SIGTERM);
        let (status, out) = b.end(10);
        assert_eq!((status.code(), out.as_str()), (Some(128 + libc::SIGTERM), ""));
        assert!(bench_left(&m).is_empty());
        untouched(&m);
    }
}

#[test]
fn bench_under_nohup_outlives_a_hangup() {
    use std::os::unix::process::CommandExt;
    let m = Mock::start();
    m.st().stuck = true;
    let mut c = command(&m.url, Some(TOKEN), &["bench", "--iterations", "1", "--json"]);
    // SAFETY: signal(2) is async-signal-safe; this is what nohup(1) does.
    unsafe {
        c.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        })
    };
    let mut b = Bench::start(&mut c);
    wait_for("sandbox", || bench_left(&m).len() == 1);
    b.signal(libc::SIGHUP);
    // Several signal polls later it is still at work.
    std::thread::sleep(Duration::from_millis(500));
    assert!(b.child.try_wait().unwrap().is_none(), "ended by SIGHUP");
    m.st().stuck = false;
    let (status, out) = b.end(20);
    assert_eq!(status.code(), Some(0));
    assert_eq!(json_of(&out)["ok"], true);
    assert!(bench_left(&m).is_empty());
}

#[test]
fn bench_usage() {
    let m = Mock::start();
    let o = hsbx(&m, &["bench", "--help"]);
    assert_eq!(o.code, 0);
    for flag in [
        "--suite",
        "--density-count",
        "--active-cmd",
        "--keep-on-error",
        "--out",
    ] {
        assert!(o.out.contains(flag), "{flag}: {}", o.out);
    }
    for args in [
        &["--suite", "warm"][..],
        &["--iterations", "0"],
        &["--concurrency", "129"],
        &["--density-count", "many"],
        &["--active-cmd", "true"],
        &["--nope"],
        &["extra"],
        &["--out", "/nonexistent/dir/report.json"],
        // A warm base (the mock has "w1") is no fresh disk; the other name is nothing at all.
        &["--base", "w1"],
        &["--base", "nope"],
    ] {
        let o = hsbx(&m, &[&["bench"][..], args].concat());
        assert_eq!((o.code, o.out.is_empty()), (2, true), "{args:?}: {}", o.err);
    }
    assert!(creates(&m).is_empty(), "a usage error created a sandbox");
    let o = run_with(&mut command("http://127.0.0.1:9", Some(TOKEN), &["bench"]), b"");
    assert_eq!(o.code, 3, "{}", o.err);
}
