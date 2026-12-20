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
    ws_starts: Vec<Value>,
    ws_msgs: Vec<Value>,
    ws_stdin: Vec<u8>,
    accept: Vec<String>,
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
        .route("/v1/sandboxes", get(list).post(create))
        .route("/v1/sandboxes/{id}", get(show).delete(destroy).patch(patch))
        .route("/v1/sandboxes/{id}/exec/ws", get(exec_ws))
        .route("/v1/sandboxes/{id}/exec/{exec_id}/signal", post(signal))
        .route("/v1/sandboxes/{id}/{verb}", post(verb))
        .route("/v1/bases", get(bases))
        .route("/v1/bases/gc", delete(bases_gc))
        .route("/v1/warm-bases", get(warm_list).post(warm_save))
        .route("/v1/warm-bases/{name}", delete(warm_delete))
        .with_state(st)
}

async fn health(State(st): State<S>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    if let Some(r) = gate(&st, &h, &m, &uri, b"") {
        return r;
    }
    Json(json!({"ok": true, "paused": false, "version": "1.0.0", "fs_type": "ext4", "active_vms": 1, "max_vms": 12,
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
    let mut s = st.lock().unwrap();
    if let Some(n) = b["name"].as_str() {
        if find(&s, n).is_some() {
            return err(409, "name_conflict");
        }
    }
    s.next += 1;
    let id = format!("sbx_{:016x}", s.next);
    let row = json!({"id": id, "name": b["name"], "state": "starting", "persistent": b["persistent"] == true,
        "needs_fsck": false, "image": b["image"], "vcpu": b["vcpu"].as_u64().unwrap_or(2), "mem_gb": 2.0,
        "disk_gb": 10, "up_s": 0, "labels": b["labels"].as_object().cloned().unwrap_or_default(),
        "created_at": now()});
    s.sandboxes.insert(id.clone(), row);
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
    let row = s.sandboxes.get_mut(&id).unwrap();
    // A crash-looping guest: stopped again by the time it is looked at.
    if row["crash_loop"] == true && row["state"] == "starting" {
        row["state"] = json!("stopped");
        row["error"] = json!("the guest exited");
    }
    // A booting sandbox is running by the time it is looked at.
    if row["state"] == "starting" {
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
    Json(json!({
        "bases": [{"name": "generic", "bytes": 1u64 << 20, "sha256": "ab".repeat(32), "pinned_by": ["sbx_0000000000000001"]}],
        "pinned_store": [{"sha256": "cd".repeat(32), "size_bytes": 2048, "aliases": [], "pinned_by": ["sbx_0000000000000002"]}]
    }))
    .into_response()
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
