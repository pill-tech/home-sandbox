//! End-to-end API tests against the mock backend: the real guest agent behind an emulated Firecracker
//! hybrid-vsock socket, a recording `ip`/`bridge` runner and a fake host probe. No `/dev/kvm`, no root.

use crate::admission::tests::FakeProbe;
use crate::api::{router_with, ActiveExecs, AppState};
use crate::auth::Token;
use crate::backend::mock::MockBackend;
use crate::config::Config;
use crate::db::Db;
use crate::manager::{Manager, VmUser};
use crate::net::tests::Recorder;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

pub(crate) const TOKEN: &str = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"; // secret-scan: allow

pub(crate) struct Env {
    pub(crate) app: Router,
    pub(crate) mgr: Arc<Manager>,
    pub(crate) runner: Arc<Recorder>,
    pub(crate) backend: Arc<MockBackend>,
    pub(crate) probe: Arc<FakeProbe>,
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) cfg: Config,
    /// The router's running WebSocket execs (for the out-of-band signal endpoint).
    pub(crate) execs: ActiveExecs,
}

pub(crate) fn env_with(tweak: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let mut cfg = Config {
        db_path: p.join("state.db"),
        pool_root: p.to_path_buf(),
        bases_dir: p.join("bases"),
        vms_dir: p.join("vms"),
        run_dir: p.join("run"),
        spool_dir: p.join("tmp"),
        kernel_path: p.join("bases/kernel/vmlinux"),
        boot_timeout_s: 5,
        snapshots_dir: p.join("cold"),
        // The mock's upper is never formatted (the recorder only logs mkfs.ext4): no fsck here.
        e2fsck_bin: "".into(),
        snap_threads: 2,
        snap_zstd_level: 3,
        // Phase 4: never the host's real sentinel.
        pause_file: p.join("paused"),
        ..Config::default()
    };
    tweak(&mut cfg);
    std::fs::create_dir_all(p.join("bases/kernel")).unwrap();
    std::fs::write(&cfg.kernel_path, b"kernel").unwrap();
    std::fs::write(p.join("bases/smoke-docker.erofs"), b"erofs").unwrap();
    std::fs::create_dir_all(p.join("workspace/src")).unwrap();
    std::fs::write(p.join("workspace/src/main.rs"), b"fn main() {}\n").unwrap();
    for d in [&cfg.run_dir, &cfg.vms_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let runner = Arc::new(Recorder::new());
    let backend = Arc::new(MockBackend::new(p.join("workspace")));
    let probe = Arc::new(FakeProbe::new(90_000, 50.0));
    let user = VmUser {
        uid_base: 2_000_000,
        kvm_gid: None,
    };
    let db = Db::open(&cfg.db_path).unwrap();
    let mgr = Manager::new(
        cfg.clone(),
        db,
        probe.clone(),
        runner.clone(),
        backend.clone(),
        user,
        sbx_snapstore::Store::open(&cfg.snapshots_dir).unwrap(),
    );
    let execs = ActiveExecs::default();
    let app = router_with(
        AppState {
            mgr: mgr.clone(),
            token: Token::from_secret(TOKEN).unwrap(),
        },
        execs.clone(),
    );
    Env {
        app,
        mgr,
        runner,
        backend,
        probe,
        _dir: dir,
        cfg,
        execs,
    }
}

pub(crate) fn env() -> Env {
    env_with(|_| {})
}

pub(crate) async fn call_raw(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    auth: Option<&str>,
) -> (StatusCode, Vec<u8>, axum::http::HeaderMap) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    let req = b
        .body(
            body.map(|v| Body::from(v.to_string()))
                .unwrap_or_else(Body::empty),
        )
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, bytes, parts.headers)
}

pub(crate) async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, b, _) = call_raw(app, method, uri, body, Some(&format!("Bearer {TOKEN}"))).await;
    let v = serde_json::from_slice(&b).unwrap_or(Value::Null);
    (s, v)
}

pub(crate) async fn create_running(e: &Env) -> String {
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "thr_test", "project": "prj_test", "vcpu": 2, "mem_mib": 1024, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["state"], "starting");
    let id = v["id"].as_str().unwrap().to_string();
    assert!(crate::storage::valid_id(&id));
    let t = Instant::now();
    loop {
        let (_, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
        if v["state"] == "running" {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "never ran: {v}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_is_required_and_never_echoes_the_token() {
    let e = env();
    for a in [
        None,
        Some("Bearer nope".to_string()),
        Some(TOKEN.to_string()),
        Some(format!("Bearer {TOKEN}x")),
    ] {
        let (s, b, _) = call_raw(&e.app, "GET", "/v1/health", None, a.as_deref()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["error"]["code"], "unauthorized");
        assert!(!String::from_utf8_lossy(&b).contains(TOKEN));
    }
    let (s, v) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(s, StatusCode::OK);
    for k in [
        "ok",
        "active_vms",
        "max_vms",
        "ram_allocated_mib",
        "ram_budget_mib",
        "disk_free_pct",
        "disk_floor_pct",
    ] {
        assert!(!v[k].is_null(), "{k} missing in {v}");
    }
    assert_eq!(v["ok"], true);
    assert_eq!(v["ram_budget_mib"], 81920);
    let (s, v) = call(&e.app, "GET", "/v1/nope", None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_requests_are_400() {
    let e = env();
    for body in [
        json!({"image": "smoke-docker", "thread": "t", "vcpu": 17}),
        json!({"image": "smoke-docker", "thread": "t", "mem_mib": 100}),
        json!({"image": "smoke-docker", "thread": "t", "disk_gib": 257}),
        json!({"image": "../etc/passwd", "thread": "t"}),
        json!({"image": "missing", "thread": "t"}),
        json!({"image": "smoke-docker", "thread": "a\nb"}),
        json!({"image": "smoke-docker", "thread": "t", "surprise": 1}),
    ] {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {v}");
        // Phase 4: an image that is neither an EROFS base nor a warm base has its own code (the plugin's `not_found`).
        let want = if body["image"] == "missing" {
            "unknown_image"
        } else {
            "bad_request"
        };
        assert_eq!(v["error"]["code"], want, "{body} -> {v}");
    }
    let (s, _) = call(&e.app, "GET", "/v1/sandboxes/-rf", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(e.backend.launched.lock().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_fails_fast_with_503() {
    let e = env_with(|c| c.max_vms = 1);
    let _first = create_running(&e).await;
    let body = json!({"image": "smoke-docker", "thread": "thr_test", "mem_mib": 1024, "disk_gib": 4});
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "capacity_exhausted");
    assert!(v["error"]["message"].as_str().unwrap().contains("max concurrent"));

    let e = env();
    e.probe.disk.store(500, Ordering::SeqCst); // 5% free < 10% floor
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert!(t.elapsed() < Duration::from_millis(500));
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("disk floor"));
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["ok"], false);

    let e = env();
    e.probe.mem.store(12288 + 512, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("memory pressure"));

    let e = env_with(|c| c.ram_budget_mib = 1536);
    let _a = create_running(&e).await;
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("RAM budget"));
    assert_eq!(e.backend.launched.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_lifecycle_exec_sync_stop_destroy() {
    let e = env();
    let id = create_running(&e).await;
    let tap = crate::net::tap_name(&id);
    let calls = e.runner.calls();
    assert!(
        calls.contains(&format!("bridge link set dev {tap} isolated on")),
        "{calls:?}"
    );
    assert!(calls.contains(&format!("ip link set dev {tap} master br-sbx")));
    let spec = e.backend.launched.lock().unwrap()[0].clone();
    assert_eq!(spec.cid, 3);
    assert_eq!((spec.uid, spec.gid), (2_000_003, 2_000_003));
    assert!(calls.contains(&format!("ip tuntap add dev {tap} mode tap user 2000003")));
    assert!(calls.contains(
        &"ip neigh replace 10.200.0.10 lladdr 06:00:0a:c8:00:0a dev br-sbx nud permanent".to_string()
    ));
    assert!(e
        .runner
        .has(&format!("taps {{ \"{tap}\" : jump tap_{} }}", &tap[4..])));
    assert!(
        spec.boot_args.starts_with("8250.nr_uarts=0 quiet "),
        "{}",
        spec.boot_args
    );
    assert!(spec
        .boot_args
        .contains("ip=10.200.0.10::10.200.0.1:255.255.0.0::eth0:off:10.64.0.1"));
    assert!(spec.upper.ends_with(format!("{id}/upper.ext4")));
    assert_eq!(std::fs::metadata(&spec.upper).unwrap().len(), 4 << 30);

    // list / count / show
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(v["active"], 1);
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes?limit=1", None).await;
    let s0 = &v["sandboxes"][0];
    assert_eq!(
        (s0["id"].as_str(), s0["thread"].as_str(), s0["project"].as_str()),
        (Some(id.as_str()), Some("thr_test"), Some("prj_test"))
    );
    assert_eq!(
        (s0["cpu"].as_u64(), s0["ram_gb"].as_f64(), s0["image"].as_str()),
        (Some(2), Some(1.0), Some("smoke-docker"))
    );
    assert!(v["next"].is_null());

    // exec: raw stdin through, stdout/stderr separate, exact exit code
    let stdin = b"line1\n\x00\xffbin".to_vec();
    let (s, b, h) = call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({
            "cmd": ["sh", "-c", "cat; echo oops >&2; exit 42"],
            "stdin_b64": base64::engine::general_purpose::STANDARD.encode(&stdin),
        })),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/x-ndjson");
    let (mut out, mut err, mut code) = (vec![], vec![], None);
    for line in String::from_utf8(b).unwrap().lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        let dec = |v: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v["b64"].as_str().unwrap())
                .unwrap()
        };
        match v["type"].as_str().unwrap() {
            "stdout" => out.extend(dec(&v)),
            "stderr" => err.extend(dec(&v)),
            "exit" => code = v["code"].as_i64(),
            t => panic!("unexpected {t}"),
        }
    }
    assert_eq!(out, stdin);
    assert_eq!(err, b"oops\n");
    assert_eq!(code, Some(42));

    // exec timeout kills the process group
    let (_, b, _) = call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": ["sleep", "30"], "timeout_s": 1})),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    let text = String::from_utf8(b).unwrap();
    assert!(text.contains("\"timeout\""), "{text}");
    assert!(text.contains("\"code\":137"), "{text}");

    // sync: tar with X-Sync-Bytes
    let (s, b, h) = call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/sync"),
        Some(json!({"path": "src"})),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-sync-bytes"].to_str().unwrap(), b.len().to_string());
    let mut ar = tar::Archive::new(&b[..]);
    let names: Vec<String> = ar
        .entries()
        .unwrap()
        .map(|en| en.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n.ends_with("main.rs")), "{names:?}");
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/sync"),
        Some(json!({"path": "../.."})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        std::fs::read_dir(&e.cfg.spool_dir).unwrap().next().is_none(),
        "spool must not leave files"
    );

    // stop -> stopped, TAP gone, leases released, upper kept
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    assert!(e.runner.calls().contains(&format!("ip link del dev {tap}")));
    assert!(e.runner.has("ip neigh del 10.200.0.10 dev br-sbx"));
    assert!(e.runner.has(&format!(
        "nft delete chain bridge home_sandbox_l2 tap_{}",
        &tap[4..]
    )));
    let row = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!((row.ip, row.cid, row.tap), (None, None, None));
    assert!(spec.upper.exists());
    assert_eq!(e.backend.live(), 0);
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": ["true"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(v["active"], 0);

    // destroy: idempotent, files gone, unknown ids are fine too
    for _ in 0..2 {
        let (s, v) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
        assert_eq!(
            (s, v["state"].as_str(), v["id"].as_str()),
            (StatusCode::OK, Some("destroyed"), Some(id.as_str()))
        );
    }
    assert!(!spec.upper.exists());
    let (s, _) = call(&e.app, "DELETE", "/v1/sandboxes/sbx_ffffffffffffffff", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // the released IP/CID are handed out again
    let id2 = create_running(&e).await;
    let spec2 = e.backend.launched.lock().unwrap()[1].clone();
    assert_eq!(spec2.cid, 3);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id2}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tap_isolation_failure_aborts_the_vm() {
    let e = env();
    *e.runner.fail_on.lock().unwrap() = Some("isolated on".into());
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let id = v["id"].as_str().unwrap().to_string();
    let t = Instant::now();
    let row = loop {
        let r = e.mgr.db().get(&id).unwrap().unwrap();
        if r.state == "failed" {
            break r;
        }
        assert!(t.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(row.error.unwrap().contains("isolat"));
    assert_eq!((row.ip, row.cid, row.tap), (None, None, None));
    // M5: GET shows the failure and its error; it holds no capacity; DELETE ends it.
    let (s, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("failed")), "{v}");
    assert!(v["error"].as_str().unwrap().contains("isolat"), "{v}");
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(v["active"], 0);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("failed")));
    assert_eq!(
        e.backend.launched.lock().unwrap().len(),
        0,
        "firecracker must never start"
    );
    let tap = crate::net::tap_name(&id);
    assert!(!e.runner.calls().contains(&format!("ip link set dev {tap} up")));
    assert!(e.runner.calls().contains(&format!("ip link del dev {tap}")));
    assert!(!crate::storage::vm_dir(&e.cfg, &id).exists());
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(e.mgr.lock_entries(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_timeout_and_launch_failure_clean_up() {
    let e = env_with(|c| c.boot_timeout_s = 1);
    *e.backend.boot_delay_ms.lock().unwrap() = 5_000;
    let (_, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    let id = v["id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!(r.state, "failed");
    assert!(r.error.unwrap().contains("not ready"));
    assert_eq!(e.backend.live(), 0);

    let e = env();
    *e.backend.fail_launch.lock().unwrap() = true;
    let (_, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    let id = v["id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.ip), ("failed", None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_exec_is_bidirectional() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as M;

    let e = env();
    let id = create_running(&e).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let url = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws");
    let unauth = tokio_tungstenite::connect_async(url.clone().into_client_request().unwrap()).await;
    assert!(unauth.is_err(), "WebSocket upgrade must need the token");

    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.send(M::Text(
        json!({"cmd": ["sh", "-c", "tr a-z A-Z; echo done >&2; exit 5"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    ws.send(M::Binary(b"hello ".to_vec().into())).await.unwrap();
    ws.send(M::Binary(b"world\n".to_vec().into())).await.unwrap();
    ws.send(M::Text(json!({"type": "eof"}).to_string().into()))
        .await
        .unwrap();
    let (mut out, mut err, mut code, mut close) = (vec![], vec![], None, None);
    let mut exec_id = None;
    let mut first = true;
    while let Some(m) = ws.next().await {
        let m = m.unwrap();
        // The first message is the exec's id for out-of-band signals.
        if std::mem::take(&mut first) {
            let M::Text(t) = &m else {
                panic!("the first message is not the started frame: {m:?}")
            };
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            assert_eq!(v["type"], "started", "{v}");
            exec_id = v["exec_id"].as_str().map(str::to_string);
            continue;
        }
        match m {
            M::Binary(b) => match b[0] {
                1 => out.extend_from_slice(&b[1..]),
                2 => err.extend_from_slice(&b[1..]),
                x => panic!("stream {x}"),
            },
            M::Text(t) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                assert_eq!(v["type"], "exit", "{v}");
                code = v["code"].as_i64();
            }
            M::Close(f) => {
                close = f;
                break;
            }
            _ => {}
        }
    }
    assert_eq!(out, b"HELLO WORLD\n");
    assert_eq!(err, b"done\n");
    // After the exit the Close frame is a normal one that names the guest's exit.
    let close = close.expect("a Close frame with a code");
    assert_eq!(u16::from(close.code), 1000);
    assert!(close.reason.as_str().starts_with("guest_exit "), "{close:?}");
    assert_eq!(code, Some(5));
    let exec_id = exec_id.expect("no exec_id in the started frame");
    assert!(
        sbx_proto::valid_exec_id(&exec_id) && exec_id.starts_with("ex_"),
        "{exec_id}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_reconciles_to_a_clean_host() {
    let e = env();
    let id = create_running(&e).await;
    *e.runner.links.lock().unwrap() = vec!["br-sbx".into(), crate::net::tap_name(&id)];
    // Simulate `kill -9` of the daemon: the DB still says running, files and TAP are still there.
    let db = Db::open(&e.cfg.db_path).unwrap();
    let rep = crate::reconcile::reconcile(&e.cfg, &db, e.runner.as_ref()).unwrap();
    // The row's own TAP goes in step 2 (rows), so the stray-TAP sweep (`taps`) finds nothing left.
    assert_eq!((rep.rows, rep.taps, rep.dirs), (1, 0, 1), "{rep:?}");
    let tap = crate::net::tap_name(&id);
    assert!(e.runner.calls().contains(&format!("ip link del dev {tap}")));
    assert!(e
        .runner
        .links
        .lock()
        .unwrap()
        .iter()
        .all(|l| !l.starts_with("sbx-")));
    let r = db.get(&id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.ip, r.cid), ("destroyed", None, None));
    assert!(!crate::storage::vm_dir(&e.cfg, &id).exists());
    assert!(!crate::storage::run_dir(&e.cfg, &id).exists());
}

pub(crate) async fn exec_lines(e: &Env, id: &str, body: Value) -> (Vec<Value>, Vec<u8>) {
    let (s, b, _) = call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(body),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut out = vec![];
    let lines: Vec<Value> = String::from_utf8(b)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for v in &lines {
        if v["type"] == "stdout" {
            out.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(v["b64"].as_str().unwrap())
                    .unwrap(),
            );
        }
    }
    (lines, out)
}

async fn sync_raw(e: &Env, id: &str, path: &str) -> (StatusCode, Vec<u8>) {
    let (s, b, _) = call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/sync"),
        Some(json!({ "path": path })),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    (s, b)
}

fn err_code(b: &[u8]) -> String {
    serde_json::from_slice::<Value>(b).unwrap_or(Value::Null)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_large_stdin_and_stdout_does_not_deadlock() {
    let e = env();
    let id = create_running(&e).await;
    // The child prints 3 MB before it reads any of its 1 MiB stdin (both far beyond the pipe and socket
    // buffers; 1 MiB keeps the base64 body under axum's 2 MB request limit): the old handler wrote all of
    // stdin first and hung forever (P2-5).
    let stdin = vec![b'i'; 1 << 20];
    let body = json!({
        "cmd": ["sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' a; wc -c; echo done"],
        "stdin_b64": base64::engine::general_purpose::STANDARD.encode(&stdin),
        "timeout_s": 60,
    });
    let (lines, out) = tokio::time::timeout(Duration::from_secs(60), exec_lines(&e, &id, body))
        .await
        .expect("exec deadlocked");
    assert_eq!(lines.last().unwrap()["type"], "exit", "{:?}", lines.last());
    assert_eq!(lines.last().unwrap()["code"], 0);
    assert_eq!(out.iter().filter(|b| **b == b'a').count(), 3_000_000);
    let tail = String::from_utf8_lossy(&out[3_000_000..]).to_string();
    assert!(
        tail.contains(&(1u64 << 20).to_string()) && tail.ends_with("done\n"),
        "{tail}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_agent_exec_is_cut_off_after_the_grace() {
    let e = env_with(|c| c.kill_grace_s = 1);
    *e.backend.hostile.lock().unwrap() = true;
    let id = create_running(&e).await;
    let t = Instant::now();
    let (lines, _) = tokio::time::timeout(
        Duration::from_secs(20),
        exec_lines(&e, &id, json!({"cmd": ["sleep", "30"], "timeout_s": 1})),
    )
    .await
    .expect("exec against a hostile agent never ended (M7)");
    let el = t.elapsed();
    assert!(
        el >= Duration::from_secs(2) && el < Duration::from_secs(8),
        "{el:?}"
    );
    let types: Vec<&str> = lines.iter().map(|v| v["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["timeout", "error"], "{lines:?}");
    assert_eq!(lines[1]["code"], "agent_unresponsive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_is_capped_at_the_byte_limit() {
    let e = env_with(|c| c.sync_max_bytes = 256 * 1024);
    let big: Vec<u8> = (0..(1u32 << 20))
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    std::fs::write(e._dir.path().join("workspace/big.bin"), &big).unwrap();
    let id = create_running(&e).await;
    let (s, b) = sync_raw(&e, &id, ".").await;
    assert_eq!(
        s,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert_eq!(err_code(&b), "sync_too_large");
    assert!(std::fs::read_dir(&e.cfg.spool_dir).unwrap().next().is_none());
    // A path under the cap still syncs.
    let (s, _) = sync_raw(&e, &id, "src").await;
    assert_eq!(s, StatusCode::OK);
    // The cap is also never above the VM's own disk: 4 GiB VM, 8 GiB default limit -> 4 GiB.
    assert_eq!(Config::default().sync_max_bytes, 8 << 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_refuses_and_aborts_below_the_pool_floor() {
    let e = env_with(|c| c.sync_check_every_bytes = 64 * 1024);
    let big: Vec<u8> = (0..(1u32 << 20))
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
        .collect();
    std::fs::write(e._dir.path().join("workspace/big.bin"), &big).unwrap();
    let id = create_running(&e).await;
    // Before: already below the floor.
    e.probe.disk.store(500, Ordering::SeqCst);
    let (s, b) = sync_raw(&e, &id, ".").await;
    assert_eq!(
        s,
        StatusCode::INSUFFICIENT_STORAGE,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert_eq!(err_code(&b), "insufficient_storage");
    // While spooling: the 2nd statvfs (after 64 KiB) sees the pool drop to 1%.
    e.probe.disk.store(5000, Ordering::SeqCst);
    e.probe.disk_calls.store(0, Ordering::SeqCst);
    e.probe.disk_drop_after.store(2, Ordering::SeqCst);
    let (s, b) = sync_raw(&e, &id, ".").await;
    assert_eq!(
        s,
        StatusCode::INSUFFICIENT_STORAGE,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert!(e.probe.disk_calls.load(Ordering::SeqCst) >= 2);
    assert!(std::fs::read_dir(&e.cfg.spool_dir).unwrap().next().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_times_out_and_is_rate_limited() {
    let e = env_with(|c| {
        c.sync_idle_timeout_s = 2;
        c.max_concurrent_syncs = 1;
    });
    *e.backend.hostile.lock().unwrap() = true;
    let id = create_running(&e).await;
    let app = e.app.clone();
    let id2 = id.clone();
    let t = Instant::now();
    let first = tokio::spawn(async move {
        call_raw(
            &app,
            "POST",
            &format!("/v1/sandboxes/{id2}/sync"),
            Some(json!({})),
            Some(&format!("Bearer {TOKEN}")),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (s, b) = sync_raw(&e, &id, ".").await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        String::from_utf8_lossy(&b)
    );
    assert_eq!(err_code(&b), "capacity_exhausted");
    let (s, b, _) = first.await.unwrap();
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{}", String::from_utf8_lossy(&b));
    assert_eq!(err_code(&b), "agent_timeout");
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    // The permit came back.
    assert_eq!(e.mgr.syncs.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_vm_gets_its_own_uid() {
    let e = env();
    let a = create_running(&e).await;
    let b = create_running(&e).await;
    let specs = e.backend.launched.lock().unwrap().clone();
    assert_eq!(specs.len(), 2);
    assert_ne!(specs[0].uid, specs[1].uid);
    for s in &specs {
        assert_eq!((s.uid, s.gid), (2_000_000 + s.cid, 2_000_000 + s.cid));
        assert!(s.uid >= 1000);
    }
    let calls = e.runner.calls();
    for (id, s) in [(&a, &specs[0]), (&b, &specs[1])] {
        let tap = crate::net::tap_name(id);
        assert!(calls.contains(&format!("ip tuntap add dev {tap} mode tap user {}", s.uid)));
    }
    let user = VmUser {
        uid_base: 2_000_000,
        kvm_gid: Some(108),
    };
    assert_eq!(user.ids(3), (2_000_003, 2_000_003));
}

/// Live uppers are promised up to their caps; Phase 5e: a stopped one is dormant (it cannot grow), so it promises
/// nothing more, and what it already holds is out of the pool's free space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disk_commitments_count_live_uppers_only() {
    // 100 GiB pool, 50% free, 10% floor: 40 GiB of headroom. (No OCI cache reserve: on a pool this small it
    // alone would exceed tier 2, which `health_reports_the_three_tiers_and_active_budget_refuses` covers.)
    let e = env_with(|c| c.oci_cache_reserve_gib = 0);
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 32});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let first = v["id"].as_str().unwrap().to_string();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    let t = Instant::now();
    while e.mgr.db().get(&first).unwrap().unwrap().state != "running" {
        assert!(t.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    call(&e.app, "POST", &format!("/v1/sandboxes/{first}/stop"), None).await;
    assert_eq!(e.mgr.db().get(&first).unwrap().unwrap().state, "stopped");
    // It wrote 20 GiB while it ran: those blocks left the free space (50 % -> 30 %: 20 GiB above the floor). A 32 GiB
    // create is refused, and the stopped one is not evicted for it (that would free no commitment at once).
    e.mgr
        .fake_allocated
        .lock()
        .unwrap()
        .insert(first.clone(), 20 << 30);
    e.probe.disk.store(3000, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    assert_eq!(e.mgr.db().get(&first).unwrap().unwrap().state, "stopped");
    // With 40 GiB above the floor the stopped upper's unallocated 12 GiB is not promised: the 32 GiB create fits beside
    // it, and it is kept.
    e.probe.disk.store(5000, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let kept = e.mgr.db().get(&first).unwrap().unwrap();
    assert_eq!((kept.state.as_str(), kept.expired_at), ("stopped", None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watchdog_trips_health_and_reaps_old_stopped_rows() {
    // The thread tier's 14-day stopped TTL (daemon.env); failed rows keep the 24 h SBX_FAILED_TTL_S.
    let e = env_with(|c| c.stopped_ttl_s = 1_209_600);
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    let upper = crate::storage::vm_dir(&e.cfg, &id).join("upper.ext4");
    assert!(upper.exists());
    // Young stopped rows stay.
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "stopped");
    // Phase 5 (m6): a failed row and a stopped row of the same age, just past SBX_FAILED_TTL_S: the failed one is reaped
    // (its upper counts against tier 2), the stopped thread is kept until SBX_STOPPED_TTL_S.
    let bad = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{bad}/kill"), None).await;
    e.mgr.db().set_state(&bad, "failed").unwrap();
    let bad_upper = crate::storage::vm_dir(&e.cfg, &bad).join("upper.ext4");
    assert!(bad_upper.exists());
    let day_old = crate::db::now() - e.cfg.failed_ttl_s as i64 - 5;
    for i in [&id, &bad] {
        e.mgr.db().set_updated_at(i, day_old).unwrap();
    }
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&bad).unwrap().unwrap().state, "destroyed");
    assert!(!bad_upper.exists(), "the failed upper is gone");
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "stopped");
    assert!(upper.exists());
    // Past SBX_STOPPED_TTL_S: reaped, disk gone, lock entry pruned.
    e.mgr
        .db()
        .set_updated_at(&id, crate::db::now() - e.cfg.stopped_ttl_s as i64 - 5)
        .unwrap();
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "destroyed");
    assert!(!upper.exists());
    assert_eq!(e.mgr.lock_entries(), 0);
    // Below the floor: health says not ok and creates are refused until it recovers.
    e.probe.disk.store(500, Ordering::SeqCst);
    e.mgr.watchdog_tick().await;
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (h["ok"].as_bool(), h["pool_ok"].as_bool()),
        (Some(false), Some(false)),
        "{h}"
    );
    e.probe.disk.store(5000, Ordering::SeqCst);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("watchdog"),
        "{v}"
    );
    e.mgr.watchdog_tick().await;
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["ok"], true, "{h}");
    // Unknown ids never leave lock entries behind.
    let (s, _) = call(&e.app, "POST", "/v1/sandboxes/sbx_ffffffffffffffff/stop", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(e.mgr.lock_entries(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_idle_client_is_disconnected() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as M;

    let e = env_with(|c| {
        c.ws_idle_s = 1;
        c.ws_ping_s = 30;
    });
    let id = create_running(&e).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut req = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.send(M::Text(json!({"cmd": ["sleep", "30"]}).to_string().into()))
        .await
        .unwrap();
    let t = Instant::now();
    // Say nothing: the server must close within the idle limit (not after the 30 s sleep).
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(m) = ws.next().await {
            match m {
                Ok(M::Close(f)) => return f,
                Err(_) => return None,
                _ => {}
            }
        }
        None
    })
    .await;
    let close = ended.expect("idle WebSocket was never closed");
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    // The abnormal end says which branch ended it, so a client without an exit code can say why.
    let close = close.expect("a Close frame with a code and a reason");
    assert_eq!(u16::from(close.code), 1011, "{close:?}");
    let reason = close.reason.as_str();
    assert!(
        reason.starts_with("up_idle_timeout elapsed_ms=") && reason.ends_with(" frames=0"),
        "{reason:?}"
    );
}

/// A first message that is no exec request: the `bad_request` error frame, then Close `1008` naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_bad_request_closes_with_1008() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as M;

    let e = env();
    let id = create_running(&e).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut req = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.send(M::Text("not json".into())).await.unwrap();
    let (mut error, mut close) = (None, None);
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(m) = ws.next().await {
            match m.unwrap() {
                M::Text(t) => error = Some(serde_json::from_str::<Value>(t.as_str()).unwrap()),
                M::Close(f) => {
                    close = f;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the session never ended");
    assert_eq!(error.unwrap()["code"], "bad_request");
    let close = close.expect("a Close frame with a code");
    assert_eq!(u16::from(close.code), 1008);
    assert!(close.reason.as_str().starts_with("bad_request "), "{close:?}");
}

/// The journal line and the Close frame name the branch and the counts, never more than the protocol allows.
#[test]
fn websocket_end_is_named_in_the_journal_and_the_close_frame() {
    use crate::api::WsEnd;
    let end = WsEnd {
        branch: "ws_send_stdout",
        elapsed_ms: 1234,
        frames: 7,
        stdout_bytes: 300,
        stderr_bytes: 4,
        kind: None,
    };
    assert_eq!(end.code(), 1011);
    assert_eq!(end.reason(), "ws_send_stdout elapsed_ms=1234 frames=7");
    assert_eq!(
        end.log_line("sbx_0123456789abcdef"),
        "home-sandboxd: sbx_0123456789abcdef: exec_ws ended: branch=ws_send_stdout elapsed_ms=1234 frames=7 \
         stdout_bytes=300 stderr_bytes=4"
    );
    // A failed read or write adds its kind to the journal line, never to the Close frame's reason.
    let failed = WsEnd {
        branch: "up_vsock_write_err",
        kind: Some("io:BrokenPipe".into()),
        ..end.clone()
    };
    assert_eq!(
        failed.log_line("sbx_0123456789abcdef"),
        "home-sandboxd: sbx_0123456789abcdef: exec_ws ended: branch=up_vsock_write_err elapsed_ms=1234 frames=7 \
         stdout_bytes=300 stderr_bytes=4 kind=io:BrokenPipe"
    );
    assert_eq!(failed.reason(), "up_vsock_write_err elapsed_ms=1234 frames=7");
    for (branch, code) in [
        ("guest_exit", 1000),
        ("bad_request", 1008),
        ("unauthorized", 1008),
        ("not_found", 1008),
        ("up_client_close", 1011),
        // The guest exited but its exit code never reached the client: no normal end.
        ("ws_send_exit", 1011),
        ("frame_reader_gone", 1011),
    ] {
        assert_eq!(
            WsEnd {
                branch,
                ..end.clone()
            }
            .code(),
            code,
            "{branch}"
        );
    }
    let huge = WsEnd {
        elapsed_ms: u128::MAX,
        frames: u64::MAX,
        ..end
    };
    assert!(huge.reason().len() <= 123 && huge.reason().is_ascii());
}

/// The error kinds on the journal line name the failure, never what the guest or the client sent.
#[test]
fn websocket_error_kinds_carry_no_payload() {
    use crate::api::{proto_err_kind, ws_err_kind};
    use sbx_proto::ProtoError;
    let secret = "argv-secret stdin-bytes";
    for (e, want) in [
        (
            ProtoError::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, secret)),
            "io:BrokenPipe",
        ),
        (ProtoError::Closed, "closed"),
        (ProtoError::TooLarge(usize::MAX), "too_large"),
        (ProtoError::Empty, "empty"),
        (ProtoError::UnknownTag(200), "unknown_tag"),
        (ProtoError::BadPayload(secret.into()), "bad_payload"),
        (ProtoError::Handshake(secret.into()), "handshake"),
    ] {
        assert_eq!(proto_err_kind(&e), want);
    }

    // An I/O error under the WebSocket error (axum wraps tungstenite's, which wraps the socket's).
    #[derive(Debug)]
    struct Wrapped(std::io::Error);
    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "IO error: {}", self.0)
        }
    }
    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let io = Wrapped(std::io::Error::new(std::io::ErrorKind::ConnectionReset, secret));
    assert_eq!(ws_err_kind(&axum::Error::new(io)), "io:ConnectionReset");
    // Any other WebSocket error: its variant's name only, never its fields or message.
    #[derive(Debug)]
    enum WsError {
        #[allow(dead_code)]
        Protocol(String),
    }
    impl std::fmt::Display for WsError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "protocol error: {self:?}")
        }
    }
    impl std::error::Error for WsError {}
    let k = ws_err_kind(&axum::Error::new(WsError::Protocol(secret.into())));
    assert_eq!(k, "ws:Protocol");
    #[derive(Debug)]
    struct Opaque;
    impl std::fmt::Display for Opaque {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(" ")
        }
    }
    impl std::error::Error for Opaque {}
    assert_eq!(ws_err_kind(&axum::Error::new(Opaque)), "ws:Opaque");
}

// ---- Phase 3: warm bases, budgets, #36 m6/m7 ----

pub(crate) fn upper_of(e: &Env, id: &str) -> std::path::PathBuf {
    e.cfg.vms_dir.join(id).join("upper.ext4")
}

/// Deterministic incompressible bytes.
pub(crate) fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        v.extend_from_slice(&s.to_le_bytes());
    }
    v.truncate(n);
    v
}

/// Writes the executable script `p` (`#!/bin/sh`, then `body`) from a child process. Were it open for writing in this
/// one, a child another test forks at that moment would inherit it, and running the script would fail with `ETXTBSY`.
pub(crate) fn write_script(p: &std::path::Path, body: &str) {
    let st = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "printf '#!/bin/sh\\n%s\\n' \"$1\" >\"$0\" && chmod 755 \"$0\"",
        ])
        .arg(p)
        .arg(body)
        .status()
        .unwrap();
    assert!(st.success(), "writing {}: {st}", p.display());
}

pub(crate) fn scribble(e: &Env, id: &str, parts: &[(u64, Vec<u8>)]) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(upper_of(e, id))
        .unwrap();
    for (off, d) in parts {
        f.write_all_at(d, *off).unwrap();
    }
}

/// Phase 5d: a daemon restart over `e`'s state DB and dirs, as `main.rs` does it: a fresh DB connection, startup
/// reconcile, then a fresh `Manager` (empty lock, VMM and base-hash maps) with a new runner and backend behind a new
/// router. The cold store is opened at a dir of its own (the first daemon's store keeps its `flock`).
pub(crate) fn restarted(e: &Env) -> (Router, Arc<Manager>, crate::reconcile::Report) {
    restarted_with(e, |_| {})
}

/// [`restarted`] with another configuration. The warm base store is `snapshots_dir` as `tweak` leaves it (new and empty
/// unless it puts something there).
pub(crate) fn restarted_with(
    e: &Env,
    tweak: impl FnOnce(&mut Config),
) -> (Router, Arc<Manager>, crate::reconcile::Report) {
    let db = Db::open(&e.cfg.db_path).unwrap();
    let runner = Arc::new(Recorder::new());
    let rep = crate::reconcile::reconcile(&e.cfg, &db, runner.as_ref()).unwrap();
    let mut cfg = e.cfg.clone();
    cfg.snapshots_dir = e._dir.path().join("cold-after-restart");
    tweak(&mut cfg);
    let store = sbx_snapstore::Store::open(&cfg.snapshots_dir).unwrap();
    let backend = Arc::new(MockBackend::new(e._dir.path().join("workspace")));
    let user = VmUser {
        uid_base: 2_000_000,
        kvm_gid: None,
    };
    let mgr = Manager::new(cfg, db, e.probe.clone(), runner, backend, user, store);
    let app = router_with(
        AppState {
            mgr: mgr.clone(),
            token: Token::from_secret(TOKEN).unwrap(),
        },
        ActiveExecs::default(),
    );
    (app, mgr, rep)
}

pub(crate) async fn wait_state(e: &Env, id: &str, want: &str) -> Value {
    let t = Instant::now();
    loop {
        let (_, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
        if v["state"] == want {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "never {want}: {v}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub(crate) async fn save(e: &Env, name: &str, id: &str) -> (StatusCode, Value) {
    call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": name, "sandbox_id": id})),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warm_base_save_from_a_running_vm_and_restore_into_a_fresh_one() {
    let e = env();
    let id = create_running(&e).await;
    scribble(
        &e,
        &id,
        &[(1 << 20, noise(300_000, 1)), (2 << 30, noise(200_000, 2))],
    );
    std::fs::create_dir_all(e._dir.path().join("workspace/tmp")).unwrap();
    std::fs::write(e._dir.path().join("workspace/tmp/junk"), b"x").unwrap();
    let (s, v) = save(&e, "w1", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["frozen"], true, "{v}");
    assert_eq!(v["state"], "running");
    assert!(v["compressed_bytes"].as_u64().unwrap() > 400_000, "{v}");
    assert!(v["data_bytes"].as_u64().unwrap() >= 500_000, "{v}");
    assert_eq!(v["logical_bytes"], 4u64 << 30);
    assert_eq!(v["evicted"], json!([]));
    assert!(
        !e._dir.path().join("workspace/tmp/junk").exists(),
        "guest hygiene ran"
    );
    // The private clone is gone; the sandbox is still running and answers.
    let leftovers: Vec<_> = std::fs::read_dir(&e.cfg.spool_dir)
        .unwrap()
        .flatten()
        .filter(|f| f.file_name().to_string_lossy().starts_with("snap-"))
        .collect();
    assert!(leftovers.is_empty());
    let (lines, out) = exec_lines(&e, &id, json!({"cmd": ["sh", "-c", "echo still-up"]})).await;
    assert_eq!(String::from_utf8_lossy(&out).trim(), "still-up", "{lines:?}");
    let (_, l) = call(&e.app, "GET", "/v1/warm-bases", None).await;
    assert_eq!(l["bases"][0]["name"], "w1", "{l}");
    assert_eq!(l["bases"][0]["base_image"], "smoke-docker");
    assert!(l["bases"][0]["gb"].as_f64().is_some() && l["next"].is_null());
    // A fresh sandbox from the warm base: same upper bytes, new id, boots on smoke-docker.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "w1", "thread": "thr_x", "disk_gib": 8})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a warm base fixes the upper size: {v}"
    );
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "w1", "thread": "thr_x", "mem_mib": 1024, "vcpu": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id2 = v["id"].as_str().unwrap().to_string();
    let g = wait_state(&e, &id2, "running").await;
    assert_eq!(
        (g["image"].as_str(), g["disk_gb"].as_u64()),
        (Some("w1"), Some(4))
    );
    let spec = e.backend.launched.lock().unwrap().last().unwrap().clone();
    assert!(spec.rootfs.ends_with("smoke-docker.erofs"), "{spec:?}");
    // Streamed (two 4 GiB sparse files would not fit in a small runner's RAM).
    assert_eq!(
        crate::storage::sha256_file(&upper_of(&e, &id)).unwrap(),
        crate::storage::sha256_file(&upper_of(&e, &id2)).unwrap(),
        "the restored upper is byte-identical"
    );
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(upper_of(&e, &id2)).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    assert!(m.blocks() * 512 < 64 << 20, "restored upper stays sparse");
    let (_, w) = call(&e.app, "GET", "/v1/warm-bases", None).await;
    assert!(w["bases"][0]["last_used_at"].as_i64() >= w["bases"][0]["saved_at"].as_i64());
    // Phase 5: `create --from w1` with no size (the plugin's `--image default`) keeps the warm base's disk and takes the
    // lightweight thread defaults for CPU and RAM, never the source sandbox's.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "w1", "thread": "thr_y", "warm_only": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id3 = v["id"].as_str().unwrap().to_string();
    let g = wait_state(&e, &id3, "running").await;
    assert_eq!(
        (g["vcpu"].as_u64(), g["mem_gb"].as_f64(), g["disk_gb"].as_u64()),
        (Some(2), Some(2.0), Some(4)),
        "{g}"
    );
    let spec = e.backend.launched.lock().unwrap().last().unwrap().clone();
    assert_eq!((spec.vcpu, spec.mem_mib), (2, 2048));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase5_thread_defaults_health_and_balloon_flag() {
    let e = env_with(|c| c.balloon_free_page_reporting = true);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "thr_p5"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let g = wait_state(&e, &id, "running").await;
    assert_eq!(
        (g["vcpu"].as_u64(), g["mem_gb"].as_f64(), g["disk_gb"].as_u64()),
        (Some(2), Some(2.0), Some(16)),
        "no size asked: 2 vCPU / 2 GiB / 16 GiB: {g}"
    );
    let spec = e.backend.launched.lock().unwrap().last().unwrap().clone();
    assert!(
        spec.free_page_reporting,
        "SBX_BALLOON_FREE_PAGE_REPORTING reaches the VMM"
    );
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            &h["host_reserve_mib"],
            &h["vmm_overhead_mib"],
            &h["balloon_free_page_reporting"]
        ),
        (&json!(12288), &json!(64), &json!(true)),
        "{h}"
    );
    assert_eq!(
        (&h["ram_starting_mib"], &h["starting_vms"]),
        (&json!(0), &json!(0)),
        "{h}"
    );
    // FakeProbe: 90000 MiB available, nothing starting.
    assert_eq!(h["mem_admittable_mib"], 90_000 - 12_288, "{h}");
    e.probe.fail.store(true, Ordering::SeqCst);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert!(h["mem_admittable_mib"].is_null(), "{h}");
    let e = env();
    create_running(&e).await;
    assert!(
        !e.backend.launched.lock().unwrap()[0].free_page_reporting,
        "off by default"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_uppers_go_back_to_root_and_save_without_a_guest() {
    let e = env();
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(100_000, 3))]);
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!(s, StatusCode::OK);
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(upper_of(&e, &id)).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    let d = std::fs::metadata(e.cfg.vms_dir.join(&id)).unwrap();
    assert_eq!(d.mode() & 0o777, 0o700);
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!((m.uid(), d.uid()), (0, 0), "#36 m6: a stopped upper is root's");
    }
    let (s, v) = save(&e, "from-stopped", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["frozen"].as_bool(), v["state"].as_str()),
        (Some(false), Some("stopped"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warm_base_names_conflicts_and_idempotent_delete() {
    let e = env();
    let id = create_running(&e).await;
    let (s, v) = save(&e, "smoke-docker", &id).await;
    assert_eq!(s, StatusCode::CONFLICT, "built-in base name: {v}");
    for bad in ["../x", "Upper", ""] {
        let (s, _) = save(&e, bad, &id).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    let (s, _) = save(&e, "w", "sbx_ffffffffffffffff").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "w", "sandbox_id": id, "x": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(save(&e, "w", &id).await.0, StatusCode::CREATED);
    assert_eq!(save(&e, "w", &id).await.0, StatusCode::CONFLICT);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "w", "sandbox_id": id, "replace": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for existed in [true, false] {
        let (s, v) = call(&e.app, "DELETE", "/v1/warm-bases/w", None).await;
        assert_eq!(
            (s, v["existed"].as_bool()),
            (StatusCode::OK, Some(existed)),
            "{v}"
        );
    }
    let (s, _) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "w", "thread": "t"})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a deleted warm base is an unknown image"
    );
    let (s, b) = call(&e.app, "GET", "/v1/bases", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["bases"].as_array().unwrap().len(), 1, "{b}");
    assert_eq!(
        (b["bases"][0]["name"].as_str(), b["bases"][0]["bytes"].as_u64()),
        (Some("smoke-docker"), Some(5))
    );
    let want = crate::storage::sha256_file(&e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap();
    assert_eq!(b["bases"][0]["sha256"].as_str(), Some(want.as_str()));
    assert_eq!(
        e.mgr.store.used_bytes(),
        0,
        "deleting the only warm base frees every chunk"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_budget_507_and_lru_eviction_keep_live_vms_running() {
    // FakeProbe pools are 4 TiB: 6e-5 % of it is ~2.5 MiB of compressed snapshots.
    let e = env_with(|c| c.snap_budget_pct = 0.00006);
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(4 << 20, 9))]);
    let (s, v) = save(&e, "too-big", &id).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "{v}");
    assert_eq!(
        e.mgr.store.used_bytes(),
        0,
        "the refused save left no chunks: {v}"
    );
    let mut names = vec![];
    for i in 0..3u64 {
        // Each save is the previous upper with 1 MiB of new noise: ~1 MiB of new chunks each.
        scribble(
            &e,
            &id,
            &[(0, vec![0u8; 4 << 20]), (i << 24, noise(1 << 20, 20 + i))],
        );
        let n = format!("gen{i}");
        let (s, v) = save(&e, &n, &id).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        names.push((n, v));
        tokio::time::sleep(Duration::from_millis(1100)).await; // distinct last_used_at seconds
    }
    let evicted = &names[2].1["evicted"];
    assert_eq!(evicted, &json!(["gen0"]), "{evicted}");
    let (_, l) = call(&e.app, "GET", "/v1/warm-bases", None).await;
    let left: Vec<_> = l["bases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(left, ["gen1", "gen2"]);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert!(
        h["snapshots_bytes"].as_u64() <= h["snapshots_budget_bytes"].as_u64(),
        "{h}"
    );
    assert_eq!(h["warm_base_count"], 2);
    // The live VM never noticed.
    let (_, out) = exec_lines(&e, &id, json!({"cmd": ["sh", "-c", "echo alive"]})).await;
    assert_eq!(String::from_utf8_lossy(&out).trim(), "alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_refuses_a_changed_base_image() {
    let e = env();
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(50_000, 4))]);
    assert_eq!(save(&e, "pinned-base", &id).await.0, StatusCode::CREATED);
    std::fs::write(e.cfg.bases_dir.join("smoke-docker.erofs"), b"rebuilt base").unwrap();
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "pinned-base", "thread": "t", "mem_mib": 1024, "vcpu": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let g = wait_state(&e, v["id"].as_str().unwrap(), "failed").await;
    assert!(g["error"].as_str().unwrap().contains("changed since"), "{g}");
    // Its upper never reached the pool.
    assert!(!e.cfg.vms_dir.join(v["id"].as_str().unwrap()).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_reports_the_three_tiers_and_active_budget_refuses() {
    let e = env();
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    for k in [
        "snapshots_bytes",
        "snapshots_budget_bytes",
        "warm_base_count",
        "active_budget_bytes",
        "active_committed_bytes",
        // Phase 5e.
        "stopped_vms",
        "active_caps_bytes",
        "stopped_allocated_bytes",
        "resume_reserve_vms",
        "resume_max_vms",
        "resume_vcpu_budget",
        "resume_ram_budget_mib",
    ] {
        assert!(h[k].as_u64().is_some(), "{k} missing in {h}");
    }
    // No reserve configured: a resume has the create ceilings.
    assert_eq!(h["resume_reserve_vms"], 0, "{h}");
    assert_eq!(h["max_vms"], 16, "{h}");
    assert_eq!(h["resume_max_vms"], h["max_vms"], "{h}");
    assert_eq!(h["resume_vcpu_budget"], h["vcpu_budget"], "{h}");
    assert_eq!(h["resume_ram_budget_mib"], h["ram_budget_mib"], "{h}");
    assert_eq!(h["snapshots_budget_bytes"].as_u64().unwrap(), (4u64 << 40) / 4);
    // 1% of 4 TiB is 41 GiB: the 200 GiB OCI cache reserve alone is over it.
    let e = env_with(|c| {
        c.active_budget_pct = 1.0;
    });
    let t = Instant::now();
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t"})),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("active budget"),
        "{v}"
    );
    assert!(t.elapsed() < Duration::from_millis(500));
}

/// The vCPU and MemAvailable half of the `/v1/health` contract that capacity probes and acceptance scripts
/// read: integer JSON numbers
/// (the jq `num()` guard and the Python `isinstance` check refuse anything else), the configured budget,
/// the live sum over starting/running/stopping rows, and the probe's live MemAvailable (`null`, never
/// absent, when the probe fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_reports_vcpu_and_mem_available() {
    async fn health(e: &Env) -> Value {
        let (s, h) = call(&e.app, "GET", "/v1/health", None).await;
        assert_eq!(s, StatusCode::OK, "{h}");
        for k in [
            "vcpu_allocated",
            "vcpu_budget",
            "ram_allocated_mib",
            "ram_budget_mib",
            "active_vms",
            "max_vms",
        ] {
            assert!(h[k].is_u64(), "{k} not an integer in {h}");
        }
        h
    }
    let vcpu = |h: &Value| {
        (
            h["vcpu_allocated"].as_u64(),
            h["vcpu_budget"].as_u64(),
            h["active_vms"].as_u64(),
        )
    };

    // Idle: nothing allocated, the default budget, MemAvailable straight from the probe.
    let e = env();
    assert_eq!(e.cfg.vcpu_budget, 32);
    let h = health(&e).await;
    assert_eq!(vcpu(&h), (Some(0), Some(32), Some(0)), "{h}");
    assert!(h["mem_available_mib"].is_u64(), "{h}");
    assert_eq!(h["mem_available_mib"], 90_000);
    e.probe.mem.store(4242, Ordering::SeqCst);
    assert_eq!(
        health(&e).await["mem_available_mib"],
        4242,
        "read live, not cached"
    );
    // Back above the memory-pressure floor so the creates below are admitted.
    e.probe.mem.store(90_000, Ordering::SeqCst);

    // Allocated: each running 2-vCPU / 1024 MiB sandbox adds to the sums; destroy gives it back.
    let a = create_running(&e).await;
    let h = health(&e).await;
    assert_eq!(vcpu(&h), (Some(2), Some(32), Some(1)), "{h}");
    assert_eq!(h["ram_allocated_mib"], 1024);
    let b = create_running(&e).await;
    let h = health(&e).await;
    assert_eq!(vcpu(&h), (Some(4), Some(32), Some(2)), "{h}");
    assert_eq!(h["ram_allocated_mib"], 2048);
    for (id, left) in [(&a, 2), (&b, 0)] {
        let (s, v) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(health(&e).await["vcpu_allocated"], left);
    }

    // A configured budget is reported as is.
    let e = env_with(|c| c.vcpu_budget = 12);
    assert_eq!(vcpu(&health(&e).await), (Some(0), Some(12), Some(0)));

    // Probe down: the key stays, as null, and the host is not ok.
    e.probe.fail.store(true, Ordering::SeqCst);
    let h = health(&e).await;
    assert!(h.as_object().unwrap().contains_key("mem_available_mib"), "{h}");
    assert!(h["mem_available_mib"].is_null(), "{h}");
    assert_eq!(h["ok"], false, "{h}");
}

#[tokio::test]
async fn bounded_sends_give_up_on_a_client_that_does_not_read() {
    let (tx, rx) = tokio::sync::mpsc::channel::<u8>(1);
    assert!(crate::api::send_bounded(&tx, 1, Duration::from_millis(50)).await);
    let t = Instant::now();
    assert!(
        !crate::api::send_bounded(&tx, 2, Duration::from_millis(100)).await,
        "full and never read"
    );
    assert!(t.elapsed() >= Duration::from_millis(100) && t.elapsed() < Duration::from_secs(2));
    drop(rx);
    assert!(
        !crate::api::send_bounded(&tx, 3, Duration::from_secs(5)).await,
        "receiver gone"
    );
}

// ---- Phase 3 Step 4 (#65) ----

fn snap_clones(e: &Env) -> usize {
    std::fs::read_dir(&e.cfg.spool_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|f| f.file_name().to_string_lossy().starts_with("snap-"))
                .count()
        })
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_refuses_a_sandbox_whose_base_was_replaced_after_it_booted() {
    let e = env();
    let id = create_running(&e).await;
    let base = e.cfg.bases_dir.join("smoke-docker.erofs");
    let booted = crate::storage::sha256_file(&base).unwrap();
    assert_eq!(
        e.mgr.db().get(&id).unwrap().unwrap().base_sha256.as_deref(),
        Some(booted.as_str()),
        "P1-1: the boot recorded its base"
    );
    scribble(&e, &id, &[(0, noise(80_000, 5))]);
    // install-phase3-bases.sh: new bytes renamed over the path; the VM keeps the old inode.
    let tmp = e.cfg.bases_dir.join(".smoke-docker.erofs.new");
    std::fs::write(&tmp, b"rebuilt erofs, new bytes").unwrap();
    std::fs::rename(&tmp, &base).unwrap();
    let (s, v) = save(&e, "after-reinstall", &id).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("was replaced"),
        "{v}"
    );
    assert!(e.mgr.store.get("after-reinstall").unwrap().is_none());
    assert_eq!(snap_clones(&e), 0);
    // Removed altogether: also 409.
    std::fs::remove_file(&base).unwrap();
    assert_eq!(save(&e, "after-removal", &id).await.0, StatusCode::CONFLICT);
    // The same bytes back (a no-op reinstall): saving works again, stamped with the booted base.
    std::fs::write(&base, b"erofs").unwrap();
    let (s, v) = save(&e, "same-bytes", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["base_sha256"].as_str(), Some(booted.as_str()));
    // A row without a recorded base (booted before P1-1) fails closed.
    e.mgr.db().set_base_sha256(&id, "").unwrap();
    assert_eq!(save(&e, "no-record", &id).await.0, StatusCode::CONFLICT);
}

/// m-D, P1-1: a base reinstalled (new inode renamed over the path) while the VMM opens its drives fails the boot
/// at the post-launch recheck: the recorded SHA-256 would describe another image.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_base_replaced_during_launch_fails_the_boot() {
    let e = env();
    let base = e.cfg.bases_dir.join("smoke-docker.erofs");
    let booted = crate::storage::sha256_file(&base).unwrap();
    let swapped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (base, swapped) = (base.clone(), swapped.clone());
        *e.backend.on_launch.lock().unwrap() = Some(Box::new(move |spec| {
            assert_eq!(spec.rootfs, base, "the VMM opens the installed base");
            let tmp = base.with_file_name(".smoke-docker.erofs.new");
            std::fs::write(&tmp, b"rebuilt erofs, new bytes").unwrap();
            std::fs::rename(&tmp, &base).unwrap();
            swapped.store(true, Ordering::SeqCst);
        }));
    }
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &id, "failed").await;
    assert!(swapped.load(Ordering::SeqCst), "the hook ran inside launch");
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    let err = r.error.clone().unwrap_or_default();
    assert!(err.contains("was replaced while this VM booted"), "{err}");
    // The hash recorded before launch is the old image's, and the VM is gone with its leases and upper.
    assert_eq!(r.base_sha256.as_deref(), Some(booted.as_str()));
    assert_eq!((r.ip, r.cid), (None, None));
    assert_eq!(e.backend.live(), 0);
    assert!(!e.cfg.vms_dir.join(&id).exists());
    // With the new bytes installed for good, the next sandbox boots and records them.
    let id2 = create_running(&e).await;
    let now = crate::storage::sha256_file(&base).unwrap();
    assert_ne!(now, booted);
    assert_eq!(
        e.mgr.db().get(&id2).unwrap().unwrap().base_sha256.as_deref(),
        Some(now.as_str())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_a_warm_base_while_it_is_restored_is_409() {
    let e = env();
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(60_000, 6))]);
    assert_eq!(save(&e, "w", &id).await.0, StatusCode::CREATED);
    let pin = e.mgr.store.pin_name("w"); // what create holds until the restore is done
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "w", "sandbox_id": id, "replace": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, _) = call(&e.app, "DELETE", "/v1/warm-bases/w", None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    drop(pin);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "w", "sandbox_id": id, "replace": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(snap_clones(&e), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_save_request_keeps_its_slot_until_the_save_ends() {
    let e = env_with(|c| c.max_concurrent_snapshots = 1);
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(200_000, 7))]);
    let gate = e.mgr.save_gate.write().await;
    let req = crate::manager::SaveReq {
        selector: None,
        name: "detached".into(),
        sandbox_id: id.clone(),
        replace: false,
        allow_slow_freeze: false,
    };
    // The client's request runs as its own task; once the save is in flight (its private clone exists, and the gate
    // holds it there) the client gives up: its future, and with it the save's JoinHandle, is dropped.
    let mgr = e.mgr.clone();
    let client = tokio::spawn(async move { mgr.save_warm(req).await });
    let t = Instant::now();
    while snap_clones(&e) == 0 {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "the save never reached its clone"
        );
        assert!(
            !client.is_finished(),
            "the save cannot finish while the gate is shut"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    client.abort();
    assert!(client.await.unwrap_err().is_cancelled());
    // The save is still running: its private clone exists and it still holds the only slot.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(snap_clones(&e), 1, "the clone belongs to the running save");
    let (s, v) = save(&e, "second", &id).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "slot still held: {v}");
    drop(gate);
    let t = Instant::now();
    while e.mgr.store.get("detached").unwrap().is_none() || snap_clones(&e) > 0 {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the detached save never finished"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Finished on its own: listed, no orphan clone, and the slot comes free as the task ends.
    let t = Instant::now();
    let (s, v) = loop {
        let (s, v) = save(&e, "second", &id).await;
        if s != StatusCode::SERVICE_UNAVAILABLE || t.elapsed() > Duration::from_secs(10) {
            break (s, v);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(snap_clones(&e), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_destroy_before_boot_releases_the_restore_pin() {
    let e = env();
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(60_000, 8))]);
    assert_eq!(save(&e, "pinme", &id).await.0, StatusCode::CREATED);
    // On a current-thread runtime the boot task cannot run before we yield: destroy wins the sandbox lock.
    let row = e
        .mgr
        .create(crate::manager::CreateReq {
            image: "pinme".into(),
            thread: "thr_pin".into(),
            mem_mib: Some(1024),
            vcpu: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(e.mgr.store.is_name_pinned("pinme"), "create pins the warm base");
    e.mgr.destroy(&row.id).await.unwrap();
    for _ in 0..50 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(e.mgr.db().get(&row.id).unwrap().unwrap().state, "destroyed");
    assert!(
        !e.mgr.store.is_name_pinned("pinme"),
        "P2-4: the boot that found its sandbox destroyed dropped the pin"
    );
    let (s, v) = call(&e.app, "DELETE", "/v1/warm-bases/pinme", None).await;
    assert_eq!((s, v["existed"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
}

// ---- out-of-band exec control: ExecSignal / ExecKill ----

pub(crate) type WsClient =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Serve the API on a loopback port and open an authorized exec WebSocket to sandbox `id`.
async fn ws_open(e: &Env, id: &str) -> WsClient {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    ws_connect(addr, id).await
}

/// An authorized exec WebSocket to sandbox `id` of the API served on `addr`.
pub(crate) async fn ws_connect(addr: std::net::SocketAddr, id: &str) -> WsClient {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {TOKEN}").parse().unwrap());
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

pub(crate) fn ws_json(v: Value) -> tokio_tungstenite::tungstenite::Message {
    tokio_tungstenite::tungstenite::Message::Text(v.to_string().into())
}

/// Read a WebSocket exec to its end: (stdout, exit code, Close reason).
async fn ws_collect(
    mut rx: futures_util::stream::SplitStream<WsClient>,
) -> (Vec<u8>, Option<i64>, Option<String>) {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as M;
    let (mut out, mut code, mut reason) = (vec![], None, None);
    while let Some(m) = rx.next().await {
        match m {
            Ok(M::Binary(b)) if b[0] == 1 => out.extend_from_slice(&b[1..]),
            Ok(M::Text(t)) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if v["type"] == "exit" {
                    code = v["code"].as_i64();
                }
            }
            Ok(M::Close(f)) => {
                reason = f.map(|f| f.reason.to_string());
                break;
            }
            Err(_) => break,
            _ => {}
        }
    }
    (out, code, reason)
}

fn proc_state(p: i32) -> Option<char> {
    std::fs::read_to_string(format!("/proc/{p}/stat"))
        .ok()
        .and_then(|s| s.rsplit_once(") ").map(|(_, r)| r.chars().next().unwrap_or('?')))
}

async fn wait_pid(f: &std::path::Path) -> i32 {
    let t = Instant::now();
    loop {
        if let Some(p) = std::fs::read_to_string(f)
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            return p;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "no pid file");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_proc(pid: i32, want: Option<char>, limit: Duration, what: &str) {
    let t = Instant::now();
    while proc_state(pid) != want {
        if t.elapsed() > limit {
            // SAFETY: clean up our own test's process (the in-process agent's child) before failing.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            panic!("{what}: pid {pid} is {:?}, not {want:?}", proc_state(pid));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The command (a `sleep`) is alive and neither stopped nor a zombie. Not one look at its state: it may still be on its
/// way there (its shell writes the pid file before it execs), or be woken for an instant.
async fn wait_asleep(pid: i32) {
    wait_proc(pid, Some('S'), Duration::from_secs(5), "alive and asleep").await;
}

/// Send `data` as binary messages of 256 KiB; every send must go through (the session keeps reading the client).
async fn ws_send_stdin(
    tx: &mut futures_util::stream::SplitSink<WsClient, tokio_tungstenite::tungstenite::Message>,
    data: &[u8],
) {
    use futures_util::SinkExt;
    for c in data.chunks(256 * 1024) {
        tokio::time::timeout(
            Duration::from_secs(20),
            tx.send(tokio_tungstenite::tungstenite::Message::Binary(c.to_vec().into())),
        )
        .await
        .expect("the session stopped reading the client")
        .unwrap();
    }
}

/// More stdin than the guest agent (queue + pipe) and the vsock socket hold, but within what the session queues on
/// its side, so the client's next messages are still read.
const WEDGE_BYTES: usize = 2 * 1024 * 1024 + 4321;

#[test]
fn exec_ids_are_unguessable_valid_and_unique() {
    let a = crate::api::new_exec_id();
    let b = crate::api::new_exec_id();
    assert_ne!(a, b);
    for id in [&a, &b] {
        assert!(sbx_proto::valid_exec_id(id), "{id}");
        assert_eq!(id.len(), 3 + 32, "{id}");
        assert!(id.starts_with("ex_"));
        assert!(id[3..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }
}

/// SIGSTOP (out of band), then more stdin than the guest and the vsock hold (the host's vsock writes block), then
/// SIGCONT: the session keeps reading the client behind its stdin queue, so SIGCONT gets through, and every byte
/// reaches the command in order. Before, the session wrote stdin to the vsock itself and never read the SIGCONT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_sigcont_gets_past_wedged_stdin_and_nothing_is_lost() {
    use futures_util::{SinkExt, StreamExt};
    use sha2::{Digest, Sha256};
    let e = env();
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-cont");
    let (mut tx, rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sha256sum", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let collected = tokio::spawn(ws_collect(rx));
    let pid = wait_pid(&pidf).await;
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGSTOP})))
        .await
        .unwrap();
    wait_proc(pid, Some('T'), Duration::from_secs(5), "SIGSTOP").await;
    let data = noise(WEDGE_BYTES, 41);
    ws_send_stdin(&mut tx, &data).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(proc_state(pid), Some('T'), "still stopped behind its stdin");
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGCONT})))
        .await
        .unwrap();
    tx.send(ws_json(json!({"type": "eof"}))).await.unwrap();
    let (out, code, reason) = tokio::time::timeout(Duration::from_secs(30), collected)
        .await
        .expect("SIGCONT never reached the stopped command")
        .unwrap();
    let want: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        String::from_utf8_lossy(&out),
        format!("{want}  -\n"),
        "{reason:?}"
    );
    assert_eq!(code, Some(0), "{reason:?}");
}

/// SIGTERM while the host's vsock stdin writes are blocked (a command that never reads): prompt `128 + SIGTERM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_sigterm_is_prompt_with_stdin_wedged() {
    use futures_util::{SinkExt, StreamExt};
    let e = env();
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-term");
    let (mut tx, rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sleep 600", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let collected = tokio::spawn(ws_collect(rx));
    let pid = wait_pid(&pidf).await;
    ws_send_stdin(&mut tx, &vec![b's'; WEDGE_BYTES]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    wait_asleep(pid).await;
    let t = Instant::now();
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGTERM})))
        .await
        .unwrap();
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), collected)
        .await
        .expect("SIGTERM was held back behind the stdin")
        .unwrap();
    assert_eq!(code, Some(i64::from(128 + libc::SIGTERM)), "{reason:?}");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}

/// The client hangs up while stdin is wedged, behind a Firecracker-like vsock that never passes the hangup on while
/// the guest does not read (`fc_hangup`): only the session's `ExecKill` can end the command, and it does, at once,
/// leader reaped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_hangup_with_wedged_stdin_kills_the_group_out_of_band() {
    use futures_util::{SinkExt, StreamExt};
    let e = env_with(|c| c.ws_ping_s = 1);
    *e.backend.fc_hangup.lock().unwrap() = true;
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-hup");
    let (mut tx, rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sleep 600", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let pid = wait_pid(&pidf).await;
    ws_send_stdin(&mut tx, &vec![b'h'; WEDGE_BYTES]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    wait_asleep(pid).await;
    let _ = tx
        .send(tokio_tungstenite::tungstenite::Message::Close(None))
        .await;
    drop(tx);
    drop(rx); // the client is gone
    wait_proc(
        pid,
        None,
        Duration::from_secs(10),
        "the hangup did not kill and reap the command",
    )
    .await;
}

/// `timeout_s` with megabytes of stdin the command never reads (the host's stdin writes blocked): the SIGKILL goes out
/// of band, so the answer is the timeout and the exit `137` (`timed_out`), promptly; before, the in-band SIGKILL could
/// not get past the stuck stdin writer and the answer was `agent_unresponsive`. The group is reaped after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ndjson_timeout_with_wedged_stdin_is_a_prompt_137() {
    let e = env();
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-nd");
    // As much as axum's 2 MB body limit allows in base64: past what the guest and the vsock hold.
    let stdin = vec![b'n'; 1_570_000];
    let body = json!({
        "cmd": ["sh", "-c", format!("echo $$ > {}; exec sleep 600", pidf.display())],
        "stdin_b64": base64::engine::general_purpose::STANDARD.encode(&stdin),
        "timeout_s": 2,
    });
    let t = Instant::now();
    let (lines, _) = tokio::time::timeout(Duration::from_secs(30), exec_lines(&e, &id, body))
        .await
        .expect("exec never ended");
    let el = t.elapsed();
    let types: Vec<&str> = lines.iter().map(|v| v["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["timeout", "exit"], "{lines:?}");
    assert_eq!(lines[1]["code"], 128 + libc::SIGKILL);
    assert_eq!(lines[1]["timed_out"], true);
    assert!(el < Duration::from_secs(5), "{el:?}");
    let pid = wait_pid(&pidf).await;
    wait_proc(
        pid,
        None,
        Duration::from_secs(5),
        "the timed-out command was not reaped",
    )
    .await;
}

/// The NDJSON client goes away with stdin wedged, behind the Firecracker-like vsock (`fc_hangup`): the exec is killed
/// and reaped through `ExecKill`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ndjson_client_gone_with_wedged_stdin_kills_the_group_out_of_band() {
    let e = env();
    *e.backend.fc_hangup.lock().unwrap() = true;
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-ndhup");
    let stdin = vec![b'g'; 1_570_000];
    let body = json!({
        "cmd": ["sh", "-c", format!("echo $$ > {}; exec sleep 600", pidf.display())],
        "stdin_b64": base64::engine::general_purpose::STANDARD.encode(&stdin),
        "timeout_s": 600,
    });
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/sandboxes/{id}/exec"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let pid = wait_pid(&pidf).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    wait_asleep(pid).await;
    drop(resp); // the client hangs up
    wait_proc(
        pid,
        None,
        Duration::from_secs(10),
        "the hangup did not kill and reap the command",
    )
    .await;
}

/// Against a guest agent from before out-of-band control (it answers tags 21/22 with `bad_frame` "unknown frame tag
/// 21"): both control requests read as `Unsupported`; a WebSocket session tries out of band once, then sends every
/// signal in band (the latch: one rejection for the whole session); an NDJSON timeout's SIGKILL goes in band, and its
/// teardown `ExecKill` meets `Unsupported` without failing anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_guest_agent_gets_signals_in_band() {
    use futures_util::{SinkExt, StreamExt};
    let e = env();
    *e.backend.legacy_agent.lock().unwrap() = true;
    let id = create_running(&e).await;
    let rejected = || e.backend.legacy_rejected.load(Ordering::SeqCst);
    let uds = e.mgr.agent_uds(&id).unwrap();
    assert_eq!(
        crate::vsock::exec_signal(&uds, "ex_old", libc::SIGTERM).await,
        crate::vsock::ExecControlResult::Unsupported
    );
    assert_eq!(
        crate::vsock::exec_kill(&uds, "ex_old").await,
        crate::vsock::ExecControlResult::Unsupported
    );
    assert_eq!(rejected(), 2);

    // WebSocket: SIGSTOP, then SIGCONT, then SIGTERM. Only the first is tried out of band.
    let pidf = e._dir.path().join("pid-old");
    let (mut tx, rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sleep 30", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let pid = wait_pid(&pidf).await;
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGSTOP})))
        .await
        .unwrap();
    wait_proc(pid, Some('T'), Duration::from_secs(5), "in-band SIGSTOP").await;
    for sig in [libc::SIGCONT, libc::SIGTERM] {
        tx.send(ws_json(json!({"type": "signal", "signal": sig})))
            .await
            .unwrap();
    }
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), ws_collect(rx))
        .await
        .expect("the in-band fallback never signalled");
    assert_eq!(code, Some(i64::from(128 + libc::SIGTERM)), "{reason:?}");
    assert_eq!(
        rejected(),
        3,
        "the session went out of band again after the first rejection"
    );

    // NDJSON: the timeout's SIGKILL is tried out of band (rejected), sent in band; the teardown kill is rejected too.
    let t = Instant::now();
    let (lines, _) = tokio::time::timeout(
        Duration::from_secs(20),
        exec_lines(&e, &id, json!({"cmd": ["sleep", "30"], "timeout_s": 1})),
    )
    .await
    .expect("exec never ended");
    let types: Vec<&str> = lines.iter().map(|v| v["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["timeout", "exit"], "{lines:?}");
    assert_eq!(lines[1]["code"], 128 + libc::SIGKILL);
    assert_eq!(lines[1]["timed_out"], true);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let t = Instant::now();
    while rejected() < 5 {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "the teardown ExecKill never came"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rejected(), 5);
}

/// P2-1: the host's stdin queue is bounded in bytes, not entries. With the guest's buffers already full, a client
/// that sends many tiny messages (64 of 100 bytes) still has its following signal read and delivered at once; a
/// queue of 16 entries filled up with them and never read the signal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_tiny_stdin_messages_never_starve_a_signal() {
    use futures_util::{SinkExt, StreamExt};
    let e = env();
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-tiny");
    let (mut tx, rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sleep 600", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let collected = tokio::spawn(ws_collect(rx));
    let pid = wait_pid(&pidf).await;
    // Past what the guest and the vsock hold (the host's vsock writes block), well within the host queue.
    ws_send_stdin(&mut tx, &vec![b'w'; 1536 * 1024]).await;
    for _ in 0..64 {
        tokio::time::timeout(
            Duration::from_secs(10),
            tx.send(tokio_tungstenite::tungstenite::Message::Binary(
                vec![b't'; 100].into(),
            )),
        )
        .await
        .expect("the session stopped reading tiny messages")
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    wait_asleep(pid).await;
    let t = Instant::now();
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGTERM})))
        .await
        .unwrap();
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), collected)
        .await
        .expect("the signal was starved behind tiny stdin messages")
        .unwrap();
    assert_eq!(code, Some(i64::from(128 + libc::SIGTERM)), "{reason:?}");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}

// ---- out-of-band signals over HTTP: POST /v1/sandboxes/{id}/exec/{exec_id}/signal ----

/// The exec's id from its `started` frame, which must be the session's first message.
async fn ws_started(rx: &mut futures_util::stream::SplitStream<WsClient>) -> String {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as M;
    let m = tokio::time::timeout(Duration::from_secs(10), rx.next())
        .await
        .expect("no started frame")
        .expect("the session ended before its started frame")
        .unwrap();
    let M::Text(t) = m else {
        panic!("the first message is not the started frame: {m:?}")
    };
    let v: Value = serde_json::from_str(t.as_str()).unwrap();
    assert_eq!(v["type"], "started", "{v}");
    let id = v["exec_id"].as_str().unwrap().to_string();
    assert!(sbx_proto::valid_exec_id(&id), "{id}");
    id
}

/// `POST .../exec/{exec_id}/signal` with `body` as raw JSON text and `auth` as the whole Authorization header.
async fn post_signal(
    e: &Env,
    id: &str,
    exec_id: &str,
    body: &str,
    auth: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/v1/sandboxes/{id}/exec/{exec_id}/signal"));
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    let resp = e
        .app
        .clone()
        .oneshot(b.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

/// Waits until no exec is registered any more (every session's guard dropped).
async fn wait_no_execs(e: &Env) {
    let t = Instant::now();
    while e.execs.len() != 0 {
        assert!(t.elapsed() < Duration::from_secs(10), "an exec stayed registered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The endpoint needs the token, checks its body, signal and exec id, keeps sandboxes apart, signals a running
/// exec (`200`), and forgets it once it ended (`404 exec_not_found`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oob_signal_endpoint_auth_validation_isolation_and_cleanup() {
    use futures_util::{SinkExt, StreamExt};
    let e = env();
    let a = create_running(&e).await;
    let b = create_running(&e).await;
    let pidf = e._dir.path().join("pid-oob-a");
    let (mut tx, mut rx) = ws_open(&e, &a).await.split();
    let script = format!("echo $$ > {}; exec sleep 600", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let ex = ws_started(&mut rx).await;
    let collected = tokio::spawn(ws_collect(rx));
    let pid = wait_pid(&pidf).await;
    assert!(e.execs.get(&a, &ex).is_some(), "the exec is not registered");
    let term = format!(r#"{{"signal": {}}}"#, libc::SIGTERM);

    // Auth: none, or the wrong token.
    for auth in [None, Some("Bearer wrong-token"), Some(TOKEN)] {
        let (s, v) = post_signal(&e, &a, &ex, &term, auth).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{auth:?}: {v}");
        assert_eq!(v["error"]["code"], "unauthorized");
    }
    // Bad bodies and signals.
    for body in [
        r#"{"signal": 0}"#,
        r#"{"signal": 65}"#,
        r#"{"signal": -1}"#,
        r#"{"signal": 4294967311}"#,
        r#"{"signal": "15"}"#,
        r#"{"signal": 15, "extra": 1}"#,
        r#"{}"#,
        "",
        "not json",
    ] {
        let (s, v) = post_signal(&e, &a, &ex, body, Some(&bearer())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body:?}: {v}");
        assert_eq!(v["error"]["code"], "bad_request", "{body:?}");
    }
    // Malformed exec ids (percent-encoded in the path).
    for bad_id in ["bad%20id", "ex%2Fx", "ex.x", "ex%00", &"x".repeat(129)] {
        let (s, v) = post_signal(&e, &a, bad_id, &term, Some(&bearer())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_id:?}: {v}");
        assert_eq!(v["error"]["code"], "bad_request", "{bad_id:?}");
    }
    // An unknown sandbox is the standard 404; an unknown exec, or another sandbox's, is exec_not_found.
    let (s, v) = post_signal(&e, "sbx_0000000000000000", &ex, &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "{v}"
    );
    let (s, v) = post_signal(
        &e,
        &a,
        "ex_0123456789abcdef0123456789abcdef",
        &term,
        Some(&bearer()),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "{v}"
    );
    let (s, v) = post_signal(&e, &b, &ex, &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "another sandbox's exec: {v}"
    );
    // None of that touched the command.
    wait_asleep(pid).await;

    // The real thing.
    let (s, v) = post_signal(&e, &a, &ex, &term, Some(&bearer())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({"id": a, "exec_id": ex, "signal": libc::SIGTERM, "delivered": true})
    );
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), collected)
        .await
        .expect("SIGTERM never ended the command")
        .unwrap();
    assert_eq!(code, Some(i64::from(128 + libc::SIGTERM)), "{reason:?}");
    assert!(reason.unwrap_or_default().starts_with("guest_exit "));
    // Ended: off the registry, and the endpoint says so.
    wait_no_execs(&e).await;
    let (s, v) = post_signal(&e, &a, &ex, &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "{v}"
    );
    drop(tx);
    // A session that ends any other way (the client hangs up) takes its exec off too.
    let (mut tx, mut rx) = ws_open(&e, &b).await.split();
    tx.send(ws_json(json!({"cmd": ["sleep", "600"]}))).await.unwrap();
    let ex_b = ws_started(&mut rx).await;
    assert!(e.execs.get(&b, &ex_b).is_some());
    drop(tx);
    drop(rx);
    wait_no_execs(&e).await;
    let (s, v) = post_signal(&e, &b, &ex_b, &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "{v}"
    );
}

/// The core proof: the client floods its WebSocket with far more stdin than the guest, the session's stdin queue and
/// the sockets in between hold (16 MiB to a command that never reads it), so the session stops reading the WebSocket
/// and the client's own sends stall: any signal sent on it would wait behind all that. The HTTP signal is not behind
/// it: `200` at once, the guest gets `ExecSignal` without reading a byte of stdin, and the session ends cleanly with
/// the command's `128 + SIGTERM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oob_http_signal_gets_past_a_wedged_websocket() {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::AtomicUsize;
    const FLOOD: usize = 16 << 20;
    let e = env();
    let id = create_running(&e).await;
    let pidf = e._dir.path().join("pid-oob-wedge");
    let (mut tx, mut rx) = ws_open(&e, &id).await.split();
    let script = format!("echo $$ > {}; exec sleep 600", pidf.display());
    tx.send(ws_json(json!({"cmd": ["sh", "-c", script]})))
        .await
        .unwrap();
    let ex = ws_started(&mut rx).await;
    let collected = tokio::spawn(ws_collect(rx));
    let pid = wait_pid(&pidf).await;
    // The flood, from its own task: its sends stall once everything in between is full.
    let sent = Arc::new(AtomicUsize::new(0));
    let s2 = sent.clone();
    let flood = tokio::spawn(async move {
        let chunk = vec![b'f'; 256 * 1024];
        while s2.load(Ordering::SeqCst) < FLOOD {
            if tx
                .send(tokio_tungstenite::tungstenite::Message::Binary(
                    chunk.clone().into(),
                ))
                .await
                .is_err()
            {
                return;
            }
            s2.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        // Never reached while the guest does not read: an in-band SIGKILL behind the flood.
        let _ = tx
            .send(ws_json(json!({"type": "signal", "signal": libc::SIGKILL})))
            .await;
    });
    // Wedged: the client's sends have stopped going through (nothing for 1 s), short of the whole flood.
    let t = Instant::now();
    let mut last = (usize::MAX, Instant::now());
    loop {
        let n = sent.load(Ordering::SeqCst);
        if n != last.0 {
            last = (n, Instant::now());
        } else if last.1.elapsed() >= Duration::from_secs(1) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "the flood never stalled");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let wedged_at = sent.load(Ordering::SeqCst);
    eprintln!("oob wedge: the client's WebSocket stalled after {wedged_at} bytes of stdin");
    assert!(
        wedged_at < FLOOD,
        "the whole flood went through: nothing is wedged"
    );
    // Past what the session itself queues: not a hiccup early in the flood.
    assert!(
        wedged_at > crate::api::HOST_STDIN_QUEUE_BYTES,
        "stalled after only {wedged_at} bytes"
    );
    assert!(!flood.is_finished());
    wait_asleep(pid).await;
    let t = Instant::now();
    let (s, v) = post_signal(
        &e,
        &id,
        &ex,
        &format!(r#"{{"signal": {}}}"#, libc::SIGTERM),
        Some(&bearer()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["delivered"], true);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), collected)
        .await
        .expect("the out-of-band SIGTERM never ended the command")
        .unwrap();
    assert_eq!(
        code,
        Some(i64::from(128 + libc::SIGTERM)),
        "not the HTTP SIGTERM: {reason:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    // The Close after the exit is `guest_exit`, unless the connection's teardown, with megabytes of the client's stdin
    // still unread on the server's side, was a reset that dropped it before the client read it (no Close at all).
    assert!(
        reason.as_deref().map_or(true, |r| r.starts_with("guest_exit ")),
        "{reason:?}"
    );
    wait_proc(pid, None, Duration::from_secs(5), "the command was not reaped").await;
    flood.abort();
    wait_no_execs(&e).await;
}

/// What the guest answers becomes the endpoint's status: an agent without out-of-band control `501 unsupported`, an
/// exec the guest does not know `404 exec_not_found`, an agent that fails or cannot be reached `502
/// agent_unavailable` with a payload-free kind (never the guest's words).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oob_signal_endpoint_maps_the_guest_s_answers() {
    use futures_util::{SinkExt, StreamExt};
    let term = format!(r#"{{"signal": {}}}"#, libc::SIGTERM);

    // An old guest agent: 501, and the command keeps running until the session's own (in-band) signal.
    let e = env();
    *e.backend.legacy_agent.lock().unwrap() = true;
    let id = create_running(&e).await;
    let (mut tx, mut rx) = ws_open(&e, &id).await.split();
    tx.send(ws_json(json!({"cmd": ["sleep", "30"]}))).await.unwrap();
    let ex = ws_started(&mut rx).await;
    let (s, v) = post_signal(&e, &id, &ex, &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_IMPLEMENTED, Some("unsupported")),
        "{v}"
    );
    tx.send(ws_json(json!({"type": "signal", "signal": libc::SIGKILL})))
        .await
        .unwrap();
    let (_, code, reason) = tokio::time::timeout(Duration::from_secs(10), ws_collect(rx))
        .await
        .expect("the in-band SIGKILL never came");
    assert_eq!(code, Some(i64::from(128 + libc::SIGKILL)), "{reason:?}");
    drop(tx);

    // The guest does not know the exec (registered here, never started in the guest).
    let e = env();
    let id = create_running(&e).await;
    let uds = e.mgr.agent_uds(&id).unwrap();
    let long_ago = tokio::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(tokio::time::Instant::now);
    let entry = |uds: std::path::PathBuf| crate::api::ExecEntry {
        uds,
        started: long_ago,
        sig_lock: Arc::default(),
    };
    let ghost = e.execs.register(&id, "ex_ghost", entry(uds));
    let (s, v) = post_signal(&e, &id, "ex_ghost", &term, Some(&bearer())).await;
    assert_eq!(
        (s, v["error"]["code"].as_str(), v["error"]["message"].as_str()),
        (
            StatusCode::NOT_FOUND,
            Some("exec_not_found"),
            Some("exec not found in guest")
        ),
        "{v}"
    );
    drop(ghost);

    // A guest that answers with an error of its own (a hostile code and message): 502, its words nowhere.
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("g")).unwrap();
    let fake = d.path().join("g/vsock.sock");
    let l = tokio::net::UnixListener::bind(&fake).unwrap();
    let guest = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        sbx_proto::asyncio::accept_handshake(&mut s).await.unwrap();
        let m = sbx_proto::asyncio::read_msg(&mut s).await.unwrap();
        sbx_proto::asyncio::write_msg(
            &mut s,
            &sbx_proto::Message::Error {
                code: "evil\nSECRET".into(),
                message: "SECRET\nmore".into(),
            },
        )
        .await
        .unwrap();
        m
    });
    let evil = e.execs.register(&id, "ex_evil", entry(fake.clone()));
    let (s, v) = post_signal(&e, &id, "ex_evil", &term, Some(&bearer())).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["error"]["code"], "agent_unavailable");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.ends_with("(kind=agent:other)"), "{msg}");
    assert!(!msg.contains("SECRET") && !msg.contains('\n'), "{msg}");
    assert_eq!(
        guest.await.unwrap(),
        sbx_proto::Message::ExecSignal {
            id: "ex_evil".into(),
            signal: libc::SIGTERM
        }
    );
    drop(evil);
    // Nobody listening: 502 with the kind `connect`.
    let gone = e
        .execs
        .register(&id, "ex_gone", entry(d.path().join("g/none.sock")));
    let (s, v) = post_signal(&e, &id, "ex_gone", &term, Some(&bearer())).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["error"]["code"], "agent_unavailable");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .ends_with("(kind=connect)"),
        "{v}"
    );
    drop(gone);
    assert_eq!(e.execs.len(), 0);
}

/// A fake guest agent at `uds` that answers every `ExecSignal`, one connection each: `not_found` for the first `misses`
/// (all of them with `None`), then `Pong`. Counts the requests in `n`.
fn not_found_guest(
    uds: &std::path::Path,
    misses: Option<usize>,
    n: Arc<std::sync::atomic::AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    let l = tokio::net::UnixListener::bind(uds).unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            if sbx_proto::asyncio::accept_handshake(&mut s).await.is_err() {
                continue;
            }
            let m = sbx_proto::asyncio::read_msg(&mut s).await.unwrap();
            assert!(matches!(m, sbx_proto::Message::ExecSignal { .. }), "{m:?}");
            let i = n.fetch_add(1, Ordering::SeqCst);
            let reply = if misses.is_some_and(|k| i >= k) {
                sbx_proto::Message::Pong
            } else {
                sbx_proto::Message::Error {
                    code: "not_found".into(),
                    message: "no such exec".into(),
                }
            };
            let _ = sbx_proto::asyncio::write_msg(&mut s, &reply).await;
        }
    })
}

/// P2-2: right after its `ExecStart` the guest may not know the exec yet, so the endpoint keeps asking (every 100 ms)
/// while the exec is registered and younger than `EXEC_START_WINDOW` (2 s), past `exec_signal_retrying`'s own 500 ms:
/// (a) a guest that learns the exec late still gets the signal (`200`); (b) one that never does is `404
/// exec_not_found` once the window is over; (c) an exec taken off the registry meanwhile ends the wait at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oob_signal_endpoint_waits_for_a_guest_still_starting_the_exec() {
    use std::sync::atomic::AtomicUsize;
    let e = env();
    let id = create_running(&e).await;
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("g")).unwrap();
    let term = format!(r#"{{"signal": {}}}"#, libc::SIGTERM);
    let entry = |uds: std::path::PathBuf| crate::api::ExecEntry {
        uds,
        started: tokio::time::Instant::now(),
        sig_lock: Arc::default(),
    };

    // (a) `not_found` five times, then `Pong`: four of those are `exec_signal_retrying`'s (within its 500 ms), the
    // fifth and the `Pong` the endpoint's own loop.
    let uds = d.path().join("g/a.sock");
    let n = Arc::new(AtomicUsize::new(0));
    let guest = not_found_guest(&uds, Some(5), n.clone());
    let guard = e.execs.register(&id, "ex_late", entry(uds));
    let t = Instant::now();
    let (s, v) = post_signal(&e, &id, "ex_late", &term, Some(&bearer())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["delivered"], true, "{v}");
    assert_eq!(n.load(Ordering::SeqCst), 6);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    drop(guard);
    guest.abort();

    // (b) Never known, still registered: `404 exec_not_found` once the 2 s window is over, not before.
    let uds = d.path().join("g/b.sock");
    let n = Arc::new(AtomicUsize::new(0));
    let guest = not_found_guest(&uds, None, n.clone());
    let guard = e.execs.register(&id, "ex_never", entry(uds));
    let t = Instant::now();
    let (s, v) = post_signal(&e, &id, "ex_never", &term, Some(&bearer())).await;
    let took = t.elapsed();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "{v}"
    );
    assert!(
        took >= Duration::from_millis(1800) && took < Duration::from_secs(4),
        "{took:?}"
    );
    assert!(
        n.load(Ordering::SeqCst) > 4,
        "the endpoint never retried past exec_signal_retrying"
    );
    drop(guard);
    guest.abort();

    // (c) As (b), but the exec is taken off the registry (its session ended) 300 ms in: the endpoint stops asking at
    // once, well before the window is over.
    let uds = d.path().join("g/c.sock");
    let n = Arc::new(AtomicUsize::new(0));
    let guest = not_found_guest(&uds, None, n.clone());
    let guard = e.execs.register(&id, "ex_gone", entry(uds));
    let dropper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(guard);
    });
    let t = Instant::now();
    let (s, v) = post_signal(&e, &id, "ex_gone", &term, Some(&bearer())).await;
    let took = t.elapsed();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("exec_not_found")),
        "{v}"
    );
    assert!(took < Duration::from_millis(1000), "{took:?}");
    dropper.await.unwrap();
    guest.abort();
    assert_eq!(e.execs.len(), 0);
}

/// Phase 5f: `/v1/health` gains five `balloon_reclaim_*` fields; `ok` and every earlier field are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_reports_balloon_reclaim_additively() {
    let e = env();
    let (s, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["ok"], true, "{h}");
    for k in [
        "ok",
        "paused",
        "pool_ok",
        "endpoints_enabled",
        "vcpu_allocated",
        "vcpu_budget",
        "active_vms",
        "max_vms",
        "ram_allocated_mib",
        "ram_budget_mib",
        "mem_available_mib",
        "host_reserve_mib",
        "vmm_overhead_mib",
        "mem_admittable_mib",
        "balloon_free_page_reporting",
        "disk_free_pct",
        "snapshots_bytes",
        "active_committed_bytes",
    ] {
        assert!(h.get(k).is_some(), "{k} missing from {h}");
    }
    assert_eq!(
        h["balloon_reclaim_enabled"], false,
        "off in the built-in defaults"
    );
    assert_eq!(h["balloon_reclaim_active"], false);
    assert!(h["balloon_reclaim_last_tick_at"].is_null(), "never ticked: {h}");
    for k in [
        "balloon_reclaim_pulses_total",
        "balloon_reclaim_reclaimed_mib_total",
        "balloon_reclaim_errors_total",
    ] {
        assert_eq!(h[k], 0, "{k} in {h}");
        assert!(h[k].is_u64());
    }
    // Enabled, under memory pressure and with an error counted: `ok` still depends only on what it did before.
    let e = env_with(|c| c.balloon_reclaim_enabled = true);
    e.probe.mem.store(20_000, Ordering::SeqCst);
    e.mgr.balloon_tick().await;
    e.probe.fail.store(true, Ordering::SeqCst);
    e.mgr.balloon_tick().await;
    e.probe.fail.store(false, Ordering::SeqCst);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["ok"], true, "{h}");
    assert_eq!(h["balloon_reclaim_enabled"], true);
    assert_eq!(h["balloon_reclaim_active"], true);
    assert_eq!(h["balloon_reclaim_errors_total"], 1);
    assert_eq!(h["mem_available_mib"], 20_000);
    let at = h["balloon_reclaim_last_tick_at"].as_i64().unwrap();
    assert!((crate::db::now() - at).abs() < 60, "{h}");
}

// ---- WebSocket exec: the client is drained after the guest's exit, so late stdin never resets the connection ----

/// Read a WebSocket exec up to its Close frame: (stdout, exit code, Close reason). Any error before the Close (a
/// `ConnectionReset` above all) is the `Err`, with what had arrived until then.
pub(crate) async fn ws_collect_strict(ws: &mut WsClient) -> Result<(Vec<u8>, Option<i64>, String), String> {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as M;
    let (mut out, mut code) = (vec![], None);
    loop {
        match ws.next().await {
            Some(Ok(M::Binary(b))) if b[0] == 1 => out.extend_from_slice(&b[1..]),
            Some(Ok(M::Text(t))) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if v["type"] == "exit" {
                    code = v["code"].as_i64();
                }
            }
            Some(Ok(M::Close(f))) => return Ok((out, code, f.unwrap().reason.to_string())),
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(format!("{e} after {} bytes of stdout, exit {code:?}", out.len())),
            None => {
                return Err(format!(
                    "no Close after {} bytes of stdout, exit {code:?}",
                    out.len()
                ))
            }
        }
    }
}

/// `(peer, timeout, cap)`: how the drains ended so far, as `/v1/health` reports them.
pub(crate) async fn ws_drain_totals(e: &Env) -> (u64, u64, u64) {
    let (s, v) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let n = |k: &str| v[k].as_u64().unwrap_or_else(|| panic!("no {k}: {v}"));
    (
        n("ws_drain_peer_total"),
        n("ws_drain_timeout_total"),
        n("ws_drain_cap_total"),
    )
}

/// Wait until the drains ended so far are `want` (a session counts its own a moment before its socket closes).
async fn wait_drains(e: &Env, want: (u64, u64, u64)) {
    let t = Instant::now();
    loop {
        let got = ws_drain_totals(e).await;
        if got == want {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "{got:?}, not {want:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The `started` frame of an exec whose command is launched now.
async fn ws_launched(ws: &mut WsClient) {
    use futures_util::StreamExt;
    let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("no started frame")
        .expect("the session ended before its started frame")
        .unwrap();
    let v: Value = serde_json::from_str(m.to_text().unwrap()).unwrap();
    assert_eq!(v["type"], "started", "{v}");
}

/// From here on the client's side of `ws` as a plain socket, so nothing answers the server's Close: how the server
/// ended the connection (`Ok` for a clean end of stream).
async fn raw_eof(ws: &mut WsClient) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 4096];
    while ws.get_mut().read(&mut buf).await? != 0 {}
    Ok(())
}

/// A WAN client in slow motion: the command prints far more than the client's receive window and exits without reading
/// its stdin, and the client's stdin and EOF arrive only after the session has sent everything (output, exit, Close),
/// while most of it is still in the server's send buffer. A socket closed by then answers that stdin with a reset and
/// throws the rest away (`os error 104`, no exit code); the drain takes it, and everything arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_late_stdin_after_a_fast_exit_loses_nothing() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message as M;
    // More than the client's default receive buffer (128 KiB) takes, less than the server's send buffer holds.
    const OUT: usize = 512 * 1024;
    let want: Vec<u8> = b"0123456789abcde\n".iter().copied().cycle().take(OUT).collect();
    let e = env();
    let id = create_running(&e).await;
    let cmd = json!({"cmd": ["sh", "-c", format!("sleep 0.1; yes 0123456789abcde | head -c {OUT}")]});
    let mut on_time = 0;
    for _ in 0..30 {
        let mut ws = ws_open(&e, &id).await;
        ws.send(ws_json(cmd.clone())).await.unwrap();
        // The exec is registered while it runs, and off right before the session sends its Close.
        let t = Instant::now();
        while e.execs.len() == 0 {
            assert!(t.elapsed() < Duration::from_secs(10), "the exec never started");
            tokio::task::yield_now().await;
        }
        let mut running = Instant::now();
        while e.execs.len() != 0 {
            assert!(t.elapsed() < Duration::from_secs(20), "the exec never ended");
            running = Instant::now();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Long enough for a session that does not drain to have closed its socket.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut late = Ok(());
        for m in [
            M::Binary(vec![b'x'; 8 * 1024].into()),
            M::Binary(b"last line\n".to_vec().into()),
            ws_json(json!({"type": "eof"})),
        ] {
            late = late.and(ws.send(m).await);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A machine so busy that the stdin came after the drain proves nothing: again.
        if running.elapsed() >= crate::api::WS_DRAIN {
            continue;
        }
        let (out, code, reason) = tokio::time::timeout(Duration::from_secs(10), ws_collect_strict(&mut ws))
            .await
            .expect("the session never ended")
            .expect("the connection broke before the Close");
        late.expect("the late stdin was refused");
        assert_eq!(code, Some(0), "{reason}");
        assert!(reason.starts_with("guest_exit "), "{reason}");
        assert!(
            out == want,
            "{} of {OUT} bytes of stdout, or not the same",
            out.len()
        );
        on_time += 1;
        if on_time == 5 {
            return;
        }
    }
    panic!("only {on_time} runs sent their stdin within the drain");
}

/// After the exit a client that never answers the Close, silent or still sending, holds its socket for `WS_DRAIN` and
/// no longer: the drain is there, and a client that keeps sending does not extend it. `/v1/health` counts both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_drain_is_bounded_for_silent_and_trickling_clients() {
    use futures_util::SinkExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = env();
    let id = create_running(&e).await;
    // Room for a busy machine; an unbounded drain would never end.
    let limit = crate::api::WS_DRAIN + Duration::from_secs(8);
    // The clocks below start once the command is launched, so its launch never passes for a drain; its sleep is slack
    // for a client that hears of the launch late.
    let start = ws_json(json!({"cmd": ["sh", "-c", "sleep 0.5; echo hi"]}));

    // Silent: a clean end of stream, not a reset.
    let mut ws = ws_open(&e, &id).await;
    ws.send(start.clone()).await.unwrap();
    ws_launched(&mut ws).await;
    let t = Instant::now();
    let (out, code, _) = ws_collect_strict(&mut ws).await.unwrap();
    assert_eq!((out.as_slice(), code), (&b"hi\n"[..], Some(0)));
    tokio::time::timeout(limit, raw_eof(&mut ws))
        .await
        .expect("a silent client holds the socket open")
        .expect("not a clean end of stream");
    assert!(t.elapsed() >= crate::api::WS_DRAIN, "no drain: {:?}", t.elapsed());
    wait_drains(&e, (0, 1, 0)).await;

    // Trickling: one empty (masked) stdin message every 10 ms, until the server has closed.
    let mut ws = ws_open(&e, &id).await;
    ws.send(start).await.unwrap();
    ws_launched(&mut ws).await;
    let t = Instant::now();
    let (_, code, _) = ws_collect_strict(&mut ws).await.unwrap();
    assert_eq!(code, Some(0));
    let closing = Instant::now();
    let mut buf = [0u8; 64];
    loop {
        assert!(
            closing.elapsed() < limit,
            "a trickling client holds the socket open"
        );
        if ws.get_mut().write_all(&[0x82, 0x80, 0, 0, 0, 0]).await.is_err() {
            break;
        }
        let read = tokio::time::timeout(Duration::from_millis(10), ws.get_mut().read(&mut buf)).await;
        if matches!(read, Ok(Ok(0)) | Ok(Err(_))) {
            break;
        }
    }
    assert!(t.elapsed() >= crate::api::WS_DRAIN, "no drain: {:?}", t.elapsed());
    wait_drains(&e, (0, 2, 0)).await;

    // A client that hangs up ends its drain itself.
    let mut ws = ws_open(&e, &id).await;
    ws.send(ws_json(json!({"cmd": ["true"]}))).await.unwrap();
    let (_, code, _) = ws_collect_strict(&mut ws).await.unwrap();
    assert_eq!(code, Some(0));
    drop(ws);
    wait_drains(&e, (1, 2, 0)).await;
    wait_no_execs(&e).await;
}

/// A guest that takes one exec, prints `hi` and goes away without an exit, in place of the one listening on `uds`.
fn dying_guest(uds: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use sbx_proto::asyncio::{accept_handshake, read_msg, write_msg};
    std::fs::remove_file(uds).unwrap();
    let l = tokio::net::UnixListener::bind(uds).unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        accept_handshake(&mut s).await.unwrap();
        let m = read_msg(&mut s).await.unwrap();
        assert!(matches!(m, sbx_proto::Message::ExecStart(_)), "{m:?}");
        write_msg(&mut s, &sbx_proto::Message::Stdout(b"hi\n".to_vec()))
            .await
            .unwrap();
    })
}

/// A session that did not end with the guest's exit closes its socket at once, with no drain: neither before its
/// command was launched (a bad first message) nor after (the guest is lost while the command runs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_error_ends_are_not_drained() {
    use futures_util::SinkExt;
    let e = env();
    let id = create_running(&e).await;
    let uds = e.mgr.agent_uds(&id).unwrap();
    for branch in ["bad_request", "frame_reader_err"] {
        let launched = branch != "bad_request";
        let mut took = vec![];
        // One run faster than the drain proves there is none; a busy machine gets more tries.
        let quick = loop {
            let guest = launched.then(|| dying_guest(&uds));
            let mut ws = ws_open(&e, &id).await;
            let first = if launched {
                ws_json(json!({"cmd": ["sleep", "600"]}))
            } else {
                tokio_tungstenite::tungstenite::Message::Text("not json".into())
            };
            ws.send(first).await.unwrap();
            if launched {
                ws_launched(&mut ws).await;
            }
            let (out, code, reason) = ws_collect_strict(&mut ws).await.unwrap();
            assert_eq!(code, None);
            assert_eq!(out, if launched { &b"hi\n"[..] } else { &b""[..] }, "{branch}");
            assert!(reason.starts_with(&format!("{branch} ")), "{reason}");
            let t = Instant::now();
            tokio::time::timeout(Duration::from_secs(10), raw_eof(&mut ws))
                .await
                .expect("the socket stayed open")
                .expect("not a clean end of stream");
            if let Some(g) = guest {
                g.await.unwrap();
            }
            if t.elapsed() < crate::api::WS_DRAIN / 2 {
                break true;
            }
            took.push(t.elapsed());
            if took.len() == 10 {
                break false;
            }
        };
        assert!(quick, "{branch}: every one held its socket: {took:?}");
    }
    assert_eq!(ws_drain_totals(&e).await, (0, 0, 0));
    wait_no_execs(&e).await;
}

/// The drain itself: it ends at the client's Close, end of stream or error, reads no further than that, and a flood
/// (of large messages or of empty ones) stops at the byte cap.
#[tokio::test]
async fn ws_drain_stops_at_the_close_and_at_the_byte_cap() {
    use crate::api::{ws_drain, WsDrained, WS_DRAIN_BYTES};
    use axum::extract::ws::Message as Ws;
    use futures_util::{stream, StreamExt};
    let data = |n: usize| Ok::<_, ()>(Ws::Binary(vec![0; n].into()));

    let mut s = stream::iter([data(10), Ok(Ws::Text("x".into())), Ok(Ws::Close(None)), data(1)]);
    assert_eq!(ws_drain(&mut s, WS_DRAIN_BYTES).await, WsDrained::Peer);
    assert_eq!(s.count().await, 1, "read past the Close");
    let mut s = stream::iter([data(10), Err(()), data(1)]);
    assert_eq!(ws_drain(&mut s, WS_DRAIN_BYTES).await, WsDrained::Peer);
    assert_eq!(s.count().await, 1, "read past the error");
    let mut s = stream::iter([data(10)]);
    assert_eq!(ws_drain(&mut s, WS_DRAIN_BYTES).await, WsDrained::Peer);

    for size in [64 * 1024, 0] {
        let mut n = 0usize;
        let mut flood = stream::repeat_with(|| {
            n += 1;
            data(size)
        });
        assert_eq!(ws_drain(&mut flood, WS_DRAIN_BYTES).await, WsDrained::Cap);
        drop(flood);
        assert!(
            n > 0 && n * (size + 64) <= WS_DRAIN_BYTES + size + 64,
            "{n} x {size}"
        );
    }
}
