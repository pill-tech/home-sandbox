//! OSS Phase 2 Step 4 (P1-2) tests against the mock backend: a shutdown signal kills every ephemeral VMM at once
//! (their rows left for the startup reconcile), runs the clean persistent shutdown, and never lets an open connection
//! hold the daemon past `SBX_SHUTDOWN_GRACE_S` + [`crate::shutdown::DRAIN_MARGIN`].

use crate::tests::*;
use axum::http::StatusCode;
use serde_json::json;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Create a sandbox (persistent or not) and wait until it runs.
async fn create(e: &Env, persistent: bool) -> String {
    let b = json!({"image": "smoke-docker", "thread": "thr_shutdown", "vcpu": 1, "mem_mib": 512, "disk_gib": 4,
        "persistent": persistent});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(b)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    id
}

fn state(e: &Env, id: &str) -> String {
    e.mgr.db().get(id).unwrap().unwrap().state
}

/// Wait (at most `within`) until `f` holds.
async fn wait_until(within: Duration, what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < within, "not within {within:?}: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A shutdown signal that fires when `tx` sends (or is dropped).
fn signal() -> (
    tokio::sync::oneshot::Sender<()>,
    impl std::future::Future<Output = ()> + Send + 'static,
) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    (tx, async move {
        let _ = rx.await;
    })
}

/// `kill_ephemeral_for_shutdown` SIGKILLs every live ephemeral VMM and no persistent one; the killed sandboxes'
/// rows stay live (the unit is stopping) and the next startup reconcile destroys them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_kills_every_ephemeral_vmm_at_once_and_no_persistent_one() {
    let e = env_with(|c| c.shutdown_grace_s = 5);
    let p = create(&e, true).await;
    let x = create(&e, false).await;
    let y = create(&e, false).await;
    assert_eq!(e.backend.live(), 3);
    e.mgr.begin_shutdown();
    let mut want = vec![x.clone(), y.clone()];
    want.sort();
    assert_eq!(e.mgr.kill_ephemeral_for_shutdown(), want);
    assert_eq!(e.backend.live(), 1, "only the persistent VMM is left");
    // Their exit monitors run, and leave the rows to the reconcile.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for id in [&p, &x, &y] {
        assert_eq!(state(&e, id), "running", "{id}");
    }
    assert!(
        e.mgr.kill_ephemeral_for_shutdown().is_empty(),
        "an exited VMM is never signalled again"
    );
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!((rep.rows, rep.preserved_persistent), (2, 1), "{rep:?}");
    for id in [&x, &y] {
        assert_eq!(mgr.db().get(id).unwrap().unwrap().state, "destroyed");
    }
    let rp = mgr.db().get(&p).unwrap().unwrap();
    assert_eq!((rp.state.as_str(), rp.needs_fsck), ("stopped", true));
}

/// A client that stalls a streaming response cannot hold the daemon past `SBX_SHUTDOWN_GRACE_S` + 2 s: on the
/// signal the ephemeral VMM dies at once, the persistent guest that never powers off is left for the reconcile at its
/// grace, and the drain is cut off at the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_bounds_the_drain_past_a_stalled_stream_and_kills_ephemeral_vmms_at_once() {
    let e = env_with(|c| c.shutdown_grace_s = 1);
    let p = create(&e, true).await;
    let x = create(&e, false).await;
    // An endless stream (as an `/exec` or `/export` one) whose client stops reading.
    let app = axum::Router::new().route(
        "/stream",
        axum::routing::get(|| async {
            axum::body::Body::from_stream(futures_util::stream::repeat_with(|| {
                Ok::<_, std::io::Error>(bytes::Bytes::from_static(&[b'x'; 16 * 1024]))
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (fire, sig) = signal();
    let server = tokio::spawn(crate::shutdown::serve(listener, app, e.mgr.clone(), sig));
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(b"GET /stream HTTP/1.1\r\nhost: sandbox.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = c.read(&mut buf).await.unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&buf[..n])
    );
    let t0 = Instant::now();
    fire.send(()).unwrap();
    wait_until(Duration::from_secs(1), "the ephemeral VMM killed", || {
        e.backend.live() == 1
    })
    .await;
    wait_until(
        Duration::from_secs(1),
        "the persistent guest asked to stop",
        || state(&e, &p) == "stopping",
    )
    .await;
    let res = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the daemon never exited")
        .unwrap();
    let took = t0.elapsed();
    assert!(res.is_ok(), "{res:?}");
    assert!(
        took >= Duration::from_millis(2500),
        "in-flight requests drain until the deadline: {took:?}"
    );
    assert!(
        took < Duration::from_secs(6),
        "never past SBX_SHUTDOWN_GRACE_S + 2 s: {took:?}"
    );
    assert_eq!(state(&e, &p), "stopping", "left for the reconcile");
    assert_eq!(state(&e, &x), "running", "left for the reconcile");
    assert_eq!(e.backend.live(), 1, "the persistent VMM is systemd's to kill");
    drop(c);
}

/// With nothing open and every persistent guest down in time the daemon exits at once: the deadline is a bound,
/// never a wait. A sandbox that stopped cleanly needs no `e2fsck` after the restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_exits_as_soon_as_the_persistent_shutdown_is_done() {
    let e = env_with(|c| c.shutdown_grace_s = 5);
    let p = create(&e, true).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (fire, sig) = signal();
    let server = tokio::spawn(crate::shutdown::serve(
        listener,
        e.app.clone(),
        e.mgr.clone(),
        sig,
    ));
    let t0 = Instant::now();
    fire.send(()).unwrap();
    wait_until(
        Duration::from_secs(1),
        "the persistent guest asked to stop",
        || state(&e, &p) == "stopping",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.backend.die_of(&p, 0);
    let res = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the daemon never exited")
        .unwrap();
    assert!(res.is_ok(), "{res:?}");
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    let r = e.mgr.db().get(&p).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", false));
}

/// A WebSocket exec whose client is being drained after the exit (it never answers the Close) does not hold the daemon
/// up: `serve` returns while that drain still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_does_not_wait_for_a_websocket_exec_drain() {
    use futures_util::SinkExt;
    // One run whose shutdown fits in the drain proves it; a busy machine gets more tries.
    for _ in 0..10 {
        let e = env_with(|c| c.shutdown_grace_s = 5);
        let id = create(&e, false).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fire, sig) = signal();
        let server = tokio::spawn(crate::shutdown::serve(
            listener,
            e.app.clone(),
            e.mgr.clone(),
            sig,
        ));
        let mut ws = ws_connect(addr, &id).await;
        ws.send(ws_json(json!({"cmd": ["true"]}))).await.unwrap();
        let (_, code, reason) = ws_collect_strict(&mut ws).await.unwrap();
        assert_eq!(code, Some(0), "{reason}");
        fire.send(()).unwrap();
        let res = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("the daemon never exited")
            .unwrap();
        assert!(res.is_ok(), "{res:?}");
        // Not counted yet: the drain is still running.
        if ws_drain_totals(&e).await == (0, 0, 0) {
            return;
        }
    }
    panic!("the daemon waited for every drain");
}
