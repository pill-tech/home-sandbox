//! Phase 4 API tests against the mock backend: `resume`'s state machine (#36 m6 re-chown, admission without counting
//! the disk twice, expiry), HTTPS endpoints through the real guest agent's `TcpConnect` tunnel (private `_token` auth
//! and stripping, the `__Host-hsbx_ep` session cookie and its isolation from guests, WebSocket upgrade, public ports,
//! inbound policy, revocation, certificate reload), the pause sentinel, `ttl_s` and `isolated`.

use crate::tests::*;
use axum::http::StatusCode;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as M;

// ---- resume ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_boots_a_stopped_sandbox_on_its_kept_upper() {
    let e = env();
    let id = create_running(&e).await;
    let first = e.backend.launched.lock().unwrap()[0].clone();
    scribble(&e, &id, &[(4096, b"marker".to_vec())]);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    // #36 m6: the kept upper is root's 0600 in a root 0700 dir while stopped.
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(upper_of(&e, &id)).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(e.cfg.vms_dir.join(&id)).unwrap().mode() & 0o777,
        0o700
    );
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(m.uid(), 0);
    }
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::ACCEPTED, Some("starting")),
        "{v}"
    );
    wait_state(&e, &id, "running").await;
    let second = e.backend.launched.lock().unwrap().last().unwrap().clone();
    assert_eq!(e.backend.launched.lock().unwrap().len(), 2);
    assert_eq!(second.upper, first.upper, "booted on the same upper");
    assert_eq!(second.id, id);
    // The upper kept its bytes, and went to the new VM's uid (0600) again.
    use std::os::unix::fs::FileExt;
    let mut b = [0u8; 6];
    std::fs::File::open(upper_of(&e, &id))
        .unwrap()
        .read_exact_at(&mut b, 4096)
        .unwrap();
    assert_eq!(&b, b"marker");
    let m = std::fs::metadata(upper_of(&e, &id)).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(m.uid(), second.uid, "the resumed VM's own uid");
    }
    // A late exit monitor of the VMM the stop already tore down never touches the resumed one.
    e.mgr.on_exit(&id, 0).await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "running");
    // Running: 200 running, nothing booted again. Exec works.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("running")), "{v}");
    assert_eq!(e.backend.launched.lock().unwrap().len(), 2);
    let (_, out) = exec_lines(&e, &id, json!({"cmd": ["sh", "-c", "echo back"]})).await;
    assert_eq!(String::from_utf8_lossy(&out).trim(), "back");
    // A list item carries vcpu and mem_gb (and still cpu).
    let (_, l) = call(&e.app, "GET", "/v1/sandboxes", None).await;
    let item = &l["sandboxes"][0];
    assert_eq!(
        (
            item["vcpu"].as_u64(),
            item["cpu"].as_u64(),
            item["mem_gb"].as_f64()
        ),
        (Some(2), Some(2), Some(1.0))
    );
    assert_eq!(
        (item["inbound"].as_str(), item["isolated"].as_bool()),
        (Some("home-only"), Some(false))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_answers_every_state() {
    let e = env();
    let id = create_running(&e).await;
    let r = |id: &str| format!("/v1/sandboxes/{id}/resume");
    // Unknown and malformed.
    let (s, v) = call(&e.app, "POST", &r("sbx_00000000000000ff"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    let (s, _) = call(&e.app, "POST", &r("-rf"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Stopping: 409 sandbox_stopping, at once.
    e.mgr.db().set_state(&id, "stopping").unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("sandbox_stopping")),
        "{v}"
    );
    e.mgr.db().set_state(&id, "starting").unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("starting")),
        "{v}"
    );
    e.mgr.db().set_state(&id, "running").unwrap();
    // Failed: 409 snapshot_expired with its reason (#431 PE-1: `failed` is terminal, so the client expires it and carries
    // the thread to a fresh sandbox at once). The row stays `failed`.
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    e.mgr.db().set_state(&id, "failed").unwrap();
    e.mgr.db().set_error(&id, "VM exited during boot").unwrap();
    let failed_is_expired = |s: StatusCode, v: &Value| {
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("snapshot_expired")),
            "{v}"
        );
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("VM exited during boot"),
            "{v}"
        );
    };
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    failed_is_expired(s, &v);
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "failed");
    // Paused: still 409 snapshot_expired, never 503 (a dead row is answered before the pause sentinel).
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    failed_is_expired(s, &v);
    std::fs::remove_file(&e.cfg.pause_file).unwrap();
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "failed");
    // Destroyed: 404.
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "{v}"
    );
    assert_eq!(e.mgr.lock_entries(), 0, "no lock entry for a destroyed sandbox");

    // A stopped sandbox reaped by the watchdog: 409 snapshot_expired.
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    // Past SBX_STOPPED_TTL_S, whatever it is set to (24 h built in, 14 days on the thread tier).
    e.mgr
        .db()
        .set_updated_at(&id, crate::db::now() - e.cfg.stopped_ttl_s as i64 - 5)
        .unwrap();
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "destroyed");
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );

    // Its upper gone (by hand): snapshot_expired. Its base replaced, never hashed or removed: snapshot_expired too
    // (Phase 5 P1: permanent, so the client expires it and carries the thread to a fresh sandbox; never `resume_failed`).
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    std::fs::remove_file(upper_of(&e, &id)).unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    std::fs::write(
        e.cfg.bases_dir.join("smoke-docker.erofs"),
        b"erofs v2, another image",
    )
    .unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("replaced"),
        "{v}"
    );
    assert_eq!(
        e.mgr.db().get(&id).unwrap().unwrap().state,
        "stopped",
        "a refused resume changes nothing"
    );
    // Booted before its base's SHA-256 was recorded (the base is there; the check is before any hash).
    e.mgr.db().set_base_sha256(&id, "").unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("SHA-256 was recorded"),
        "{v}"
    );
    // Its base removed.
    std::fs::remove_file(e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap();
    let (s, v) = call(&e.app, "POST", &r(&id), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("was removed"),
        "{v}"
    );
    assert_eq!(
        e.mgr.db().get(&id).unwrap().unwrap().state,
        "stopped",
        "a refused resume changes nothing"
    );
}

/// Phase 5e: a dormant upper commits nothing (its blocks are already out of `statvfs`); its resume is charged exactly
/// what it may still grow by, `cap - allocated`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_is_charged_only_what_its_dormant_upper_has_not_allocated() {
    let e = env_with(|c| {
        c.max_vms = 1;
        c.oci_cache_reserve_gib = 0;
    });
    let a = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{a}/kill"), None).await;
    let b = create_running(&e).await;
    // Saturated (max_vms 1): 503 capacity_exhausted, fast, and nothing changes.
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert_eq!(e.mgr.db().get(&a).unwrap().unwrap().state, "stopped");
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{b}"), None).await;
    // 4 TiB pool at 10.04% free, 10% floor: ~1.6 GiB above the floor. A fresh 4 GiB upper does not fit, and the
    // dormant `a` is never evicted for it (disk commitments are not evictable: `a` commits nothing).
    e.probe.disk.store(1004, Ordering::SeqCst);
    let fresh = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(fresh)).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "a fresh 4 GiB upper does not fit: {v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    assert_kept(&e, &a);
    // An (almost) empty upper may grow by its whole 4 GiB cap again once it runs: refused too.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("(resume)"),
        "{v}"
    );
    assert_kept(&e, &a);
    // Holding 3 GiB already, it is charged only the 1 GiB it may still grow by.
    fake_alloc(&e, &a, 3 << 30);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
}

/// Phase 5: with a nominal RAM budget above physical RAM, the live `MemAvailable` guard refuses both a create and a
/// resume at once (`503 capacity_exhausted`, < 500 ms, nothing changed) when admitting one more VM would take
/// MemAvailable below HOST_RESERVE_MIB, and admits them again once memory is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_and_resume_fail_fast_when_mem_available_nears_the_reserve() {
    let e = env_with(|c| {
        c.max_vms = 60;
        c.vcpu_budget = 120;
        c.ram_budget_mib = 122_880;
        c.host_reserve_mib = 12_288;
        c.oci_cache_reserve_gib = 0;
    });
    let a = create_running(&e).await; // 1024 MiB
    call(&e.app, "POST", &format!("/v1/sandboxes/{a}/kill"), None).await;
    assert_eq!(e.mgr.db().get(&a).unwrap().unwrap().state, "stopped");
    let launched = e.backend.launched.lock().unwrap().len();
    let rows = e.mgr.db().list(None, 100).unwrap().len();
    // 1024 MiB + 64 MiB overhead needed; one MiB short of that above the reserve.
    e.probe.mem.store(12_288 + 1024 + 64 - 1, Ordering::SeqCst);
    let fresh = json!({"image": "smoke-docker", "thread": "t", "vcpu": 2, "mem_mib": 1024, "disk_gib": 4});
    for (what, method, path, body) in [
        ("create", "POST", "/v1/sandboxes".to_string(), Some(fresh.clone())),
        ("resume", "POST", format!("/v1/sandboxes/{a}/resume"), None),
    ] {
        let t = Instant::now();
        let (s, v) = call(&e.app, method, &path, body).await;
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{what}: {:?}",
            t.elapsed()
        );
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
            "{what}: {v}"
        );
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains("host memory pressure"), "{what}: {msg}");
    }
    assert_eq!(
        e.mgr.db().get(&a).unwrap().unwrap().state,
        "stopped",
        "nothing changed"
    );
    assert_eq!(
        e.backend.launched.lock().unwrap().len(),
        launched,
        "no VMM started"
    );
    assert_eq!(e.mgr.db().list(None, 100).unwrap().len(), rows, "no row recorded");
    // Exactly enough: the resume is admitted.
    e.probe.mem.store(12_288 + 1024 + 64, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
    // Plenty again: the create goes through too.
    e.probe.mem.store(90_000, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(fresh)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

/// Phase 5 (m7): two creates through the DB-lock path while the first VM is still `starting` (the mock holds its boot).
/// MemAvailable was read before VM #1 faulted anything in, so VM #1 is charged in full: at reserve + 2 x (mem + overhead)
/// - 1 MiB the second create is refused fast, at + 0 it is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_create_is_charged_for_a_vm_still_starting() {
    let e = env_with(|c| {
        c.max_vms = 60;
        c.vcpu_budget = 120;
        c.ram_budget_mib = 122_880;
        c.oci_cache_reserve_gib = 0;
    });
    *e.backend.boot_delay_ms.lock().unwrap() = 3000;
    let per = 1024 + e.cfg.vmm_overhead_mib;
    e.probe
        .mem
        .store(e.cfg.host_reserve_mib + 2 * per - 1, Ordering::SeqCst);
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 2, "mem_mib": 1024, "disk_gib": 4});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let first = v["id"].as_str().unwrap().to_string();
    assert_eq!(e.mgr.db().get(&first).unwrap().unwrap().state, "starting");
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("for 1 VM(s) still starting"), "{msg}");
    // One MiB more: both fit, VM #1 still starting.
    e.probe
        .mem
        .store(e.cfg.host_reserve_mib + 2 * per, Ordering::SeqCst);
    assert_eq!(e.mgr.db().get(&first).unwrap().unwrap().state, "starting");
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let second = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &first, "running").await;
    wait_state(&e, &second, "running").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_resume_boot_keeps_the_upper_root_owned_and_fails() {
    let e = env();
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    *e.backend.fail_launch.lock().unwrap() = true;
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let v = wait_state(&e, &id, "failed").await;
    assert!(
        v["error"].as_str().unwrap().contains("mock launch failure"),
        "{v}"
    );
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(upper_of(&e, &id)).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600, "the upper stays, reclaimed");
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(m.uid(), 0);
    }
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!((r.ip, r.cid, r.tap), (None, None, None), "no leases kept");
    // #431 PE-1: a failed row is terminal, so `snapshot_expired` (with the boot's error), never `resume_failed`.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("mock launch failure"),
        "{v}"
    );
}

/// `resume_lease` a stopped sandbox into `starting` (as `resume()` does once its checks pass, just before it spawns
/// the boot).
fn lease_for_resume(e: &Env, id: &str) {
    let db = e.mgr.db();
    let ip = db.free_ip(&e.cfg).unwrap().unwrap();
    let cid = db.free_cid(&e.cfg).unwrap().unwrap();
    assert!(db.resume_lease(id, ip, cid, &crate::net::tap_name(id)).unwrap());
}

/// #431 PE-2: the base replaced between `resume()`'s check and the boot itself. The boot checks the base's SHA-256
/// again before it hands the upper over or launches anything, never overwrites the recorded one, and leaves the row
/// `failed`, which `resume` answers `409 snapshot_expired` with the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_base_replaced_mid_resume_fails_the_boot_without_rerecording_its_sha256() {
    let e = env();
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    let booted = e.mgr.db().get(&id).unwrap().unwrap().base_sha256.unwrap();
    assert!(!booted.is_empty());
    let launches = e.backend.launched.lock().unwrap().len();
    lease_for_resume(&e, &id);
    std::fs::write(
        e.cfg.bases_dir.join("smoke-docker.erofs"),
        b"erofs v2, rebuilt mid-resume",
    )
    .unwrap();
    e.mgr.boot_now(&id, true).await;
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!(r.state, "failed");
    let err = r.error.clone().unwrap_or_default();
    assert!(err.contains("replaced during resume"), "{err}");
    assert_eq!(
        r.base_sha256.as_deref(),
        Some(booted.as_str()),
        "the recorded SHA-256 is write-once on resume"
    );
    assert_eq!(
        (r.ip, r.cid, r.tap, r.pid),
        (None, None, None, None),
        "no leases kept"
    );
    assert!(upper_of(&e, &id).is_file(), "the upper is kept");
    assert_eq!(
        e.backend.launched.lock().unwrap().len(),
        launches,
        "no VMM was launched"
    );
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("replaced during resume"),
        "{v}"
    );
}

/// #431 PE-2: a resumed boot of a sandbox whose base SHA-256 was never recorded fails (and records none).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_boot_without_a_recorded_base_sha256_fails() {
    let e = env();
    let id = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    e.mgr.db().set_base_sha256(&id, "").unwrap();
    lease_for_resume(&e, &id);
    e.mgr.boot_now(&id, true).await;
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!(r.state, "failed");
    assert!(
        r.error
            .as_deref()
            .unwrap_or_default()
            .contains("SHA-256 was recorded"),
        "{r:?}"
    );
    assert_eq!(r.base_sha256.as_deref(), Some(""), "never overwritten on resume");
    assert!(upper_of(&e, &id).is_file(), "the upper is kept");
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
}

/// #431 PE-2: a fresh boot still records its base's SHA-256, and a resume on the unchanged base boots on it again
/// with the same one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_on_an_unchanged_base_keeps_its_recorded_sha256() {
    let e = env();
    let id = create_running(&e).await;
    let booted = e.mgr.db().get(&id).unwrap().unwrap().base_sha256.unwrap();
    assert_eq!(booted.len(), 64, "{booted}");
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    lease_for_resume(&e, &id);
    e.mgr.boot_now(&id, true).await;
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!(r.state, "running", "{:?}", r.error);
    assert_eq!(r.base_sha256.as_deref(), Some(booted.as_str()));
}

// ---- Phase 5d: tier-2 LRU eviction of stopped sandboxes ----

/// A 100 GiB pool, all free, with a 13 % (13 GiB) tier 2 and no OCI reserve: three 4 GiB uppers (and the few KiB of
/// test bases) fit, a fourth does not; the disk-commitment gate (90 GiB above the floor) never binds. Phase 5e: a
/// stopped upper counts at what it allocates, so the tests fill them ([`kill_full`]).
fn tier_two_env() -> Env {
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = 13.0;
    });
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    e
}

fn sized(disk_gib: u32) -> Value {
    json!({"image": "smoke-docker", "thread": "thr_new", "vcpu": 1, "mem_mib": 512, "disk_gib": disk_gib})
}

async fn kill(e: &Env, id: &str) {
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
}

/// Stop a 4 GiB sandbox whose upper it had filled: dormant, it counts 4 GiB in tier 2 (Phase 5e).
async fn kill_full(e: &Env, id: &str) {
    kill(e, id).await;
    fake_alloc(e, id, 4 << 30);
}

fn age(e: &Env, id: &str, secs: i64) {
    e.mgr.db().set_updated_at(id, crate::db::now() - secs).unwrap();
}

/// Evicted: destroyed, expired, upper gone, and `resume` is `409 snapshot_expired`.
async fn assert_evicted(e: &Env, id: &str) {
    let r = e.mgr.db().get(id).unwrap().unwrap();
    assert_eq!(r.state, "destroyed", "{id}");
    assert!(r.expired_at.is_some(), "{id}");
    assert!(!e.cfg.vms_dir.join(id).exists(), "{id}");
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
}

fn assert_kept(e: &Env, id: &str) {
    let r = e.mgr.db().get(id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.expired_at), ("stopped", None), "{id}");
    assert!(upper_of(e, id).is_file(), "{id}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_evicts_the_least_recently_used_stopped_sandboxes_on_tier_two() {
    let e = tier_two_env();
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    for id in [&a, &b, &c] {
        kill_full(&e, id).await;
    }
    // LRU by when they stopped (`updated_at`), not by id or creation order: b, then c, then a.
    age(&e, &b, 300);
    age(&e, &c, 200);
    age(&e, &a, 100);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // One 4 GiB upper covers the ~3 GiB shortfall: only the oldest goes.
    assert_evicted(&e, &b).await;
    assert_kept(&e, &c);
    assert_kept(&e, &a);
    let d = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &d, "running").await;
    // An 8 GiB request is ~7 GiB short: the next two oldest (c, then a) go, no more.
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(8))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_evicted(&e, &c).await;
    assert_evicted(&e, &a).await;
    assert_eq!(e.mgr.db().get(&d).unwrap().unwrap().state, "running");
    // The evicted uppers went through `@vms/.trash` and their background unlink has emptied it.
    let trash = e.cfg.vms_dir.join(".trash");
    let t = Instant::now();
    while std::fs::read_dir(&trash).map(|d| d.count()).unwrap_or(0) > 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "trash never emptied");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(trash.is_dir(), "only `.trash/<id>` is removed, never `.trash`");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_two_held_by_running_sandboxes_evicts_nothing_and_fails_fast() {
    let e = tier_two_env();
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    kill_full(&e, &c).await;
    // An 8 GiB request is ~7 GiB short; c's 4 GiB alone cannot cover it: nothing is evicted in vain.
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(8))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("active budget"),
        "{v}"
    );
    assert_kept(&e, &c);
    // Gates other than tier 2 never evict, even with a candidate that would cover the request.
    e.probe.mem.store(1000, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("host memory pressure"),
        "{v}"
    );
    assert_kept(&e, &c);
    e.probe.mem.store(90_000, Ordering::SeqCst);
    e.probe.disk.store(900, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("disk floor"),
        "{v}"
    );
    assert_kept(&e, &c);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    // Tier 2 entirely held by running sandboxes: no candidate, 503 at once, nothing touched. (c's full upper resumes
    // for nothing more: cap - allocated = 0.)
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{c}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &c, "running").await;
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    for id in [&a, &b, &c] {
        assert_eq!(e.mgr.db().get(id).unwrap().unwrap().state, "running", "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_sandbox_whose_lock_is_held_is_skipped_and_never_corrupted() {
    let e = tier_two_env();
    let (a, b, _c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    scribble(&e, &a, &[(4096, b"intact".to_vec())]);
    kill_full(&e, &a).await;
    kill_full(&e, &b).await;
    age(&e, &a, 300);
    age(&e, &b, 100);
    // a is the oldest, but busy (a resume or a warm save's capture would hold its lock): b goes instead.
    let held = e.mgr.hold_lock(&a).await;
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_kept(&e, &a);
    assert_evicted(&e, &b).await;
    // Only the busy one is left to evict: 503 at once, a still intact.
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_kept(&e, &a);
    drop(held);
    // Its upper is whole and it resumes on it.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
    use std::os::unix::fs::FileExt;
    let mut buf = [0u8; 6];
    std::fs::File::open(upper_of(&e, &a))
        .unwrap()
        .read_exact_at(&mut buf, 4096)
        .unwrap();
    assert_eq!(&buf, b"intact");
}

/// A 100 GiB pool whose tier 2 never binds (65 %, no OCI reserve): only the disk-commitment gate can refuse.
fn commitments_env() -> Env {
    let e = env_with(|c| c.oci_cache_reserve_gib = 0);
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e
}

fn fake_alloc(e: &Env, id: &str, bytes: u64) {
    e.mgr.fake_allocated.lock().unwrap().insert(id.to_string(), bytes);
}

/// P2-1 / Phase 5e: a dormant upper frees no commitment at once (it commits nothing, and its blocks come back only after
/// the unlink and Btrfs' commit), so `disk commitments` never evicts; with full uppers there, nothing is evicted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_uppers_are_never_evicted_for_disk_commitments() {
    let e = commitments_env();
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    for id in [&a, &b, &c] {
        kill(&e, id).await;
        fake_alloc(&e, id, 4 << 30);
    }
    // 13 % free, 10 % floor: 3 GiB of headroom, nothing promised: a 4 GiB request is ~1 GiB short.
    e.probe.disk.store(1300, Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    for id in [&a, &b, &c] {
        assert_kept(&e, id);
    }
}

/// Phase 5e: dormant uppers commit nothing. With room above the floor for the request alone, a create is admitted
/// whatever the stopped uppers' caps, and without it, it is refused without evicting any of them (even an empty one):
/// evicting a dormant upper frees no commitment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dormant_uppers_commit_nothing_and_are_never_evicted_for_disk_commitments() {
    let e = commitments_env();
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    for id in [&a, &b, &c] {
        kill(&e, id).await;
    }
    age(&e, &a, 300);
    age(&e, &b, 200);
    age(&e, &c, 100); // empty
    fake_alloc(&e, &a, 4 << 30);
    fake_alloc(&e, &b, 1 << 30);
    // 13.5 % free: 3.5 GiB above the floor; a 4 GiB request is ~0.5 GiB short. Before Phase 5e the 3 + 4 GiB the stopped
    // uppers had not allocated counted too, and b and c were evicted for it.
    e.probe.disk.store(1350, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    for id in [&a, &b, &c] {
        assert_kept(&e, id);
    }
    // 14 % free: 4 GiB above the floor, exactly the request: admitted, nobody evicted.
    e.probe.disk.store(1400, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for id in [&a, &b, &c] {
        assert_kept(&e, id);
    }
    // The new one is live: it may grow to its 4 GiB cap, so it is promised in full and a second one is refused.
    wait_state(&e, v["id"].as_str().unwrap(), "running").await;
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    for id in [&a, &b, &c] {
        assert_kept(&e, id);
    }
}

/// A 4 TiB pool whose tier 2 leaves ~70.4 GiB for uppers (65 % minus a 2592 GiB OCI reserve), with 66 stopped
/// sandboxes in LRU order: a head of 64 small uppers (1 GiB allocated each) and two full ones (4 GiB) behind them,
/// 72 GiB in all. With `resumer`, a 64 GiB sandbox stopped before all of them (the oldest, empty) as well.
async fn lru_head_env(resumer: bool) -> (Env, Vec<String>, Option<String>) {
    let e = env_with(|c| c.oci_cache_reserve_gib = 2592);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    let r = if resumer {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(64))).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let r = v["id"].as_str().unwrap().to_string();
        wait_state(&e, &r, "running").await;
        kill(&e, &r).await;
        age(&e, &r, 5000);
        Some(r)
    } else {
        None
    };
    let mut ids = vec![];
    for n in 0..66 {
        let id = create_running(&e).await;
        kill(&e, &id).await;
        age(&e, &id, 1000 - n);
        ids.push(id);
    }
    // Written to while they ran (set once they all sleep, so no create above had to evict).
    for (n, id) in ids.iter().enumerate() {
        fake_alloc(&e, id, if n < 64 { 1 << 30 } else { 4 << 30 });
    }
    if let Some(r) = &r {
        fake_alloc(&e, r, 0);
    }
    (e, ids, r)
}

/// The evicted ones among `ids`: always a prefix (oldest first).
fn evicted_prefix(e: &Env, ids: &[String]) -> usize {
    let gone: Vec<bool> = ids
        .iter()
        .map(|id| e.mgr.db().get(id).unwrap().unwrap().state == "destroyed")
        .collect();
    let n = gone.iter().take_while(|g| **g).count();
    assert!(
        gone[n..].iter().all(|g| !g),
        "evictions are not the LRU prefix: {gone:?}"
    );
    n
}

/// Phase 5e P2-2: feasibility and the 64-victim batch cap are separate. A shortfall that all the stopped sandboxes
/// together cannot cover evicts none; one they can, but only with more than 64 small LRU-head victims, evicts a batch
/// of at most 64 (in well under 500 ms) and is refused; the retry continues past the head and is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_two_eviction_is_bounded_per_create_and_converges() {
    assert_eq!(crate::manager::MAX_EVICTIONS_PER_ADMISSION, 64);
    assert_eq!(crate::manager::MAX_EVICTIONS_PER_CREATE, 64);
    assert_eq!(crate::manager::EVICT_DEADLINE, Duration::from_millis(350));
    let (e, ids, _) = lru_head_env(false).await;
    // 72 GiB stopped + 64 GiB asked = 136 GiB. With the pool 16 GiB smaller tier 2 leaves 60 GiB: 76 GiB short, more
    // than all 72 GiB of candidates: nothing is evicted in vain.
    e.probe.total.store((4 << 40) - (16 << 30), Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(64))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(evicted_prefix(&e, &ids), 0);
    // ~65.6 GiB short, 72 GiB evictable: feasible, but the 64 small head victims free only 64 GiB. One bounded batch
    // goes, and the request is still refused (fast).
    e.probe.total.store(4 << 40, Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(64))).await;
    let took = t.elapsed();
    assert!(took < Duration::from_millis(500), "{took:?}");
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let n = evicted_prefix(&e, &ids);
    assert!((1..=64).contains(&n), "{n} evicted in {took:?}");
    // Retries converge past the head: admitted, and the newest full upper is kept.
    let mut tries = 0;
    loop {
        tries += 1;
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(64))).await;
        if s == StatusCode::CREATED {
            break;
        }
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert!(tries < 4, "never converged: {v}");
    }
    assert_eq!(evicted_prefix(&e, &ids), 65);
    assert_kept(&e, &ids[65]);
    for id in &ids[..65] {
        assert_evicted(&e, id).await;
    }
}

/// Phase 5e P2-2 for `resume` (which has no failover: the client retries it): the same bounded progress, never evicting the
/// resuming sandbox though it is the least recently used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tier_two_eviction_is_bounded_per_resume_and_converges() {
    let (e, ids, r) = lru_head_env(true).await;
    let r = r.unwrap();
    let resume = format!("/v1/sandboxes/{r}/resume");
    // Its empty 64 GiB upper asks 64 GiB: as for the create, infeasible with the smaller pool (0 evicted, and refused
    // by the step-4 pre-check, before any base hash)...
    e.probe.total.store((4 << 40) - (16 << 30), Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(evicted_prefix(&e, &ids), 0);
    assert_kept(&e, &r);
    // ...then feasible: a bounded batch, refused, and the retry is admitted.
    e.probe.total.store(4 << 40, Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    let took = t.elapsed();
    assert!(took < Duration::from_millis(500), "{took:?}");
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let n = evicted_prefix(&e, &ids);
    assert!((1..=64).contains(&n), "{n} evicted in {took:?}");
    assert_kept(&e, &r);
    let mut tries = 0;
    loop {
        tries += 1;
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        if s == StatusCode::ACCEPTED {
            break;
        }
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert!(tries < 4, "never converged: {v}");
    }
    wait_state(&e, &r, "running").await;
    assert_eq!(evicted_prefix(&e, &ids), 65);
    assert_kept(&e, &ids[65]);
}

/// Phase 5e P2-1: resume's step 4 never evicts. A tier-2 shortfall that eviction could cover passes on to the base
/// check; a base replaced while the hash cache was cold is then `409 snapshot_expired`, and no LRU victim was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_on_a_replaced_cold_base_evicts_nothing() {
    let e = tier_env(13.0);
    let (r, a, b) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    kill(&e, &r).await; // empty: its resume asks its whole 4 GiB
    kill_full(&e, &a).await; // full: 4 GiB evictable
    age(&e, &r, 200);
    age(&e, &a, 300);
    let x = create_running(&e).await;
    // b + x live (8) + a (4) + r (~0) = 12 of 13 GiB: r's 4 GiB is ~3 GiB short, a alone would cover it.
    let base = e.cfg.bases_dir.join("smoke-docker.erofs");
    std::fs::write(&base, b"erofs, rebuilt").unwrap();
    assert!(
        !e.mgr.base_sum_cached(&base),
        "cold: step 3 cannot see the replacement"
    );
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{r}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("replaced"),
        "{v}"
    );
    assert_kept(&e, &a);
    assert_kept(&e, &r);
    for id in [&b, &x] {
        assert_eq!(e.mgr.db().get(id).unwrap().unwrap().state, "running", "{id}");
    }
}

/// Phase 5e Minor 1: a dormant upper whose `lstat` fails is not guessed at 0: it counts its full cap in tier 2 and is
/// never evicted (its credit is unknown); once it can be measured again it is an ordinary LRU victim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unmeasured_dormant_upper_counts_its_cap_and_is_never_evicted() {
    let e = tier_env(13.0);
    let (a, b) = (create_running(&e).await, create_running(&e).await);
    kill(&e, &a).await;
    e.mgr.fake_unmeasured.lock().unwrap().insert(a.clone());
    assert!(!e.mgr.upper_allocations().unwrap().contains_key(&a));
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["stopped_allocated_bytes"].as_u64(),
            h["active_caps_bytes"].as_u64()
        ),
        (Some(4 << 30), Some(4 << 30)),
        "its cap, not 0: {h}"
    );
    let c = create_running(&e).await; // b + c + a's cap = 12 of 13 GiB
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("active budget"),
        "{v}"
    );
    assert_kept(&e, &a);
    // Measured again (full): evicted for the same create.
    e.mgr.fake_unmeasured.lock().unwrap().clear();
    fake_alloc(&e, &a, 4 << 30);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_evicted(&e, &a).await;
    for id in [&b, &c] {
        assert_eq!(e.mgr.db().get(id).unwrap().unwrap().state, "running", "{id}");
    }
}

/// Two creates racing for the same least recently used victims: each evicts its own, both succeed, none is evicted
/// twice or in excess.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creates_share_the_lru_victims_safely() {
    let e = tier_two_env();
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    for id in [&a, &b, &c] {
        kill_full(&e, id).await;
    }
    age(&e, &a, 300);
    age(&e, &b, 200);
    age(&e, &c, 100);
    // Two tasks on the 4-worker runtime, so the creates really run at the same time (#255 m2).
    let spawn_create = |app: axum::Router| {
        tokio::spawn(async move { call(&app, "POST", "/v1/sandboxes", Some(sized(4))).await })
    };
    let (t1, t2) = (spawn_create(e.app.clone()), spawn_create(e.app.clone()));
    let ((s1, v1), (s2, v2)) = (t1.await.unwrap(), t2.await.unwrap());
    assert_eq!((s1, s2), (StatusCode::CREATED, StatusCode::CREATED), "{v1} {v2}");
    assert_evicted(&e, &a).await;
    assert_evicted(&e, &b).await;
    assert_kept(&e, &c);
    // Tier 2 holds exactly c and the two new uppers (12 GiB of 13).
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert!(h["active_committed_bytes"].as_u64().is_some(), "{h}");
    assert_eq!(e.mgr.db().oldest_stopped(10).unwrap().len(), 1);
}

// ---- Phase 5e: resume burst reserve, dormant-upper accounting, resume-side tier-2 eviction ----

/// A 2-create / 3-resume host: `create_running`'s 2 vCPU / 1024 MiB sandboxes, a one-VM reserve.
fn reserve_env() -> Env {
    env_with(|c| {
        c.max_vms = 2;
        c.vcpu_budget = 4;
        c.ram_budget_mib = 2048;
        c.resume_reserve_vms = 1;
        c.resume_reserve_vcpu = 2;
        c.resume_reserve_ram_mib = 1024;
        c.oci_cache_reserve_gib = 0;
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_stops_at_max_vms_while_resume_uses_the_reserve() {
    let e = reserve_env();
    let (a, x) = (create_running(&e).await, create_running(&e).await);
    kill(&e, &a).await;
    kill(&e, &x).await;
    let (b, c) = (create_running(&e).await, create_running(&e).await);
    // 2/2: a create is refused at once (the client fails over), `ok` and `max_vms` keep the create ceiling.
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(v["error"]["message"].as_str().unwrap().contains("(2/2)"), "{v}");
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (h["ok"].as_bool(), h["max_vms"].as_u64()),
        (Some(false), Some(2)),
        "{h}"
    );
    assert_eq!(
        (
            h["resume_reserve_vms"].as_u64(),
            h["resume_max_vms"].as_u64(),
            h["resume_vcpu_budget"].as_u64(),
            h["resume_ram_budget_mib"].as_u64()
        ),
        (Some(1), Some(3), Some(6), Some(3072)),
        "{h}"
    );
    // The reserve never bypasses the live memory guard: one MiB short above the reserve, refused, nothing changed.
    e.probe.mem.store(12_288 + 1024 + 64 - 1, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("host memory pressure"),
        "{v}"
    );
    assert_kept(&e, &a);
    e.probe.mem.store(90_000, Ordering::SeqCst);
    // ...nor the pool floor...
    e.probe.disk.store(900, Ordering::SeqCst);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("disk floor"),
        "{v}"
    );
    assert_kept(&e, &a);
    e.probe.disk.store(5000, Ordering::SeqCst);
    // ...nor the operator pause sentinel.
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("provider_paused")),
        "{v}"
    );
    assert_kept(&e, &a);
    std::fs::remove_file(&e.cfg.pause_file).unwrap();
    // #431 PE-1: a failed row is 409 snapshot_expired, reserve or not.
    e.mgr.db().set_state(&x, "failed").unwrap();
    e.mgr.db().set_error(&x, "VM exited during boot").unwrap();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{x}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    // The resume takes the reserved slot: 3/3.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["active_vms"].as_u64(),
            h["vcpu_allocated"].as_u64(),
            h["ok"].as_bool()
        ),
        (Some(3), Some(6), Some(false)),
        "{h}"
    );
    // The reserve used up: the next resume is refused on the VM count (3/3), creates still on 2.
    e.mgr.db().set_state(&x, "stopped").unwrap();
    let d = x;
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{d}/resume"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("(3/3)"), "{v}");
    assert_eq!(e.mgr.db().get(&d).unwrap().unwrap().state, "stopped");
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(sized(4))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("(3/2)"), "{v}");
    for id in [&b, &c, &a] {
        assert_eq!(e.mgr.db().get(id).unwrap().unwrap().state, "running", "{id}");
    }
}

/// A 100 GiB pool, all free, no OCI reserve, tier 2 at `pct` % of it.
fn tier_env(pct: f64) -> Env {
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = pct;
    });
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    e
}

/// Phase 5e: a resume refused on tier 2 evicts the least recently used `stopped` sandboxes as a create does, only as
/// many as its shortfall needs by what each allocates, and never itself, even when it is the oldest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_evicts_older_stopped_sandboxes_but_never_itself() {
    // 21 GiB tier 2.
    let e = tier_env(21.0);
    let (r, a, b) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    for id in [&r, &a, &b] {
        kill(&e, id).await;
    }
    age(&e, &r, 300); // the oldest of all
    age(&e, &a, 200);
    age(&e, &b, 100);
    for _ in 0..3 {
        create_running(&e).await;
    }
    // Written to while they ran: a and b full, r 1 GiB.
    fake_alloc(&e, &r, 1 << 30);
    fake_alloc(&e, &a, 4 << 30);
    fake_alloc(&e, &b, 4 << 30);
    // 3 x 4 GiB live + 4 + 4 + 1 GiB dormant = 21 GiB (+ the test bases): resuming r adds its 3 GiB, ~3 GiB short.
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["active_caps_bytes"].as_u64(),
            h["stopped_allocated_bytes"].as_u64(),
            h["stopped_vms"].as_u64()
        ),
        (Some(12 << 30), Some(9 << 30), Some(3)),
        "{h}"
    );
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{r}/resume"), None).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &r, "running").await;
    // r was the least recently used, but a resume never evicts itself: a goes, b stays.
    assert_evicted(&e, &a).await;
    assert_kept(&e, &b);
    // Byte-conserving: r's 1 GiB dormant + 3 GiB delta is exactly its 4 GiB live cap now.
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["active_caps_bytes"].as_u64(),
            h["stopped_allocated_bytes"].as_u64()
        ),
        (Some(16 << 30), Some(4 << 30)),
        "{h}"
    );

    // The resuming sandbox is the only `stopped` one: nothing else to evict, 503 at once, it is left as it was.
    let e = tier_env(13.0);
    let (x, y, z) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    kill(&e, &z).await; // empty: counts ~0 dormant, 4 GiB to resume
    let w = create_running(&e).await;
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{z}/resume"), None).await;
    assert!(t.elapsed() < Duration::from_millis(500), "{:?}", t.elapsed());
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("active budget"),
        "{v}"
    );
    assert_kept(&e, &z);
    for id in [&x, &y, &w] {
        assert_eq!(e.mgr.db().get(id).unwrap().unwrap().state, "running", "{id}");
    }
}

/// Phase 5e: a create and a resume racing for the same least recently used victims: each evicts its own, both are
/// admitted, nothing is evicted twice or in excess, and the create never takes the resuming sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_concurrent_create_and_resume_share_the_lru_victims_safely() {
    // 17 GiB tier 2.
    let e = tier_env(17.0);
    let ids: Vec<String> = {
        let mut v = vec![];
        for _ in 0..4 {
            v.push(create_running(&e).await);
        }
        v
    };
    let (r, a, b, c) = (&ids[0], &ids[1], &ids[2], &ids[3]);
    kill(&e, r).await;
    fake_alloc(&e, r, 0); // empty: frees nothing, so a create never plans it
    for id in [a, b, c] {
        kill_full(&e, id).await;
    }
    age(&e, r, 500);
    age(&e, a, 400);
    age(&e, b, 300);
    age(&e, c, 200);
    let _x = create_running(&e).await;
    // 4 GiB live + 12 GiB dormant = 16 of 17: the create (4) and the resume (4) are 7 GiB short together.
    let app = e.app.clone();
    let tc = tokio::spawn(async move { call(&app, "POST", "/v1/sandboxes", Some(sized(4))).await });
    let app = e.app.clone();
    let path = format!("/v1/sandboxes/{r}/resume");
    let tr = tokio::spawn(async move { call(&app, "POST", &path, None).await });
    let ((sc, vc), (sr, vr)) = (tc.await.unwrap(), tr.await.unwrap());
    assert_eq!((sc, sr), (StatusCode::CREATED, StatusCode::ACCEPTED), "{vc} {vr}");
    wait_state(&e, r, "running").await;
    assert_evicted(&e, a).await;
    assert_evicted(&e, b).await;
    assert_kept(&e, c);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["active_caps_bytes"].as_u64(),
            h["stopped_allocated_bytes"].as_u64()
        ),
        (Some(12 << 30), Some(4 << 30)),
        "{h}"
    );
}

#[test]
fn disk_accounting_splits_live_caps_from_dormant_allocations() {
    use crate::manager::{disk_accounting, DiskAccounting, DiskHolder, UpperKind};
    let g = 1u64 << 30;
    let h = |id: &str, disk_gib: u32, kind: UpperKind| DiskHolder {
        id: id.into(),
        disk_gib,
        kind,
        upper_alloc_bytes: None,
    };
    let holders = [
        h("live", 16, UpperKind::Live),
        h("live_unmeasured", 16, UpperKind::Live),
        h("stopped", 16, UpperKind::Stopped),
        h("stopped_unmeasured", 8, UpperKind::Stopped),
        h("failed", 16, UpperKind::FailedKept),
    ];
    let allocated: std::collections::HashMap<String, u64> = [
        ("live".to_string(), 5 * g),
        ("stopped".to_string(), 3 * g),
        ("failed".to_string(), 2 * g),
    ]
    .into();
    let a = disk_accounting(&holders, &allocated);
    assert_eq!(
        a,
        DiskAccounting {
            // Live: their caps; they may still grow by cap - allocated (the unmeasured one by its whole cap).
            active_caps_bytes: 32 * g,
            committed_bytes: 11 * g + 16 * g,
            // Dormant: what they allocate (an unmeasured one at its cap), committing nothing.
            stopped_allocated_bytes: 3 * g + 8 * g + 2 * g,
            stopped_vms: 2,
        }
    );
    assert_eq!(a.uppers_bytes(), 45 * g);
    // stopped -> starting conserves tier 2: the dormant allocation plus the resume's delta is the live cap.
    let delta = crate::admission::Resources::for_resume(2, 2048, 16, 3 * g).disk_bytes;
    let mut after = holders.clone();
    after[2].kind = UpperKind::Live;
    let b = disk_accounting(&after, &allocated);
    assert_eq!(b.uppers_bytes(), a.uppers_bytes() + delta);
    assert_eq!(b.committed_bytes, a.committed_bytes + delta);
    assert_eq!(disk_accounting(&[], &allocated), DiskAccounting::default());
}

// ---- Phase 5d (#255 P2-A): a VMM that goes down with the unit is never kept as `stopped` ----

/// The VMM exit is handled asynchronously: give it time, then the row must still be what it was.
async fn still_state(e: &Env, id: &str, want: &str) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = e.mgr.db().get(id).unwrap().unwrap();
    assert_eq!(r.state, want, "{id}: {:?}", r.error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vmm_killed_by_sigterm_is_left_for_the_reconcile_to_destroy() {
    let e = env();
    let term = create_running(&e).await;
    let oom = create_running(&e).await;
    scribble(&e, &term, &[(4096, b"mid-write".to_vec())]);
    // Control: a VMM SIGKILLed by the OOM killer stops its sandbox (upper kept, resumable), as before.
    e.backend.die_of(&oom, libc::SIGKILL);
    wait_state(&e, &oom, "stopped").await;
    // systemd stopping the unit: the VMM's SIGTERM is reaped a moment before the daemon handles its own.
    e.backend.die_of(&term, libc::SIGTERM);
    tokio::time::sleep(Duration::from_millis(200)).await;
    e.mgr.begin_shutdown();
    still_state(&e, &term, "running").await;
    assert!(
        upper_of(&e, &term).is_file(),
        "nothing reclaimed or removed before the reconcile"
    );
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!((rep.rows, rep.preserved_stopped), (1, 1), "{rep:?}");
    let t = mgr.db().get(&term).unwrap().unwrap();
    assert_eq!((t.state.as_str(), t.expired_at), ("destroyed", None));
    assert!(
        !e.cfg.vms_dir.join(&term).exists(),
        "its upper cut mid-write is gone"
    );
    assert_eq!(mgr.db().get(&oom).unwrap().unwrap().state, "stopped");
    assert!(upper_of(&e, &oom).is_file());
}

/// #271 m-A: a SIGTERM from someone else (an operator's `kill <fc-pid>`), with no unit stop following, ends the
/// sandbox `failed` (leases, TAP and run dir released; never resumed), not stranded `running` without a VMM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sigterm_outside_a_unit_stop_fails_the_sandbox() {
    let e = env();
    let id = create_running(&e).await;
    let t = Instant::now();
    e.backend.die_of(&id, libc::SIGTERM);
    let v = wait_state(&e, &id, "failed").await;
    assert!(
        t.elapsed() >= crate::manager::UNIT_STOP_GRACE,
        "it waited for a unit stop first: {:?}",
        t.elapsed()
    );
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("SIGTERM outside a unit stop"),
        "{v}"
    );
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    assert_eq!((r.ip, r.cid, r.tap), (None, None, None), "no leases kept");
    assert!(!e.cfg.run_dir.join(&id).exists());
    // #431 PE-1: failed is terminal, so `snapshot_expired` (the client expires it at once instead of retrying for 24 h).
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("SIGTERM outside a unit stop"),
        "{v}"
    );
    // Not shutting down: a stop answers as usual (failed is final), never 503.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("failed")), "{v}");
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!(rep.rows, 1, "{rep:?}");
    assert_eq!(mgr.db().get(&id).unwrap().unwrap().state, "destroyed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vmms_that_exit_while_the_daemon_shuts_down_stay_live_until_the_reconcile() {
    let e = env();
    let a = create_running(&e).await;
    let b = create_running(&e).await;
    let c = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{c}/kill"), None).await; // stopped before the shutdown
    e.mgr.begin_shutdown();
    assert!(e.mgr.shutting_down());
    // Whatever kills the VMMs now (SIGKILL after TimeoutStopSec, or a plain exit), their rows stay live.
    e.backend.die_of(&a, libc::SIGKILL);
    e.backend.die_of(&b, 0);
    still_state(&e, &a, "running").await;
    still_state(&e, &b, "running").await;
    // No stop either while the unit goes down (its VMM is being killed without a guest shutdown).
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/stop"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(e.mgr.db().get(&a).unwrap().unwrap().state, "running");
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!((rep.rows, rep.preserved_stopped), (2, 1), "{rep:?}");
    for id in [&a, &b] {
        assert_eq!(mgr.db().get(id).unwrap().unwrap().state, "destroyed", "{id}");
        assert!(!e.cfg.vms_dir.join(id).exists(), "{id}");
    }
    assert_eq!(
        mgr.db().get(&c).unwrap().unwrap().state,
        "stopped",
        "a clean stop survives"
    );
}

/// `wait_state` with a longer deadline (a graceful stop of a mock VM waits 10 s for a VMM that never exits).
async fn wait_state_for(e: &Env, id: &str, want: &str, max: Duration) -> Value {
    let t = Instant::now();
    loop {
        let (_, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
        if v["state"] == want {
            return v;
        }
        assert!(t.elapsed() < max, "never {want}: {v}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #77 #5: a resume that cannot be admitted is refused before its base is hashed (a cold cache after a base
/// reinstall would make the refusal wait for a full EROFS hash).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_is_refused_for_capacity_before_its_base_is_hashed() {
    let e = env_with(|c| {
        c.max_vms = 1;
        c.oci_cache_reserve_gib = 0;
    });
    let a = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{a}/kill"), None).await;
    let b = create_running(&e).await;
    let base = e.cfg.bases_dir.join("smoke-docker.erofs");
    assert!(e.mgr.base_sum_cached(&base));
    // Same bytes, new mtime: the cached SHA-256 no longer describes the file.
    std::fs::File::options()
        .write(true)
        .open(&base)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
        .unwrap();
    assert!(!e.mgr.base_sum_cached(&base));
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(!e.mgr.base_sum_cached(&base), "refused without hashing the base");
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{b}"), None).await;
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
    assert!(e.mgr.base_sum_cached(&base), "an admitted resume checks its base");
}

/// #431 m-1: a sandbox whose base is gone, unhashed or (by a hash already cached) replaced is `409 snapshot_expired`
/// even on a saturated host, never `503`: the client retries a `503` wake forever, and the dead upper keeps holding disk. A
/// base whose cached hash no longer describes the file still waits for admission before it is hashed (#77 #5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_base_is_snapshot_expired_before_admission() {
    let e = env_with(|c| {
        c.max_vms = 1;
        c.oci_cache_reserve_gib = 0;
    });
    let r = |id: &str| format!("/v1/sandboxes/{id}/resume");
    let er = &e;
    let stopped = || async move {
        let id = create_running(er).await;
        call(&er.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
        id
    };
    let replaced = stopped().await;
    let removed = stopped().await;
    let unhashed = stopped().await;
    e.mgr.db().set_base_sha256(&unhashed, "").unwrap();
    // The base is rebuilt. A sandbox booted on the new one (stopped), then another saturates the host; their boots
    // hashed the new base, so its SHA-256 is cached.
    let base = e.cfg.bases_dir.join("smoke-docker.erofs");
    std::fs::write(&base, b"erofs v2, rebuilt").unwrap();
    assert!(!e.mgr.base_sum_cached(&base));
    let current = stopped().await;
    // #431 PE-1: a failed row (terminal) is 409 snapshot_expired on a full host too, never 503.
    let dead = stopped().await;
    e.mgr.db().set_state(&dead, "failed").unwrap();
    e.mgr.db().set_error(&dead, "VM exited during boot").unwrap();
    let busy = create_running(&e).await;
    assert!(e.mgr.base_sum_cached(&base));
    let expired = |v: &Value, what: &str| {
        assert_eq!(v["error"]["code"].as_str(), Some("snapshot_expired"), "{v}");
        assert!(v["error"]["message"].as_str().unwrap().contains(what), "{v}");
    };
    // (c) Replaced, by the cached hash: 409, though the host is full.
    let (s, v) = call(&e.app, "POST", &r(&replaced), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    expired(&v, "replaced");
    let (s, v) = call(&e.app, "POST", &r(&dead), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    expired(&v, "VM exited during boot");
    assert_eq!(e.mgr.db().get(&dead).unwrap().unwrap().state, "failed");
    // (b) Booted before its base's SHA-256 was recorded: 409.
    let (s, v) = call(&e.app, "POST", &r(&unhashed), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    expired(&v, "SHA-256 was recorded");
    // A sandbox on the current base is still refused for capacity (it can resume later).
    let (s, v) = call(&e.app, "POST", &r(&current), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    // Uncached (same bytes, new mtime): admission first, so 503, and the base is not hashed (#77 #5).
    std::fs::File::options()
        .write(true)
        .open(&base)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
        .unwrap();
    assert!(!e.mgr.base_sum_cached(&base));
    let (s, v) = call(&e.app, "POST", &r(&replaced), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("capacity_exhausted")),
        "{v}"
    );
    assert!(!e.mgr.base_sum_cached(&base), "refused without hashing the base");
    // (a) Removed: 409, though the host is full.
    std::fs::remove_file(&base).unwrap();
    let (s, v) = call(&e.app, "POST", &r(&removed), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    expired(&v, "was removed");
    for id in [&replaced, &removed, &unhashed, &current] {
        assert_eq!(
            e.mgr.db().get(id).unwrap().unwrap().state,
            "stopped",
            "a refused resume changes nothing"
        );
    }
    assert_eq!(e.mgr.db().get(&busy).unwrap().unwrap().state, "running");
}

/// #77 #7: a failed resume keeps its upper (it may still be inspected) and that upper counts against the active disk
/// tier until the row is reaped or destroyed. Phase 5e: dormant, at what it allocates (its blocks are out of `statvfs`;
/// it commits nothing more).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_resume_upper_counts_against_the_disk_budget_until_reaped() {
    // 100 GiB pool, 50% free, 10% floor: 40 GiB of headroom, one 32 GiB upper fits, two do not.
    let e = env_with(|c| c.oci_cache_reserve_gib = 0);
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    let bases = crate::storage::bases_bytes(&e.cfg);
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 32});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &id, "running").await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    *e.backend.fail_launch.lock().unwrap() = true;
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_state(&e, &id, "failed").await;
    *e.backend.fail_launch.lock().unwrap() = false;
    assert!(upper_of(&e, &id).is_file(), "a failed resume keeps its upper");
    // It had written 30 GiB: those blocks left the pool's free space (50 % -> 20 %).
    fake_alloc(&e, &id, 30 << 30);
    e.probe.disk.store(2000, Ordering::SeqCst);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        h["active_committed_bytes"].as_u64().unwrap(),
        (30 << 30) + bases,
        "{h}"
    );
    assert_eq!(h["stopped_allocated_bytes"].as_u64().unwrap(), 30 << 30, "{h}");
    assert_eq!(
        (h["active_caps_bytes"].as_u64(), h["stopped_vms"].as_u64()),
        (Some(0), Some(0)),
        "{h}"
    );
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "the failed upper still counts: {v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disk commitments"),
        "{v}"
    );
    // Reaped: its upper is gone and no longer counts.
    e.mgr
        .db()
        .set_updated_at(&id, crate::db::now() - 100_000)
        .unwrap();
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "destroyed");
    e.probe.disk.store(5000, Ordering::SeqCst);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["stopped_allocated_bytes"].as_u64(), Some(0), "{h}");
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

/// #77 #6: TTL stops run concurrently, off the watchdog tick, at most one per sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ttl_stops_run_concurrently_off_the_watchdog_tick() {
    let e = env();
    let mut ids = vec![];
    for _ in 0..3 {
        let (s, v) = call(
            &e.app,
            "POST",
            "/v1/sandboxes",
            Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "ttl_s": 60})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        wait_state(&e, &id, "running").await;
        e.mgr.db().set_started_at(&id, crate::db::now() - 61).unwrap();
        ids.push(id);
    }
    // A graceful stop of a mock VM takes ~10 s (its VMM never exits by itself): three in a row would take 30 s.
    let t = Instant::now();
    e.mgr.watchdog_tick().await;
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "the tick waited for its stops: {:?}",
        t.elapsed()
    );
    assert_eq!(e.mgr.ttl_stops_in_flight(), 3);
    e.mgr.watchdog_tick().await;
    assert_eq!(
        e.mgr.ttl_stops_in_flight(),
        3,
        "no second stop for a sandbox already stopping"
    );
    for id in &ids {
        wait_state_for(&e, id, "stopped", Duration::from_secs(20)).await;
    }
    assert!(
        t.elapsed() < Duration::from_secs(20),
        "stops ran one after another: {:?}",
        t.elapsed()
    );
    let t2 = Instant::now();
    while e.mgr.ttl_stops_in_flight() > 0 {
        assert!(t2.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #77 #15: `warm_only` (the plugin's `create --from`) resolves warm bases only: an EROFS base of that name is never
/// booted instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warm_only_never_boots_an_erofs_base() {
    let e = env();
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "warm_only": true})),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unknown_image")),
        "{v}"
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("warm base"),
        "{v}"
    );
    assert!(e.backend.launched.lock().unwrap().is_empty(), "nothing booted");
    let id = create_running(&e).await;
    assert_eq!(save(&e, "wb-only", &id).await.0, StatusCode::CREATED);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "wb-only", "thread": "t", "vcpu": 1, "mem_mib": 512, "warm_only": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let g = wait_state(&e, v["id"].as_str().unwrap(), "running").await;
    assert_eq!(g["image"], "wb-only");
    // Without it an EROFS name still boots that base.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "warm_only": false})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

// ---- pause sentinel, ttl_s, inbound / isolated validation ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pause_sentinel_refuses_create_and_resume_only() {
    let e = env();
    let running = create_running(&e).await;
    let stopped = create_running(&e).await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{stopped}/kill"), None).await;
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4});
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body.clone())).await;
    let took = t.elapsed();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("provider_paused")),
        "{v}"
    );
    assert_eq!(v["error"]["message"], "home-sandboxd is paused by operator");
    assert!(took < Duration::from_millis(50), "{took:?}");
    let t = Instant::now();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{stopped}/resume"), None).await;
    assert!(t.elapsed() < Duration::from_millis(50));
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("provider_paused")),
        "{v}"
    );
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (h["paused"].as_bool(), h["ok"].as_bool()),
        (Some(true), Some(false)),
        "{h}"
    );
    // Graceful drain: everything else keeps working.
    let (_, out) = exec_lines(&e, &running, json!({"cmd": ["sh", "-c", "echo draining"]})).await;
    assert_eq!(String::from_utf8_lossy(&out).trim(), "draining");
    for (m, u) in [
        ("GET", "/v1/sandboxes".to_string()),
        ("GET", "/v1/sandboxes/count".into()),
        ("GET", format!("/v1/sandboxes/{running}")),
        ("GET", "/v1/warm-bases".into()),
        ("POST", format!("/v1/sandboxes/{running}/kill")),
        ("DELETE", format!("/v1/sandboxes/{stopped}")),
    ] {
        let (s, v) = call(&e.app, m, &u, None).await;
        assert_eq!(s, StatusCode::OK, "{m} {u}: {v}");
    }
    std::fs::remove_file(&e.cfg.pause_file).unwrap();
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["paused"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ttl_s_and_inbound_are_validated_and_ttl_stops_the_sandbox() {
    let e = env();
    for (k, v) in [
        ("ttl_s", json!(59)),
        ("ttl_s", json!(86_401)),
        ("ttl_s", json!(-1)),
        ("inbound", json!("public")),
        ("inbound", json!("HOME-ONLY")),
        ("isolated", json!("yes")),
    ] {
        let mut body =
            json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4});
        body[k] = v.clone();
        let (s, r) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{k}={v}: {r}");
        if k != "isolated" && !(k == "ttl_s" && v == json!(-1)) {
            assert_eq!(r["error"]["code"], "invalid_input", "{k}={v}: {r}");
        }
    }
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(
            json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4,
            "ttl_s": 60, "inbound": "closed"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    let g = wait_state(&e, &id, "running").await;
    assert_eq!(
        (g["ttl_s"].as_i64(), g["inbound"].as_str()),
        (Some(60), Some("closed"))
    );
    e.mgr.watchdog_tick().await;
    assert_eq!(
        e.mgr.db().get(&id).unwrap().unwrap().state,
        "running",
        "not due yet"
    );
    e.mgr.db().set_started_at(&id, crate::db::now() - 61).unwrap();
    e.mgr.watchdog_tick().await;
    wait_state_for(&e, &id, "stopped", Duration::from_secs(20)).await;
    // Resumed, it gets a fresh active lifetime.
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_state(&e, &id, "running").await;
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.db().get(&id).unwrap().unwrap().state, "running");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_from_a_warm_base_removes_its_credential_files_first() {
    let guest = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let groot = guest.path().to_path_buf();
    let e = env_with(move |c| c.isolate_root = groot);
    let id = create_running(&e).await;
    scribble(&e, &id, &[(1 << 20, b"base".to_vec())]);
    let (s, v) = save(&e, "iso-base", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let hygiene_tmp = e._dir.path().join("workspace/tmp");
    // Every store of ISOLATE_HOME_PATHS, under /root and every /home/* (a file below each, or the file itself).
    let mut creds: Vec<String> = vec![];
    for home in ["root", "home/alice", "home/bob"] {
        for p in crate::manager::ISOLATE_HOME_PATHS {
            let dir = [
                ".aws",
                ".ssh",
                ".config/gh",
                ".config/gcloud",
                ".config/op",
                ".azure",
                ".gnupg",
                ".claude",
                ".codex",
                ".pi",
                ".gemini",
            ]
            .contains(p);
            creds.push(if dir {
                format!("{home}/{p}/secret")
            } else {
                format!("{home}/{p}")
            });
        }
        // A client's own state dir, scrubbed by allowlist through the create's `isolate_scrub_extra: [".tool"]` +
        // `isolate_preserve: [".tool/bin"]`: everything in `.tool` but `.tool/bin` (grants, secrets, logs, dotfiles).
        for p in [
            "node/homes/claude/creds",
            "sandbox-secret",
            "seed",
            "server.log",
            ".secret",
        ] {
            creds.push(format!("{home}/.tool/{p}"));
        }
    }
    let lower_env = guest.path().join("mnt/lower/etc/environment");
    let plant = || {
        for c in &creds {
            let p = guest.path().join(c);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"secret").unwrap();
        }
        std::fs::create_dir_all(guest.path().join("root/.docker")).unwrap();
        std::fs::write(guest.path().join("root/keep.txt"), b"work").unwrap();
        // The binary the client staged for its warm base, which its preserve keeps.
        std::fs::create_dir_all(guest.path().join("root/.tool/bin")).unwrap();
        std::fs::write(guest.path().join("root/.tool/bin/tool"), b"staged tool").unwrap();
        std::fs::write(guest.path().join("root/.docker/daemon.json"), b"{}").unwrap();
        std::fs::create_dir_all(guest.path().join("etc")).unwrap();
        std::fs::write(guest.path().join("etc/environment"), b"ACCOUNT_TOKEN=leaked\n").unwrap();
        // Non-credential state the scrub must leave alone (#80 Minor #1: trim only, no Phase 3 hygiene): the guest's
        // /tmp, and the mock agent's own hygiene root, which a `PrepareSnapshot` would empty.
        for t in [guest.path().join("tmp"), hygiene_tmp.clone()] {
            std::fs::create_dir_all(&t).unwrap();
            std::fs::write(t.join("p4-keep-marker"), b"keep").unwrap();
        }
        // A home that is a symlink out of the guest root is never followed.
        std::fs::create_dir_all(outside.path().join(".ssh")).unwrap();
        std::fs::write(outside.path().join(".ssh/id_rsa"), b"not the guest's").unwrap();
        let link = guest.path().join("home/link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    };
    let create = |isolated: bool| {
        let app = e.app.clone();
        async move {
            let (s, v) = call(
                &app,
                "POST",
                "/v1/sandboxes",
                Some(if isolated {
                    json!({"image": "iso-base", "thread": "t", "vcpu": 1, "mem_mib": 512, "isolated": true,
                           "isolate_scrub_extra": [".tool"], "isolate_preserve": [".tool/bin"]})
                } else {
                    json!({"image": "iso-base", "thread": "t", "vcpu": 1, "mem_mib": 512, "isolated": false})
                }),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["id"].as_str().unwrap().to_string()
        }
    };
    // Not isolated: the base's files stay.
    plant();
    let plain = create(false).await;
    wait_state(&e, &plain, "running").await;
    assert!(creds.iter().all(|c| guest.path().join(c).exists()));
    // Isolated: gone before the sandbox is running; /etc/environment is the base image's own; everything else stays.
    std::fs::create_dir_all(lower_env.parent().unwrap()).unwrap();
    std::fs::write(&lower_env, b"LANG=C.UTF-8\n").unwrap();
    let g = wait_state(&e, &create(true).await, "running").await;
    assert_eq!(g["isolated"], true);
    for c in &creds {
        assert!(!guest.path().join(c).exists(), "{c} survived isolation");
    }
    assert_eq!(
        std::fs::read(guest.path().join("etc/environment")).unwrap(),
        b"LANG=C.UTF-8\n"
    );
    assert!(guest.path().join("root/keep.txt").exists());
    assert!(guest.path().join("root/.docker/daemon.json").exists());
    // The preserved staged binary survives; it is all that is left of /root/.tool. A `.tool` with no `bin` goes.
    assert_eq!(
        std::fs::read(guest.path().join("root/.tool/bin/tool")).unwrap(),
        b"staged tool",
        "isolated wiped the preserved ~/.tool/bin/tool"
    );
    let left: Vec<_> = std::fs::read_dir(guest.path().join("root/.tool"))
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, ["bin"], "/root/.tool kept more than bin");
    assert!(!guest.path().join("home/alice/.tool").exists());
    assert!(
        outside.path().join(".ssh/id_rsa").exists(),
        "a symlinked home was followed"
    );
    assert!(
        guest.path().join("tmp/p4-keep-marker").exists(),
        "the scrub touched /tmp"
    );
    assert!(
        hygiene_tmp.join("p4-keep-marker").exists(),
        "Phase 3 snapshot hygiene ran on an isolated create"
    );
    // No /etc/environment in the base image: none at all.
    std::fs::remove_file(&lower_env).unwrap();
    plant();
    wait_state(&e, &create(true).await, "running").await;
    assert!(!guest.path().join("etc/environment").exists());
    assert!(!guest.path().join("root/.kube/config").exists());
}

#[test]
fn isolate_home_paths_cover_the_baked_harnesses() {
    // #97 P2 #1: the sign-in stores of claude, codex, pi and gemini, on top of Phase 4's 26 and v1.1's 6 (git, op,
    // RubyGems, Bundler, Composer). A client's own state dir scrubbed by allowlist is no entry here, nor hardcoded in
    // ISOLATE_SCRIPT: it comes per create (`isolate_scrub_extra` / `isolate_preserve`).
    let p = crate::manager::ISOLATE_HOME_PATHS;
    assert_eq!(p.len(), 37, "{p:?}");
    for want in [".claude", ".claude.json", ".codex", ".pi", ".gemini"] {
        assert!(p.contains(&want), "{want} missing from ISOLATE_HOME_PATHS");
    }
    let s = crate::manager::ISOLATE_SCRIPT;
    assert!(
        !s.contains("$h/."),
        "ISOLATE_SCRIPT hardcodes a home-relative path"
    );
    let mut seen = std::collections::HashSet::new();
    for e in p {
        assert!(seen.insert(e), "{e} listed twice");
        assert!(
            crate::storage::valid_isolate_rel_path(e),
            "{e} is not a home-relative path"
        );
    }
}

#[test]
fn isolate_script_trims_only_in_a_vm_and_fails_closed() {
    let s = crate::manager::ISOLATE_SCRIPT;
    // The trim is the last step, only after everything before it succeeded, only in a VM (`<root>` is `/`), and a
    // failed sync or fstrim fails the pass.
    let trim = "if [ \"$rc\" = 0 ] && [ -z \"$r\" ]; then\n  sync && fstrim /mnt/rw && sync || rc=1\nfi\nexit \"$rc\"\n";
    assert!(s.ends_with(trim), "{s}");
    assert_eq!(s.matches("fstrim").count(), 1);
    // Trim only: none of the snapshot hygiene's work.
    for never in ["/tmp", "/var/tmp", "/var/log", "docker", "prune", "journal"] {
        assert!(!s.contains(never), "ISOLATE_SCRIPT mentions {never}");
    }
    let st = std::process::Command::new("sh")
        .args(["-n", "-c", s])
        .status()
        .unwrap();
    assert!(st.success(), "ISOLATE_SCRIPT does not parse");
}

/// Phase 5 P1, generic since OSS Phase 2: `isolate_scrub_extra: [".tool"]` + `isolate_preserve: [".tool/bin"]` keeps a
/// staged `~/.tool/bin` (a real directory only) and scrubs everything else in `~/.tool`, never following a link. Runs
/// the real script with `sh` against a temp root (`<root>` is not `/`: no mount, no trim), as the guest does.
#[test]
fn isolate_script_keeps_only_a_real_preserved_dir() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let r = root.path();
    let w = |p: &str, b: &[u8]| {
        let p = r.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    };
    // /root: a real bin beside every kind of client state, dotfiles and odd names included.
    w("root/.tool/bin/tool", b"tool 1.2.3");
    w("root/.tool/bin/.keep", b"k");
    for p in [
        "sandbox-secret",
        "node/homes/claude/creds",
        "node/node.lock",
        "seed",
        "server.log",
        ".secret",
        "..dots",
        ".b",
        "-rf",
        "a b",
        "bin.old/tool",
        "future-unknown-file",
    ] {
        w(&format!("root/.tool/{p}"), b"secret");
    }
    // Targets outside the guest a link points at: never followed, never touched.
    let o = outside.path();
    for d in ["tooldir/bin", "bindir"] {
        std::fs::create_dir_all(o.join(d)).unwrap();
    }
    std::fs::write(o.join("tooldir/bin/tool"), b"not the guest's").unwrap();
    std::fs::write(o.join("tooldir/sandbox-secret"), b"not the guest's").unwrap();
    std::fs::write(o.join("bindir/tool"), b"not the guest's").unwrap();
    // alice: `.tool` itself a symlink. bob: `.tool/bin` a symlink. carol: `.tool/bin` a file. dave: `.tool` a file.
    // erin: `.tool/bin` a dangling symlink. frank: `.tool` with no bin. gina: an empty `.tool/bin` (kept).
    std::fs::create_dir_all(r.join("home/alice")).unwrap();
    symlink(o.join("tooldir"), r.join("home/alice/.tool")).unwrap();
    w("home/bob/.tool/seed", b"secret");
    symlink(o.join("bindir"), r.join("home/bob/.tool/bin")).unwrap();
    w("home/carol/.tool/bin", b"not a dir");
    w("home/carol/.tool/sandbox-secret", b"secret");
    w("home/dave/.tool", b"not a dir");
    w("home/erin/.tool/sandbox-secret", b"secret");
    symlink(r.join("nowhere"), r.join("home/erin/.tool/bin")).unwrap();
    w("home/frank/.tool/node/homes/codex/auth.json", b"secret");
    std::fs::create_dir_all(r.join("home/gina/.tool/bin")).unwrap();
    w("home/gina/.tool/.secret", b"secret");

    let run = || {
        let argv = crate::manager::isolate_argv(
            &r.to_string_lossy(),
            &[".tool".to_string()],
            &[".tool/bin".to_string()],
            &Default::default(),
            &Default::default(),
        );
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .unwrap()
    };
    let out = run();
    assert!(out.status.success(), "{out:?}");

    let ls = |p: &str| {
        let mut v: Vec<String> = std::fs::read_dir(r.join(p))
            .unwrap()
            .map(|d| d.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let gone = |p: &str| std::fs::symlink_metadata(r.join(p)).is_err();
    // The staged binary survives, untouched; nothing else of /root/.tool does.
    assert_eq!(
        std::fs::read(r.join("root/.tool/bin/tool")).unwrap(),
        b"tool 1.2.3"
    );
    assert_eq!(ls("root/.tool"), ["bin"]);
    assert_eq!(ls("root/.tool/bin"), [".keep", "tool"]);
    // Links removed, their targets intact.
    assert!(gone("home/alice/.tool"), "a symlinked ~/.tool survived");
    assert!(
        gone("home/bob/.tool"),
        "a ~/.tool whose bin is a symlink survived"
    );
    assert!(gone("home/erin/.tool"), "a dangling ~/.tool/bin link survived");
    for f in ["tooldir/bin/tool", "tooldir/sandbox-secret", "bindir/tool"] {
        assert!(o.join(f).exists(), "a link was followed: {f} is gone");
    }
    // Non-directories, and a `.tool` with nothing to keep, go whole.
    assert!(gone("home/carol/.tool"));
    assert!(gone("home/dave/.tool"));
    assert!(gone("home/frank/.tool"));
    // An empty real bin is kept; the rest goes.
    assert_eq!(ls("home/gina/.tool"), ["bin"]);
    // Idempotent: a second pass over the scrubbed root changes nothing and still succeeds.
    assert!(run().status.success());
    assert_eq!(ls("root/.tool"), ["bin"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_scrub_failure_fails_closed_and_removes_the_upper() {
    let guest = tempfile::tempdir().unwrap();
    let groot = guest.path().to_path_buf();
    let e = env_with(move |c| c.isolate_root = groot);
    let id = create_running(&e).await;
    let (s, v) = save(&e, "iso-fail", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // An /etc/environment that cannot be replaced (a non-empty directory): the pass exits non-zero.
    std::fs::create_dir_all(guest.path().join("etc/environment/x")).unwrap();
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "iso-fail", "thread": "t", "vcpu": 1, "mem_mib": 512, "isolated": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let iso = v["id"].as_str().unwrap().to_string();
    let g = wait_state(&e, &iso, "failed").await;
    let err = e.mgr.db().get(&iso).unwrap().unwrap().error.unwrap_or_default();
    assert!(err.contains("isolated:"), "{err} {g}");
    assert!(
        !crate::tests::upper_of(&e, &iso).exists(),
        "the upper outlived a failed scrub"
    );
    assert_eq!(
        e.mgr.db().get(&iso).unwrap().unwrap().ip,
        None,
        "a failed isolated boot kept its lease"
    );
}

// ---- endpoints ----

static PORTS: AtomicU16 = AtomicU16::new(0);

struct Ca {
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
    der: CertificateDer<'static>,
}

fn new_ca() -> Ca {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "home-sandbox test CA");
    let cert = p.self_signed(&key).unwrap();
    let der = cert.der().clone();
    Ca { key, cert, der }
}

/// A `localhost` leaf signed by `ca`, written as the endpoint's cert and key; returns its DER.
fn issue(ca: &Ca, cert: &Path, key: &Path, n: u32) -> Vec<u8> {
    let k = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, format!("leaf {n}"));
    let leaf = p.signed_by(&k, &ca.cert, &ca.key).unwrap();
    std::fs::write(cert, leaf.pem()).unwrap();
    std::fs::write(key, k.serialize_pem()).unwrap();
    leaf.der().to_vec()
}

pub(crate) struct Ep {
    pub(crate) e: Env,
    ca: Ca,
    port: u16,
    cert: PathBuf,
    key: PathBuf,
    _tls: tempfile::TempDir,
}

pub(crate) fn ep_env() -> Ep {
    let tls = tempfile::tempdir().unwrap();
    let (cert, key) = (tls.path().join("cert.pem"), tls.path().join("key.pem"));
    let ca = new_ca();
    issue(&ca, &cert, &key, 1);
    let base =
        31_000 + (std::process::id() % 100) as u16 * 160 + PORTS.fetch_add(1, Ordering::SeqCst) % 32 * 5;
    let (c2, k2) = (cert.clone(), key.clone());
    let e = env_with(move |c| {
        c.endpoint_host = Some("localhost".into());
        c.endpoint_bind = "127.0.0.1:0".parse().unwrap();
        c.endpoint_cert = c2;
        c.endpoint_key = k2;
        c.endpoint_public_port_start = base;
        c.endpoint_public_port_end = base + 4;
    });
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let l = tokio::net::TcpListener::from_std(l).unwrap();
    let port = l.local_addr().unwrap().port();
    e.mgr.endpoints.spawn_private(l);
    Ep {
        e,
        ca,
        port,
        cert,
        key,
        _tls: tls,
    }
}

async fn tls_to(
    port: u16,
    ca: &CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cc = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cc))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

/// One client connection (HTTP/1.1, kept alive across the requests sent on it).
async fn https_conn(port: u16, ca: &CertificateDer<'static>) -> Sender {
    let tls = tls_to(port, ca).await;
    let (sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    sender
}

/// A request on `sender`'s connection (a header named twice is sent twice): status, headers, body.
async fn send_on(
    sender: &mut Sender,
    port: u16,
    pq: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, hyper::HeaderMap, String) {
    send_method(sender, port, "GET", pq, headers).await
}

/// [`send_on`] with another method; `pq` is sent as the request-target exactly (absolute form or `*` too).
async fn send_method(
    sender: &mut Sender,
    port: u16,
    method: &str,
    pq: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, hyper::HeaderMap, String) {
    sender
        .ready()
        .await
        .expect("the kept-alive connection is still open");
    let mut b = hyper::Request::builder()
        .method(method)
        .uri(pq)
        .header("host", format!("localhost:{port}"));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = sender.send_request(b.body(Empty::new()).unwrap()).await.unwrap();
    let st = resp.status();
    let h = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (st, h, String::from_utf8_lossy(&body).into_owned())
}

async fn https_req(
    port: u16,
    ca: &CertificateDer<'static>,
    pq: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, hyper::HeaderMap, String) {
    send_on(&mut https_conn(port, ca).await, port, pq, headers).await
}

/// [`https_req`] with another method.
async fn https_m(
    port: u16,
    ca: &CertificateDer<'static>,
    method: &str,
    pq: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, hyper::HeaderMap, String) {
    send_method(&mut https_conn(port, ca).await, port, method, pq, headers).await
}

async fn https_get(
    port: u16,
    ca: &CertificateDer<'static>,
    pq: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let (s, _, b) = https_req(port, ca, pq, headers).await;
    (s, b)
}

/// A request or response header names the session cookie, in any case.
fn mentions_ep(v: &[u8]) -> bool {
    v.to_ascii_lowercase().windows(7).any(|w| w == b"hsbx_ep")
}

/// The "guest" service (on the test host: the mock guest's `TcpConnect` dials 127.0.0.1): `/healthz` echoes what it
/// was sent; `/echo` (any method) also its port, the method and every `Cookie` and `Referer` header; `/` sets a guest
/// cookie, `/redirect` is a `302` to `/app`, `/boom` is a `500`, `/evil` tries to set (and, with `Clear-Site-Data`,
/// wipe) the proxy's cookie beside `guest=ok`, anything else is `404`; `/ws` echoes
/// WebSocket text frames for `Authorization: Bearer ws-secret` only, refuses (`418`) an upgrade that carries the
/// proxy's cookie, and its `101` tries to set (and, with `Clear-Site-Data`, wipe) the proxy's cookie beside
/// `ws_guest=1`.
async fn guest_service() -> u16 {
    use axum::extract::ws::{Message as Ws, WebSocketUpgrade};
    use axum::http::header::{LOCATION, SET_COOKIE};
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::{any, get};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hdr = |h: &HeaderMap, k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let set_cookies = |vals: &[&'static str]| {
        let mut b = axum::http::Response::builder();
        for v in vals {
            b = b.header(SET_COOKIE, *v);
        }
        b.body(axum::body::Body::from("ok")).unwrap()
    };
    let app = axum::Router::new()
        .route(
            "/healthz",
            get(move |req: axum::extract::Request| async move {
                let h = req.headers();
                axum::Json(json!({"path": req.uri().path(), "query": req.uri().query(),
                    "auth": hdr(h, "authorization"), "secret": hdr(h, "x-sandbox-token")}))
            }),
        )
        .route(
            "/echo",
            any(move |req: axum::extract::Request| async move {
                let all = |k: &str| -> Vec<String> {
                    req.headers()
                        .get_all(k)
                        .iter()
                        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                        .collect()
                };
                axum::Json(
                    json!({"guest": port, "path": req.uri().path(), "query": req.uri().query(),
                    "method": req.method().as_str(), "cookies": all("cookie"), "referers": all("referer")}),
                )
            }),
        )
        .route(
            "/",
            get(move || async move { set_cookies(&["guest_sid=abc; Path=/"]) }),
        )
        .route(
            "/redirect",
            get(|| async { (StatusCode::FOUND, [(LOCATION, "/app")]) }),
        )
        .route("/app", get(|| async { "app" }))
        .route(
            "/boom",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route(
            "/evil",
            get(move || async move {
                let mut r = set_cookies(&[
                    "__Host-hsbx_ep=evil; Path=/",
                    "guest=ok",
                    "__host-hsbx_ep=evil; Path=/; Secure",
                    "=__Host-hsbx_ep=evil; Path=/; Max-Age=999999",
                ]);
                r.headers_mut()
                    .insert("clear-site-data", HeaderValue::from_static("\"*\""));
                r
            }),
        )
        .route(
            "/ws",
            get(move |ws: WebSocketUpgrade, h: HeaderMap| async move {
                if hdr(&h, "authorization").as_deref() != Some("Bearer ws-secret") {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                if h.get_all("cookie").iter().any(|v| mentions_ep(v.as_bytes())) {
                    return StatusCode::IM_A_TEAPOT.into_response();
                }
                let mut r = ws
                    .on_upgrade(|mut sock| async move {
                        while let Some(Ok(m)) = sock.recv().await {
                            match m {
                                Ws::Text(t) => {
                                    if sock
                                        .send(Ws::Text(format!("echo:{}", t.as_str()).into()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ws::Close(_) => break,
                                _ => {}
                            }
                        }
                    })
                    .into_response();
                for v in ["__Host-hsbx_ep=evil; Path=/", "ws_guest=1"] {
                    r.headers_mut().append(SET_COOKIE, HeaderValue::from_static(v));
                }
                r.headers_mut()
                    .insert("clear-site-data", HeaderValue::from_static("\"cookies\""));
                r
            }),
        );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    port
}

async fn endpoint(e: &Env, id: &str, port: u16, public: bool) -> (StatusCode, Value) {
    call(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/endpoints"),
        Some(json!({"port": port, "public": public})),
    )
    .await
}

fn token_of(url: &str) -> String {
    url.split("_token=").nth(1).unwrap().to_string()
}

type Wss = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

async fn wss(port: u16, ca: &CertificateDer<'static>, pq: &str) -> Result<Wss, String> {
    wss_with(port, ca, pq, &[]).await.map(|(ws, _, _)| ws)
}

/// A WebSocket with `Authorization: Bearer ws-secret` and `extra` headers; also the `101`'s `Set-Cookie` values and
/// its `Clear-Site-Data` (if any).
async fn wss_with(
    port: u16,
    ca: &CertificateDer<'static>,
    pq: &str,
    extra: &[(&'static str, &str)],
) -> Result<(Wss, Vec<String>, Option<String>), String> {
    let tls = tls_to(port, ca).await;
    let mut req = format!("wss://localhost:{port}{pq}")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("authorization", "Bearer ws-secret".parse().unwrap());
    for (k, v) in extra {
        req.headers_mut().append(*k, v.parse().unwrap());
    }
    tokio_tungstenite::client_async(req, tls)
        .await
        .map(|(ws, resp)| {
            let sc = resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .collect();
            let csd = resp
                .headers()
                .get("clear-site-data")
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            (ws, sc, csd)
        })
        .map_err(|e| e.to_string())
}

/// Every `Set-Cookie` of a response, in order.
fn set_cookies(h: &hyper::HeaderMap) -> Vec<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect()
}

/// The session cookie a response hands out: there is exactly one, last, in exactly the proxy's format.
fn session_of(h: &hyper::HeaderMap) -> String {
    let sc = set_cookies(h);
    let ours: Vec<&String> = sc.iter().filter(|v| mentions_ep(v.as_bytes())).collect();
    assert_eq!(ours.len(), 1, "{sc:?}");
    assert_eq!(sc.last(), Some(ours[0]), "appended after the guest's own: {sc:?}");
    let k = ours[0]
        .strip_prefix("__Host-hsbx_ep=")
        .and_then(|r| r.strip_suffix("; Path=/; HttpOnly; Secure; SameSite=Lax"))
        .unwrap_or_else(|| panic!("{sc:?}"));
    assert!(k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()), "{k}");
    k.to_string()
}

fn ep_cookie(k: &str) -> String {
    format!("__Host-hsbx_ep={k}")
}

/// What `/echo` saw: the guest's port and its `Cookie` headers.
fn echoed(b: &str) -> (u64, Vec<String>) {
    let v: Value = serde_json::from_str(b).unwrap_or_else(|_| panic!("{b}"));
    let cookies = v["cookies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    (v["guest"].as_u64().unwrap(), cookies)
}

/// The `Referer` headers `/echo` saw, and its method.
fn echoed_referers(b: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(b).unwrap_or_else(|_| panic!("{b}"));
    v["referers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect()
}

fn echoed_method(b: &str) -> String {
    let v: Value = serde_json::from_str(b).unwrap_or_else(|_| panic!("{b}"));
    v["method"].as_str().unwrap().to_string()
}

/// Every proxied request or WebSocket of a revoked sandbox ends within 3 s.
async fn assert_cut(ws: &mut Wss) {
    let cut = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                Some(Ok(M::Text(_))) | Some(Ok(M::Ping(_))) | Some(Ok(M::Pong(_))) => continue,
                _ => return,
            }
        }
    })
    .await;
    assert!(cut.is_ok(), "the WebSocket outlived its sandbox");
}

async fn echo(ws: &mut Wss, text: &str) -> String {
    ws.send(M::Text(text.into())).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
        Ok(Some(Ok(M::Text(t)))) => t.as_str().to_string(),
        other => panic!("no echo: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_endpoints_need_their_token_strip_only_it_and_carry_websockets() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (s, v) = endpoint(&e, &id, svc, false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    assert!(
        url.starts_with(&format!("https://localhost:{port}/?_token=")),
        "{url}"
    );
    assert_eq!(
        (v["port"].as_u64(), v["public"].as_bool(), v["private"].as_bool()),
        (Some(u64::from(svc)), Some(false), Some(true))
    );
    let tok = token_of(&url);
    assert_eq!(tok.len(), 64);
    // Idempotent: the same URL again.
    let (_, again) = endpoint(&e, &id, svc, false).await;
    assert_eq!(again["url"].as_str(), Some(url.as_str()));
    // No, empty or wrong key: 403 with an empty body.
    for pq in [
        "/healthz".to_string(),
        "/healthz?_token=".into(),
        format!("/healthz?_token={}", "0".repeat(64)),
        format!("/healthz?_TOKEN={tok}"),
    ] {
        let (s, b) = https_get(port, &ca.der, &pq, &[]).await;
        assert_eq!((s, b.as_str()), (StatusCode::FORBIDDEN, ""), "{pq}");
    }
    // The key reaches nothing; the rest reaches the guest as sent.
    let (s, b) = https_get(
        port,
        &ca.der,
        &format!("/healthz?a=1&_token={tok}&b=two"),
        &[("authorization", "Bearer ws-secret"), ("x-sandbox-token", "s3")],
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let got: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(
        got,
        json!({"path": "/healthz", "query": "a=1&b=two", "auth": "Bearer ws-secret", "secret": "s3"})
    );
    let (_, b) = https_get(port, &ca.der, &format!("/healthz?_token={tok}"), &[]).await;
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["query"], Value::Null);
    // #77 #12: empty segments are the client's and stay; hop-by-hop headers never reach the guest.
    let (_, b) = https_get(
        port,
        &ca.der,
        &format!("/healthz?a=1&&_token={tok}&b=two"),
        &[
            ("connection", "x-sandbox-token"),
            ("x-sandbox-token", "hop"),
            ("proxy-authorization", "Basic eA=="),
            ("te", "trailers"),
        ],
    )
    .await;
    let got: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(
        (got["query"].as_str(), &got["secret"]),
        (Some("a=1&&b=two"), &Value::Null),
        "{got}"
    );
    // WebSocket upgrade, both ways; the guest's own auth still applies.
    let mut ws = wss(port, &ca.der, &format!("/ws?_token={tok}")).await.unwrap();
    assert_eq!(echo(&mut ws, "hello").await, "echo:hello");
    assert_eq!(echo(&mut ws, &"x".repeat(200_000)).await.len(), 200_005);
    let no_auth = {
        let tls = tls_to(port, &ca.der).await;
        let req = format!("wss://localhost:{port}/ws?_token={tok}")
            .into_client_request()
            .unwrap();
        tokio_tungstenite::client_async(req, tls).await
    };
    assert!(no_auth.is_err(), "the guest's 401 passes through");
    // A port nothing listens on in the guest: 502.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = free.local_addr().unwrap().port();
    drop(free);
    let (_, v) = endpoint(&e, &id, dead, false).await;
    let (s, _) = https_get(
        port,
        &ca.der,
        &format!("/healthz?_token={}", token_of(v["url"].as_str().unwrap())),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    // Destroy revokes: the key is refused, the live WebSocket is cut.
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    let (s, _) = https_get(port, &ca.der, &format!("/healthz?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let cut = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                Some(Ok(M::Text(_))) | Some(Ok(M::Ping(_))) | Some(Ok(M::Pong(_))) => continue,
                _ => return,
            }
        }
    })
    .await;
    assert!(cut.is_ok(), "the WebSocket outlived its sandbox");
    assert_eq!(e.mgr.endpoints.counts(), (0, 0));
}

/// Session cookie: a valid `?_token=` hands out `__Host-hsbx_ep` (after the guest's own cookies, on a
/// `2xx`, `3xx` or guest `4xx`) and relative requests carrying only that cookie reach the guest without it; a `101`
/// and the proxy's own `403`/`502` never set it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_token_hands_out_a_session_cookie_for_relative_requests() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (s, v) = endpoint(&e, &id, svc, false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    let tok = token_of(&url);
    // Token to cookie: the guest's `Set-Cookie` and the proxy's, both.
    let (s, h, b) = https_req(port, &ca.der, &format!("/?_token={tok}"), &[]).await;
    assert_eq!((s, b.as_str()), (StatusCode::OK, "ok"));
    let ck = session_of(&h);
    assert_eq!(set_cookies(&h)[0], "guest_sid=abc; Path=/");
    assert_eq!(set_cookies(&h).len(), 2);
    assert_ne!(ck, tok, "the cookie is not the URL key");
    // Idempotent: the same URL and the same cookie again, however often the key is used.
    let (_, again) = endpoint(&e, &id, svc, false).await;
    assert_eq!(again["url"].as_str(), Some(url.as_str()));
    let (_, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
    assert_eq!(session_of(&h), ck);
    assert_eq!(e.mgr.endpoints.counts(), (1, 0));
    // A relative subresource with the cookie alone: no `Set-Cookie` again, and the guest never sees it.
    let (s, h, b) = https_req(port, &ca.der, "/echo?x=1", &[("cookie", &ep_cookie(&ck))]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(set_cookies(&h).is_empty(), "{h:?}");
    assert_eq!(echoed(&b), (u64::from(svc), vec![]));
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["query"], "x=1");
    // The guest's own cookies around it pass, the proxy's does not.
    let jar = format!("session=guest1; {}; theme=dark", ep_cookie(&ck));
    let (s, _, b) = https_req(port, &ca.der, "/echo", &[("cookie", &jar)]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(echoed(&b).1, ["session=guest1; theme=dark"]);
    // Without key or cookie: 403, empty, no cookie.
    let (s, h, b) = https_req(port, &ca.der, "/echo", &[("cookie", "session=guest1")]).await;
    assert_eq!(
        (s, b.as_str(), set_cookies(&h).len()),
        (StatusCode::FORBIDDEN, "", 0)
    );
    // A redirect sets it, and the redirect is followed with the cookie.
    let (s, h, _) = https_req(port, &ca.der, &format!("/redirect?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(h.get("location").unwrap(), "/app");
    let jar = ep_cookie(&session_of(&h));
    let (s, _, b) = https_req(port, &ca.der, "/app", &[("cookie", &jar)]).await;
    assert_eq!((s, b.as_str()), (StatusCode::OK, "app"));
    // A guest 404 sets it too, and a guest 500.
    let (s, h, _) = https_req(port, &ca.der, &format!("/missing?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(session_of(&h), ck);
    let (s, h, b) = https_req(port, &ca.der, &format!("/boom?_token={tok}"), &[]).await;
    assert_eq!((s, b.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "boom"));
    assert_eq!(session_of(&h), ck);
    // A `101` never sets it (and the guest's attempt and its `Clear-Site-Data` are stripped); the guest's own `101`
    // cookie passes.
    let (mut ws, sc, csd) = wss_with(port, &ca.der, &format!("/ws?_token={tok}"), &[])
        .await
        .unwrap();
    assert_eq!((sc, csd), (vec!["ws_guest=1".to_string()], None));
    assert_eq!(echo(&mut ws, "up").await, "echo:up");
    // The proxy's own 403 and 502 never set it.
    let (s, h, _) = https_req(port, &ca.der, &format!("/?_token={}", "0".repeat(64)), &[]).await;
    assert_eq!((s, set_cookies(&h).len()), (StatusCode::FORBIDDEN, 0));
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = free.local_addr().unwrap().port();
    drop(free);
    let (_, v) = endpoint(&e, &id, dead, false).await;
    let dead_tok = token_of(v["url"].as_str().unwrap());
    let (s, h, _) = https_req(port, &ca.der, &format!("/?_token={dead_tok}"), &[]).await;
    assert_eq!((s, set_cookies(&h).len()), (StatusCode::BAD_GATEWAY, 0));
    // Destroy forgets both keys at once (the WebSocket is alive right before it).
    assert_eq!(echo(&mut ws, "still").await, "echo:still");
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_cut(&mut ws).await;
    for (pq, hdr) in [
        ("/echo".to_string(), ep_cookie(&ck)),
        (format!("/echo?_token={tok}"), String::new()),
    ] {
        let (s, h, b) = https_req(port, &ca.der, &pq, &[("cookie", &hdr)]).await;
        assert_eq!(
            (s, b.as_str(), set_cookies(&h).len()),
            (StatusCode::FORBIDDEN, "", 0),
            "{pq}"
        );
    }
    assert_eq!(e.mgr.endpoints.counts(), (0, 0));
}

/// Session cookie: a URL key and a cookie key never stand in for each other; a `_token` parameter always
/// wins and fails closed; a repeated cookie is refused; each cookie reaches its own endpoint, and `?_token=` switches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_cookies_are_domain_separated_fail_closed_and_switch_endpoints() {
    let Ep { e, ca, port, .. } = ep_env();
    let (svc_a, svc_b) = (guest_service().await, guest_service().await);
    let id = create_running(&e).await;
    let mut keys = vec![];
    for svc in [svc_a, svc_b] {
        let (_, v) = endpoint(&e, &id, svc, false).await;
        let tok = token_of(v["url"].as_str().unwrap());
        let (s, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
        assert_eq!(s, StatusCode::OK);
        keys.push((tok, session_of(&h)));
    }
    let [(tok_a, ck_a), (tok_b, ck_b)] = [keys[0].clone(), keys[1].clone()];
    assert!(tok_a != tok_b && ck_a != ck_b && ck_a != tok_b && ck_b != tok_a);
    let a = ep_cookie(&ck_a);
    let forbidden: Vec<(String, Vec<(&str, String)>)> = vec![
        // A URL key as a cookie, a cookie key as a URL key.
        ("/echo".into(), vec![("cookie", ep_cookie(&tok_a))]),
        (format!("/echo?_token={ck_a}"), vec![]),
        // A valid cookie never rescues an empty, bare or unknown `_token`.
        ("/echo?_token=".into(), vec![("cookie", a.clone())]),
        ("/echo?_token".into(), vec![("cookie", a.clone())]),
        (
            format!("/echo?_token=&_token={tok_a}"),
            vec![("cookie", a.clone())],
        ),
        (
            format!("/echo?_token={}", "f".repeat(64)),
            vec![("cookie", a.clone())],
        ),
        // Twice, in one header or in two, even with the same value.
        ("/echo".into(), vec![("cookie", format!("{a}; {a}"))]),
        (
            "/echo".into(),
            vec![("cookie", a.clone()), ("cookie", format!("g=1; {a}"))],
        ),
        // Not exactly the session cookie.
        ("/echo".into(), vec![("cookie", format!("__host-hsbx_ep={ck_a}"))]),
        ("/echo".into(), vec![("cookie", "__Host-hsbx_ep=".into())]),
        ("/echo".into(), vec![("cookie", "__Host-hsbx_ep".into())]),
    ];
    for (pq, hdrs) in &forbidden {
        let hdrs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (s, h, b) = https_req(port, &ca.der, pq, &hdrs).await;
        assert_eq!(
            (s, b.as_str(), set_cookies(&h).len()),
            (StatusCode::FORBIDDEN, "", 0),
            "{pq} {hdrs:?}"
        );
    }
    // Each cookie reaches its own endpoint only.
    for (ck, svc) in [(&ck_a, svc_a), (&ck_b, svc_b)] {
        let (s, _, b) = https_req(port, &ca.der, "/echo", &[("cookie", &ep_cookie(ck))]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(echoed(&b), (u64::from(svc), vec![]));
    }
    // `?_token=<B>` with A's cookie: B answers, the guest never sees A's cookie, and B's cookie is handed out.
    let (s, h, b) = https_req(
        port,
        &ca.der,
        &format!("/echo?_token={tok_b}"),
        &[("cookie", &format!("g=1; {a}"))],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(echoed(&b), (u64::from(svc_b), vec!["g=1".to_string()]));
    assert_eq!(session_of(&h), ck_b);
    // A valid `?_token=` beside a repeated, empty, bare or wrong-case cookie: served, every such cookie stripped,
    // and a fresh cookie handed out.
    let b_ck = ep_cookie(&ck_b);
    for jar in [
        vec![format!("g=1; {a}; {b_ck}")],
        vec![format!("{a}; g=1"), a.clone()],
        vec![format!("{a}; g=1"), "__Host-hsbx_ep".to_string()],
        vec!["__Host-hsbx_ep=; g=1".to_string()],
        vec![format!("__host-hsbx_ep={ck_a}; g=1")],
    ] {
        let hdrs: Vec<(&str, &str)> = jar.iter().map(|v| ("cookie", v.as_str())).collect();
        let (s, h, b) = https_req(port, &ca.der, &format!("/echo?_token={tok_b}"), &hdrs).await;
        assert_eq!(s, StatusCode::OK, "{jar:?}");
        assert_eq!(echoed(&b), (u64::from(svc_b), vec!["g=1".to_string()]), "{jar:?}");
        assert_eq!(session_of(&h), ck_b, "{jar:?}");
    }
}

/// Session cookie: each sandbox's cookie is its own: revoking one sandbox leaves another's cookie
/// working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_cookie_survives_another_sandboxs_revoke() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let (id_a, id_b) = (create_running(&e).await, create_running(&e).await);
    let mut cks = vec![];
    for id in [&id_a, &id_b] {
        let (s, v) = endpoint(&e, id, svc, false).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let tok = token_of(v["url"].as_str().unwrap());
        let (s, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
        assert_eq!(s, StatusCode::OK);
        cks.push(ep_cookie(&session_of(&h)));
    }
    assert_ne!(cks[0], cks[1]);
    assert_eq!(e.mgr.endpoints.counts(), (2, 0));
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id_a}/kill"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, h, b) = https_req(port, &ca.der, "/echo", &[("cookie", &cks[0])]).await;
    assert_eq!(
        (s, b.as_str(), set_cookies(&h).len()),
        (StatusCode::FORBIDDEN, "", 0)
    );
    let (s, _, b) = https_req(port, &ca.der, "/echo", &[("cookie", &cks[1])]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(echoed(&b), (u64::from(svc), vec![]));
    assert_eq!(e.mgr.endpoints.counts(), (1, 0));
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id_b}"), None).await;
    let (s, _, _) = https_req(port, &ca.der, "/echo", &[("cookie", &cks[1])]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// Session cookie: per-request authentication on a kept-alive connection, and a WebSocket authenticated by the
/// cookie alone (which the guest never sees), both cut the moment the sandbox stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_cookie_dies_with_its_sandbox_on_kept_alive_connections_and_websockets() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (_, v) = endpoint(&e, &id, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let mut conn = https_conn(port, &ca.der).await;
    let (s, h, _) = send_on(&mut conn, port, &format!("/echo?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    let jar = ep_cookie(&session_of(&h));
    let (s, h, b) = send_on(&mut conn, port, "/echo", &[("cookie", &jar)]).await;
    assert_eq!((s, set_cookies(&h).len()), (StatusCode::OK, 0));
    assert_eq!(echoed(&b).1, Vec::<String>::new());
    // A WebSocket on the cookie alone; the guest refuses (418) any upgrade that still carries it.
    let (mut ws, sc, csd) = wss_with(port, &ca.der, "/ws", &[("cookie", &format!("{jar}; guest=1"))])
        .await
        .unwrap();
    assert_eq!((sc, csd), (vec!["ws_guest=1".to_string()], None));
    assert_eq!(echo(&mut ws, "cookie").await, "echo:cookie");
    assert_eq!(echo(&mut ws, &"y".repeat(100_000)).await.len(), 100_005);
    // Without the cookie the same upgrade is 403.
    let err = wss_with(port, &ca.der, "/ws", &[("cookie", "guest=1")])
        .await
        .unwrap_err();
    assert!(err.contains("403"), "{err}");
    assert_eq!(echo(&mut ws, "alive").await, "echo:alive");
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_cut(&mut ws).await;
    // The same kept-alive connection, the next request: 403.
    let (s, h, b) = send_on(&mut conn, port, "/echo", &[("cookie", &jar)]).await;
    assert_eq!(
        (s, b.as_str(), set_cookies(&h).len()),
        (StatusCode::FORBIDDEN, "", 0)
    );
    let err = wss_with(port, &ca.der, "/ws", &[("cookie", &jar)])
        .await
        .unwrap_err();
    assert!(err.contains("403"), "{err}");
    assert_eq!(e.mgr.endpoints.counts(), (0, 0));
}

/// Session cookie: on the private listener and on a public one alike, a guest never receives the proxy's cookie
/// (any case) and never sets it, while its own cookies pass both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neither_listener_lets_a_guest_read_or_set_the_session_cookie() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let v = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": "open"})),
    )
    .await
    .1;
    let open = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &open, "running").await;
    let (_, v) = endpoint(&e, &open, svc, true).await;
    let pub_port: u16 = v["url"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (_, v) = endpoint(&e, &open, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let (_, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
    let ck = session_of(&h);
    // Public: whatever `__Host-hsbx_ep` a browser sends (the private one's included) never reaches the guest.
    for jar in [
        format!("{}; guest=1", ep_cookie(&ck)),
        "__host-hsbx_ep=x; guest=1".to_string(),
        format!("guest=1; {}", ep_cookie("anything")),
    ] {
        let (s, h, b) = https_req(pub_port, &ca.der, "/echo", &[("cookie", &jar)]).await;
        assert_eq!((s, set_cookies(&h).len()), (StatusCode::OK, 0), "{jar}");
        assert_eq!(echoed(&b).1, ["guest=1"], "{jar}");
    }
    let (_, _, b) = https_req(pub_port, &ca.der, "/echo", &[("cookie", &ep_cookie(&ck))]).await;
    assert_eq!(
        echoed(&b).1,
        Vec::<String>::new(),
        "an emptied Cookie header is not forwarded"
    );
    // Public: a guest's `Set-Cookie` for it (any case, nameless too) and its `Clear-Site-Data` are dropped, its own
    // cookie passes; also on a `101`.
    let (s, h, _) = https_req(pub_port, &ca.der, "/evil", &[]).await;
    assert_eq!(
        (s, set_cookies(&h)),
        (StatusCode::OK, vec!["guest=ok".to_string()])
    );
    assert!(h.get("clear-site-data").is_none(), "{h:?}");
    let (mut ws, sc, csd) = wss_with(
        pub_port,
        &ca.der,
        "/ws",
        &[("cookie", &format!("{}; g=1", ep_cookie(&ck)))],
    )
    .await
    .unwrap();
    assert_eq!((sc, csd), (vec!["ws_guest=1".to_string()], None));
    assert_eq!(echo(&mut ws, "pub").await, "echo:pub");
    // Private: the same both ways; a `?_token=` response carries the guest's `guest=ok` and the proxy's real cookie.
    let (s, _, b) = https_req(
        port,
        &ca.der,
        "/echo",
        &[("cookie", &format!("{}; guest=1", ep_cookie(&ck)))],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(echoed(&b).1, ["guest=1"]);
    let (s, h, _) = https_req(port, &ca.der, &format!("/evil?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(session_of(&h), ck);
    assert_eq!(set_cookies(&h).len(), 2);
    assert_eq!(set_cookies(&h)[0], "guest=ok");
    assert!(h.get("clear-site-data").is_none(), "{h:?}");
    let (s, h, _) = https_req(port, &ca.der, "/evil", &[("cookie", &ep_cookie(&ck))]).await;
    assert_eq!(
        (s, set_cookies(&h)),
        (StatusCode::OK, vec!["guest=ok".to_string()])
    );
    assert!(h.get("clear-site-data").is_none(), "{h:?}");
    // The guest's attempt changed nothing: the real cookie still works, `evil` never does.
    let (s, _, _) = https_req(port, &ca.der, "/echo", &[("cookie", &ep_cookie(&ck))]).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = https_req(port, &ca.der, "/echo", &[("cookie", &ep_cookie("evil"))]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(echo(&mut ws, "pub2").await, "echo:pub2");
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{open}"), None).await;
    assert_cut(&mut ws).await;
}

/// Session cookie: a cookie-authenticated request (HTTP or WebSocket) must come from the endpoint's own origin
/// (or carry `Origin: null` with `Sec-Fetch-Site: same-origin`, as under `Referrer-Policy: no-referrer`) or be a
/// top-level document navigation, so a page on another port of the host (a public endpoint's guest) cannot use the
/// cookie; non-browser clients (no `Origin`, no `Sec-Fetch-Site`) and `?_token=` requests are unchanged. A
/// `Service-Worker` request is refused on the private listener, with a key or a cookie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cookie_requests_are_same_origin_only_and_service_workers_are_refused() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (_, v) = endpoint(&e, &id, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let (s, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    let jar = ep_cookie(&session_of(&h));
    let own = format!("https://localhost:{port}");
    let own_upper = format!("https://LOCALHOST:{port}");
    let foreign = "https://localhost:18443";
    let c = ("cookie", jar.as_str());
    let nav = [("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
    let refused: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("GET", vec![c, ("origin", foreign)]),
        ("POST", vec![c, ("origin", foreign)]),
        ("GET", vec![c, ("origin", "null")]),
        ("GET", vec![c, ("origin", "https://evil.example")]),
        ("GET", vec![c, ("origin", "http://localhost")]),
        ("GET", vec![c, ("origin", &own), ("origin", &own)]),
        (
            "GET",
            vec![
                c,
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
            ],
        ),
        (
            "GET",
            vec![
                c,
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-fetch-dest", "image"),
            ],
        ),
        (
            "GET",
            vec![
                c,
                ("sec-fetch-site", "same-site"),
                nav[0],
                ("sec-fetch-dest", "iframe"),
            ],
        ),
        ("POST", vec![c, ("sec-fetch-site", "cross-site"), nav[0], nav[1]]),
        (
            "GET",
            vec![
                c,
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-site", "same-origin"),
            ],
        ),
        ("GET", vec![c, ("sec-fetch-site", "bogus")]),
        // `Origin: null` only ever passes with exactly one `Sec-Fetch-Site: same-origin`.
        ("POST", vec![c, ("origin", "null")]),
        (
            "POST",
            vec![c, ("origin", "null"), ("sec-fetch-site", "same-site")],
        ),
        (
            "GET",
            vec![
                c,
                ("origin", "null"),
                ("sec-fetch-site", "same-site"),
                nav[0],
                nav[1],
            ],
        ),
        (
            "POST",
            vec![c, ("origin", "null"), ("sec-fetch-site", "cross-site")],
        ),
        (
            "GET",
            vec![
                c,
                ("origin", "null"),
                ("sec-fetch-site", "cross-site"),
                nav[0],
                nav[1],
            ],
        ),
        ("POST", vec![c, ("origin", "null"), ("sec-fetch-site", "none")]),
        (
            "POST",
            vec![
                c,
                ("origin", "null"),
                ("origin", "null"),
                ("sec-fetch-site", "same-origin"),
            ],
        ),
        // A navigation from a foreign origin is still a foreign origin.
        (
            "GET",
            vec![
                c,
                ("origin", foreign),
                ("sec-fetch-site", "same-site"),
                nav[0],
                nav[1],
            ],
        ),
    ];
    for (m, hdrs) in &refused {
        let (s, h, b) = https_m(port, &ca.der, m, "/echo", hdrs).await;
        assert_eq!(
            (s, b.as_str(), set_cookies(&h).len()),
            (StatusCode::FORBIDDEN, "", 0),
            "{m} {hdrs:?}"
        );
    }
    let allowed: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("GET", vec![c]),
        ("POST", vec![c]),
        ("GET", vec![c, ("sec-fetch-site", "cross-site"), nav[0], nav[1]]),
        ("GET", vec![c, ("sec-fetch-site", "same-site"), nav[0], nav[1]]),
        ("HEAD", vec![c, ("sec-fetch-site", "cross-site"), nav[0], nav[1]]),
        ("GET", vec![c, ("sec-fetch-site", "none"), nav[0], nav[1]]),
        (
            "GET",
            vec![
                c,
                ("origin", &own),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "cors"),
            ],
        ),
        (
            "POST",
            vec![c, ("origin", &own), ("sec-fetch-site", "same-origin")],
        ),
        ("POST", vec![c, ("origin", &own_upper)]),
        // A same-origin `POST` under `Referrer-Policy: no-referrer` sends `Origin: null`.
        (
            "POST",
            vec![c, ("origin", "null"), ("sec-fetch-site", "same-origin")],
        ),
    ];
    for (m, hdrs) in &allowed {
        let (s, h, b) = https_m(port, &ca.der, m, "/echo", hdrs).await;
        assert_eq!((s, set_cookies(&h).len()), (StatusCode::OK, 0), "{m} {hdrs:?}");
        if *m != "HEAD" {
            assert_eq!(echoed_method(&b), *m);
            assert_eq!(echoed(&b), (u64::from(svc), vec![]), "{m} {hdrs:?}");
        }
    }
    // WebSockets: a browser always sends `Origin`; only the endpoint's own one upgrades on the cookie.
    for extra in [
        vec![("origin", foreign)],
        vec![("origin", "null")],
        vec![("origin", own.as_str()), ("origin", own.as_str())],
        vec![
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "websocket"),
            ("sec-fetch-dest", "websocket"),
        ],
    ] {
        let mut hdrs = vec![("cookie", jar.as_str())];
        hdrs.extend(extra.iter().copied());
        let err = wss_with(port, &ca.der, "/ws", &hdrs).await.unwrap_err();
        assert!(err.contains("403"), "{extra:?}: {err}");
    }
    let (mut ws, _, _) = wss_with(
        port,
        &ca.der,
        "/ws",
        &[
            ("cookie", &jar),
            ("origin", &own),
            ("sec-fetch-site", "same-origin"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(echo(&mut ws, "own").await, "echo:own");
    // `?_token=` is not origin-checked: a foreign page's request with the key still works (and gets the cookie).
    let (s, h, _) = https_req(
        port,
        &ca.der,
        &format!("/echo?_token={tok}"),
        &[
            ("origin", foreign),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(format!("__Host-hsbx_ep={}", session_of(&h)), jar);
    let (mut ws2, _, _) = wss_with(
        port,
        &ca.der,
        &format!("/ws?_token={tok}"),
        &[("origin", foreign)],
    )
    .await
    .unwrap();
    assert_eq!(echo(&mut ws2, "tok").await, "echo:tok");
    // `Service-Worker`: refused with a key or a cookie, before anything reaches the guest; no cookie handed out.
    for (pq, hdrs) in [
        (format!("/sw.js?_token={tok}"), vec![("service-worker", "script")]),
        ("/sw.js".to_string(), vec![("service-worker", "script"), c]),
        (
            "/sw.js".to_string(),
            vec![("service-worker", "script"), c, ("origin", own.as_str())],
        ),
    ] {
        let (s, h, b) = https_req(port, &ca.der, &pq, &hdrs).await;
        assert_eq!(
            (s, b.as_str(), set_cookies(&h).len()),
            (StatusCode::FORBIDDEN, "", 0),
            "{pq} {hdrs:?}"
        );
    }
    assert_eq!(echo(&mut ws, "alive").await, "echo:alive");
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_cut(&mut ws).await;
    assert_cut(&mut ws2).await;
}

/// Session cookie: on both listeners a guest's `Referer` never carries a URL key (the rest of it is kept, an
/// unrelated one passes unchanged); public listeners stay unchecked for `Origin` / `Sec-Fetch-Site`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neither_listener_forwards_a_url_key_in_a_referer() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let v = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": "open"})),
    )
    .await
    .1;
    let open = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &open, "running").await;
    let (_, v) = endpoint(&e, &open, svc, true).await;
    let pub_port: u16 = v["url"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (_, v) = endpoint(&e, &open, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let (_, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
    let jar = ep_cookie(&session_of(&h));
    let base = format!("https://localhost:{port}");
    let cases = [
        (format!("{base}/?_token={tok}"), format!("{base}/")),
        (
            format!("{base}/p?a=1&_token={tok}&b=2#h"),
            format!("{base}/p?a=1&b=2#h"),
        ),
        (
            "https://example.com/x?y=1".to_string(),
            "https://example.com/x?y=1".to_string(),
        ),
    ];
    let tok_pq = format!("/echo?_token={tok}");
    for (from, to) in &cases {
        for (p, pq, cookie) in [
            (port, tok_pq.as_str(), ""),
            (port, "/echo", jar.as_str()),
            (pub_port, "/echo", ""),
        ] {
            let mut hdrs = vec![("referer", from.as_str())];
            if !cookie.is_empty() {
                hdrs.push(("cookie", cookie));
            }
            let (s, _, b) = https_req(p, &ca.der, pq, &hdrs).await;
            assert_eq!(s, StatusCode::OK, "{p} {pq} {from}");
            assert_eq!(echoed_referers(&b), vec![to.as_str()], "{p} {pq} {from}");
            assert!(!b.contains(&tok), "{b}");
        }
    }
    // A public listener has no key and no cookie: a foreign page's request is served as before.
    let (s, _, _) = https_req(
        pub_port,
        &ca.der,
        "/echo",
        &[
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{open}"), None).await;
}

/// Session cookie: the private listener forwards origin-form request-targets only (with a key or a cookie alike);
/// an absolute-form, `CONNECT host:port` or `*` target is `400`, and the proxy's own `400` never sets the session cookie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_private_listener_refuses_targets_not_in_origin_form() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (_, v) = endpoint(&e, &id, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let (s, h, _) = https_req(port, &ca.der, &format!("/echo?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    let jar = ep_cookie(&session_of(&h));
    for (m, pq, hdrs) in [
        (
            "GET",
            format!("https://localhost:{port}/echo?_token={tok}"),
            vec![],
        ),
        (
            "GET",
            format!("https://localhost:{port}/echo"),
            vec![("cookie", jar.as_str())],
        ),
        ("GET", format!("http://other.example/echo?_token={tok}"), vec![]),
        ("OPTIONS", "*".to_string(), vec![("cookie", jar.as_str())]),
        ("OPTIONS", "*".to_string(), vec![]),
        (
            "CONNECT",
            format!("localhost:{port}"),
            vec![("cookie", jar.as_str())],
        ),
        ("CONNECT", format!("localhost:{port}"), vec![]),
        ("CONNECT", "other.example:443".to_string(), vec![]),
    ] {
        let (s, h, b) = https_m(port, &ca.der, m, &pq, &hdrs).await;
        assert_eq!(
            (s, b.as_str(), set_cookies(&h).len()),
            (StatusCode::BAD_REQUEST, "", 0),
            "{m} {pq}"
        );
    }
    // Origin form still works, both ways.
    let (s, _, _) = https_req(port, &ca.der, "/echo", &[("cookie", &jar)]).await;
    assert_eq!(s, StatusCode::OK);
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_endpoints_follow_the_inbound_mode_and_close_on_stop() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let home = create_running(&e).await;
    let (s, v) = endpoint(&e, &home, svc, true).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("inbound_closed")),
        "{v}"
    );
    assert!(v["error"]["message"].as_str().unwrap().contains("home-only"));
    let make = |inbound: &'static str| json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": inbound});
    let (_, v) = call(&e.app, "POST", "/v1/sandboxes", Some(make("closed"))).await;
    let closed = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &closed, "running").await;
    for public in [false, true] {
        let (s, v) = endpoint(&e, &closed, svc, public).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("inbound_closed")),
            "{v}"
        );
    }
    let (_, v) = call(&e.app, "POST", "/v1/sandboxes", Some(make("open"))).await;
    let open = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &open, "running").await;
    let (s, v) = endpoint(&e, &open, svc, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    assert!(
        !url.contains("_token") && v["public"] == true && v["private"] == false,
        "{v}"
    );
    let pub_port: u16 = url.rsplit(':').next().unwrap().parse().unwrap();
    assert!((e.cfg.endpoint_public_port_start..=e.cfg.endpoint_public_port_end).contains(&pub_port));
    assert_ne!(pub_port, port);
    let (_, again) = endpoint(&e, &open, svc, true).await;
    assert_eq!(again["url"].as_str(), Some(url.as_str()), "idempotent");
    // A private one on the same sandbox is separate (and keyed).
    let (_, p) = endpoint(&e, &open, svc, false).await;
    assert!(p["url"].as_str().unwrap().contains("?_token="));
    let (s, b) = https_get(pub_port, &ca.der, "/healthz?q=1", &[]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["query"], "q=1");
    let mut ws = wss(pub_port, &ca.der, "/ws").await.unwrap();
    assert_eq!(echo(&mut ws, "pub").await, "echo:pub");
    // Not running: 409. Stop revokes and closes the public port.
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{open}/kill"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = endpoint(&e, &open, svc, false).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("not_running")),
        "{v}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", pub_port))
            .await
            .is_err(),
        "public port still open"
    );
    let cut = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(Ok(_)) = ws.next().await {}
    })
    .await;
    assert!(cut.is_ok());
    // Bad input.
    for body in [
        json!({"port": 0}),
        json!({"port": 65536}),
        json!({"port": "80"}),
        json!({"public": true}),
    ] {
        let (s, v) = call(
            &e.app,
            "POST",
            &format!("/v1/sandboxes/{home}/endpoints"),
            Some(body.clone()),
        )
        .await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_input")),
            "{body}: {v}"
        );
    }
    let (s, _) = endpoint(&e, "sbx_00000000000000ff", svc, false).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

async fn revoke(e: &Env, id: &str, port: u16, query: &str) -> (StatusCode, Value) {
    let uri = format!("/v1/sandboxes/{id}/endpoints/{port}{query}");
    call(&e.app, "DELETE", &uri, None).await
}

fn revoked_json(port: u16, public: bool, was_open: bool) -> Value {
    json!({"port": port, "public": public, "revoked": true, "was_open": was_open})
}

async fn create_open(e: &Env) -> String {
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": "open"});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    id
}

/// Opens the private endpoint of `svc`: its URL key.
async fn open_private(e: &Env, id: &str, svc: u16) -> String {
    let (s, v) = endpoint(e, id, svc, false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    token_of(v["url"].as_str().unwrap())
}

/// Opens the public endpoint of `svc`: its host port.
async fn open_public(e: &Env, id: &str, svc: u16) -> u16 {
    let (s, v) = endpoint(e, id, svc, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["url"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// The session cookie (as a `Cookie` header) the URL key `tok` hands out.
async fn jar_of(port: u16, ca: &CertificateDer<'static>, tok: &str) -> String {
    let (s, h, b) = https_req(port, ca, &format!("/echo?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    ep_cookie(&session_of(&h))
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < Duration::from_secs(5), "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Revoking one private port ends its URL key, its session cookie and its WebSockets, while the same sandbox's other
/// port, the public endpoint of the same port and another sandbox's endpoint of the same port keep working on the
/// connections they have. Opened again it has new keys, and the old ones stay refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_private_port_cuts_that_endpoint_and_nothing_else() {
    let Ep { e, ca, port, .. } = ep_env();
    let (a, b) = (guest_service().await, guest_service().await);
    let (id, other) = (create_open(&e).await, create_running(&e).await);
    let (tok_a, tok_b) = (open_private(&e, &id, a).await, open_private(&e, &id, b).await);
    let tok_other = open_private(&e, &other, a).await;
    let pub_a = open_public(&e, &id, a).await;
    let (jar_a, jar_b) = (
        jar_of(port, &ca.der, &tok_a).await,
        jar_of(port, &ca.der, &tok_b).await,
    );
    // On `a`: a WebSocket by its key and one by its cookie. Beside it: `b`, public `a`, and the other sandbox's `a`.
    let mut by_key = wss(port, &ca.der, &format!("/ws?_token={tok_a}")).await.unwrap();
    let (mut by_cookie, _, _) = wss_with(port, &ca.der, "/ws", &[("cookie", &jar_a)])
        .await
        .unwrap();
    let mut kept = vec![
        wss(port, &ca.der, &format!("/ws?_token={tok_b}")).await.unwrap(),
        wss_with(port, &ca.der, "/ws", &[("cookie", &jar_b)])
            .await
            .unwrap()
            .0,
        wss(pub_a, &ca.der, "/ws").await.unwrap(),
        wss(port, &ca.der, &format!("/ws?_token={tok_other}"))
            .await
            .unwrap(),
    ];
    for ws in [&mut by_key, &mut by_cookie].into_iter().chain(&mut kept) {
        assert_eq!(echo(ws, "before").await, "echo:before");
    }
    // A client connection that has carried both ports, and stays open.
    let mut conn = https_conn(port, &ca.der).await;
    for jar in [&jar_a, &jar_b] {
        let (s, _, _) = send_on(&mut conn, port, "/echo", &[("cookie", jar)]).await;
        assert_eq!(s, StatusCode::OK);
    }
    until("only the WebSockets hold tunnels", || {
        e.mgr.endpoints.tunnels_in_use(&id) == 5
    })
    .await;

    assert_eq!(
        revoke(&e, &id, a, "").await,
        (StatusCode::OK, revoked_json(a, false, true))
    );
    assert_cut(&mut by_key).await;
    assert_cut(&mut by_cookie).await;
    for ws in &mut kept {
        assert_eq!(echo(ws, "after").await, "echo:after");
    }
    until("the cut WebSockets' tunnels are free", || {
        e.mgr.endpoints.tunnels_in_use(&id) == 3
    })
    .await;
    assert_eq!(e.mgr.endpoints.counts(), (2, 1));
    // The kept-alive connection survives: `a`'s key and cookie are refused on it, `b`'s work.
    let (by_a, by_b) = (format!("/echo?_token={tok_a}"), format!("/echo?_token={tok_b}"));
    for (pq, jar, want) in [
        (by_a.as_str(), None, StatusCode::FORBIDDEN),
        ("/echo", Some(&jar_a), StatusCode::FORBIDDEN),
        (by_b.as_str(), None, StatusCode::OK),
        ("/echo", Some(&jar_b), StatusCode::OK),
    ] {
        let headers: Vec<(&str, &str)> = jar.iter().map(|j| ("cookie", j.as_str())).collect();
        let (s, h, body) = send_on(&mut conn, port, pq, &headers).await;
        assert_eq!(s, want, "{body}");
        if want == StatusCode::FORBIDDEN {
            assert_eq!((body.as_str(), set_cookies(&h).len()), ("", 0));
        } else {
            assert_eq!(echoed(&body).0, u64::from(b));
        }
    }
    let (s, _, body) = https_req(pub_a, &ca.der, "/echo", &[]).await;
    assert_eq!((s, echoed(&body).0), (StatusCode::OK, u64::from(a)));
    let (s, _) = https_get(port, &ca.der, &format!("/echo?_token={tok_other}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    // Idempotent, and a second revoke touches nothing either.
    assert_eq!(
        revoke(&e, &id, a, "?public=false").await,
        (StatusCode::OK, revoked_json(a, false, false))
    );
    for ws in &mut kept {
        assert_eq!(echo(ws, "again").await, "echo:again");
    }

    // Opened again: new keys, which work; the old ones never do, on a new connection or the kept one.
    let tok_new = open_private(&e, &id, a).await;
    assert_ne!(tok_new, tok_a);
    let jar_new = jar_of(port, &ca.der, &tok_new).await;
    assert_ne!(jar_new, jar_a);
    let mut ws = wss(port, &ca.der, &format!("/ws?_token={tok_new}"))
        .await
        .unwrap();
    assert_eq!(echo(&mut ws, "new").await, "echo:new");
    let (s, _, _) = https_req(port, &ca.der, "/echo", &[("cookie", &jar_new)]).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send_on(&mut conn, port, &by_a, &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send_on(&mut conn, port, "/echo", &[("cookie", &jar_a)]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    for (pq, headers) in [
        (format!("/ws?_token={tok_a}"), vec![]),
        ("/ws".to_string(), vec![("cookie", jar_a.as_str())]),
    ] {
        let err = wss_with(port, &ca.der, &pq, &headers).await.unwrap_err();
        assert!(err.contains("403"), "{err}");
    }
    // Every tunnel comes back once its WebSocket is gone.
    drop((ws, kept, by_key, by_cookie));
    until("no tunnel is left", || e.mgr.endpoints.tunnels_in_use(&id) == 0).await;
}

/// Revoking a public port closes its listener and every connection to it (idle ones and WebSockets), while the private
/// endpoint of the same port and the sandbox's other ports, public and private, keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_public_port_closes_its_listener_and_nothing_else() {
    let Ep { e, ca, port, .. } = ep_env();
    let (a, b) = (guest_service().await, guest_service().await);
    let id = create_open(&e).await;
    let (pub_a, pub_b) = (open_public(&e, &id, a).await, open_public(&e, &id, b).await);
    let (tok_a, tok_b) = (open_private(&e, &id, a).await, open_private(&e, &id, b).await);
    let mut cut = wss(pub_a, &ca.der, "/ws").await.unwrap();
    assert_eq!(echo(&mut cut, "before").await, "echo:before");
    let mut kept = vec![
        wss(pub_b, &ca.der, "/ws").await.unwrap(),
        wss(port, &ca.der, &format!("/ws?_token={tok_a}")).await.unwrap(),
        wss(port, &ca.der, &format!("/ws?_token={tok_b}")).await.unwrap(),
    ];
    let mut idle = https_conn(pub_a, &ca.der).await;
    let (s, _, _) = send_on(&mut idle, pub_a, "/echo", &[]).await;
    assert_eq!(s, StatusCode::OK);

    assert_eq!(
        revoke(&e, &id, a, "?public=true").await,
        (StatusCode::OK, revoked_json(a, true, true))
    );
    assert_cut(&mut cut).await;
    until("the idle connection is closed", || idle.is_closed()).await;
    let t = Instant::now();
    while tokio::net::TcpStream::connect(("127.0.0.1", pub_a)).await.is_ok() {
        assert!(t.elapsed() < Duration::from_secs(3), "public port still open");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for ws in &mut kept {
        assert_eq!(echo(ws, "after").await, "echo:after");
    }
    let (s, _) = https_get(port, &ca.der, &format!("/echo?_token={tok_a}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = https_get(pub_b, &ca.der, "/echo", &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(e.mgr.endpoints.counts(), (2, 1));
    assert_eq!(
        revoke(&e, &id, a, "?public=true").await,
        (StatusCode::OK, revoked_json(a, true, false))
    );
    // Opened again: a listener that serves.
    let again = open_public(&e, &id, a).await;
    let mut ws = wss(again, &ca.der, "/ws").await.unwrap();
    assert_eq!(echo(&mut ws, "new").await, "echo:new");
    drop((ws, kept, cut, idle));
    until("no tunnel is left", || e.mgr.endpoints.tunnels_in_use(&id) == 0).await;
}

/// A guest service whose answers never end, and how many connections to it are open: `/hang` never answers, `/stream`
/// sends one chunk and holds, `/flood` sends chunks for as long as they are taken.
async fn slow_guest() -> (u16, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let count = open.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = count.clone();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read_u8().await {
                        Ok(c) => head.push(c),
                        Err(_) => break,
                    }
                }
                let start = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n";
                if head.starts_with(b"GET /stream") {
                    let _ = s.write_all(start.as_bytes()).await;
                } else if head.starts_with(b"GET /flood") {
                    let _ = s.write_all(start.as_bytes()).await;
                    let chunk = format!("10000\r\n{}\r\n", "x".repeat(0x10000));
                    while s.write_all(chunk.as_bytes()).await.is_ok() {}
                }
                while matches!(s.read(&mut [0; 1024]).await, Ok(n) if n > 0) {}
                count.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, open)
}

/// A revocation ends what it catches midway, on either listener, and frees its tunnel: a request the guest has not
/// answered is `403` without a session cookie, a streaming response ends in an error (never as if it were complete),
/// and so does one whose client stopped reading.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_an_endpoint_ends_requests_in_flight_and_frees_their_tunnels() {
    let Ep { e, ca, port, .. } = ep_env();
    let svc = guest_service().await;
    let id = create_open(&e).await;
    let tok_kept = open_private(&e, &id, svc).await;
    let mut kept = wss(port, &ca.der, &format!("/ws?_token={tok_kept}"))
        .await
        .unwrap();
    assert_eq!(echo(&mut kept, "before").await, "echo:before");
    for public in [false, true] {
        let (slow, open) = slow_guest().await;
        let (at, key) = if public {
            (open_public(&e, &id, slow).await, String::new())
        } else {
            (port, format!("?_token={}", open_private(&e, &id, slow).await))
        };
        let get = |pq: String| {
            hyper::Request::builder()
                .uri(pq)
                .header("host", format!("localhost:{at}"))
                .body(Empty::<Bytes>::new())
                .unwrap()
        };
        let mut hung = https_conn(at, &ca.der).await;
        let hang = tokio::spawn(hung.send_request(get(format!("/hang{key}"))));
        let mut c1 = https_conn(at, &ca.der).await;
        let mut streaming = c1.send_request(get(format!("/stream{key}"))).await.unwrap();
        assert_eq!(streaming.status(), StatusCode::OK);
        let first = streaming.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"hello");
        // Its body is never read: the proxy's writes to this client block.
        let mut c2 = https_conn(at, &ca.der).await;
        let stalled = c2.send_request(get(format!("/flood{key}"))).await.unwrap();
        assert_eq!(stalled.status(), StatusCode::OK);
        until("all three reached the guest", || open.load(Ordering::SeqCst) == 3).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(e.mgr.endpoints.tunnels_in_use(&id), 4);

        let (s, v) = revoke(&e, &id, slow, if public { "?public=true" } else { "" }).await;
        assert_eq!((s, v), (StatusCode::OK, revoked_json(slow, public, true)));
        until("the guest's connections are closed", || {
            open.load(Ordering::SeqCst) == 0
        })
        .await;
        until("only the other port's tunnel is left", || {
            e.mgr.endpoints.tunnels_in_use(&id) == 1
        })
        .await;
        let hang = tokio::time::timeout(Duration::from_secs(3), hang)
            .await
            .expect("the hung request ended")
            .unwrap();
        match hang {
            // A public connection is closed as a whole.
            Err(_) if public => {}
            Ok(r) => {
                assert_eq!(r.status(), StatusCode::FORBIDDEN);
                assert_eq!(set_cookies(r.headers()).len(), 0);
            }
            Err(err) => panic!("{err}"),
        }
        let rest = tokio::time::timeout(Duration::from_secs(3), streaming.into_body().collect())
            .await
            .expect("the stream ended");
        assert!(rest.is_err(), "a cut body looked complete");
        until("the cut stream's connection is closed", || c1.is_closed()).await;
        drop(stalled);
        assert_eq!(echo(&mut kept, "after").await, "echo:after");
    }
}

/// `DELETE .../endpoints/{port}`: `lifetime` on open; idempotent in every state but `destroyed`; a name in place of the
/// id; `404` for what does not exist (no lock entry made for it); whatever is wrong with the port or the query is a
/// JSON `invalid_input`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoint_revocation_answers_every_state_and_refuses_bad_input() {
    let Ep { e, .. } = ep_env();
    let id = create_open(&e).await;
    for public in [false, true] {
        let (s, v) = endpoint(&e, &id, 8931, public).await;
        assert_eq!(
            (s, v["lifetime"].as_str()),
            (StatusCode::OK, Some("until_stopped"))
        );
        assert!(v.get("expires_at").is_none(), "{v}");
    }
    // Bad input revokes nothing.
    let path = |p: &str| format!("/v1/sandboxes/{id}/endpoints/{p}");
    for bad in [
        "0",
        "65536",
        "99999999999999999999",
        "+80",
        "-1",
        "abc",
        "80a",
        "8931%20",
        "%2B80",
        "%ff",
        "8931?public=1",
        "8931?public=",
        "8931?public",
        "8931?public=TRUE",
        "8931?public=true&public=true",
        "8931?public=false&public=true",
        "8931?force=true",
        "8931?public=true&x=1",
        "8931?public=%ff",
        "8931?%ff",
    ] {
        let (s, v) = call(&e.app, "DELETE", &path(bad), None).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_input")),
            "{bad}: {v}"
        );
        assert!(v["error"]["message"].is_string(), "{bad}: {v}");
    }
    assert_eq!(e.mgr.endpoints.counts(), (1, 1));
    // Without the token: 401, and nothing is revoked.
    let (s, _, _) = call_raw(&e.app, "DELETE", &path("8931"), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(e.mgr.endpoints.counts(), (1, 1));
    // By name.
    let (s, v) = call(
        &e.app,
        "PATCH",
        &format!("/v1/sandboxes/{id}"),
        Some(json!({"name": "preview"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        revoke(&e, "preview", 8931, "?public=true").await,
        (StatusCode::OK, revoked_json(8931, true, true))
    );
    assert_eq!(e.mgr.endpoints.counts(), (1, 0));
    assert_eq!(
        revoke(&e, "preview", 8931, "").await,
        (StatusCode::OK, revoked_json(8931, false, true))
    );
    assert_eq!(e.mgr.endpoints.counts(), (0, 0));
    // Every state of an existing sandbox.
    for state in ["starting", "running", "stopping", "stopped", "failed"] {
        e.mgr.db().set_state(&id, state).unwrap();
        for (query, public) in [("", false), ("?public=true", true)] {
            assert_eq!(
                revoke(&e, &id, 8931, query).await,
                (StatusCode::OK, revoked_json(8931, public, false)),
                "{state}"
            );
        }
    }
    e.mgr.db().set_state(&id, "running").unwrap();
    // Really stopped: its endpoints went with it.
    open_private(&e, &id, 8931).await;
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        revoke(&e, &id, 8931, "").await,
        (StatusCode::OK, revoked_json(8931, false, false))
    );
    // Destroyed while the revoke waits for the sandbox's lock.
    let late = create_running(&e).await;
    let held = e.mgr.lock_sandbox(&late).await;
    let mgr = e.mgr.clone();
    let id2 = late.clone();
    let waiting = tokio::spawn(async move { mgr.revoke_endpoint(&id2, 8931, false, None).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished(), "it takes the sandbox's lock");
    e.mgr.db().set_state(&late, "destroyed").unwrap();
    drop(held);
    assert!(matches!(
        waiting.await.unwrap(),
        Err(crate::manager::Fail::NotFound(_))
    ));
    // Unknown, destroyed, and a name nobody has.
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    let locks = e.mgr.lock_entries();
    for gone in [id.as_str(), late.as_str(), "sbx_00000000000000ff", "preview"] {
        let (s, v) = revoke(&e, gone, 8931, "").await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{gone}: {v}"
        );
    }
    assert_eq!(
        e.mgr.lock_entries(),
        locks,
        "no lock entry for what does not exist"
    );
}

/// Nothing to revoke is no error, whatever would refuse to open: `closed` inbound, or a daemon without endpoints.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_where_no_endpoint_can_be_opened_is_a_no_op() {
    let e = env();
    assert!(!e.mgr.endpoints.enabled());
    let id = create_running(&e).await;
    let Ep { e: with_tls, .. } = ep_env();
    let body = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": "closed"});
    let (_, v) = call(&with_tls.app, "POST", "/v1/sandboxes", Some(body)).await;
    let closed = v["id"].as_str().unwrap().to_string();
    wait_state(&with_tls, &closed, "running").await;
    for (e, id) in [(&e, &id), (&with_tls, &closed)] {
        for (query, public) in [("", false), ("?public=true", true)] {
            assert_eq!(
                revoke(e, id, 8931, query).await,
                (StatusCode::OK, revoked_json(8931, public, false))
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_certificate_reloads_without_dropping_a_websocket() {
    let Ep {
        e,
        ca,
        port,
        cert,
        key,
        _tls,
    } = ep_env();
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (_, v) = endpoint(&e, &id, svc, false).await;
    let tok = token_of(v["url"].as_str().unwrap());
    let mut ws = wss(port, &ca.der, &format!("/ws?_token={tok}")).await.unwrap();
    assert_eq!(echo(&mut ws, "before").await, "echo:before");
    let resolver = e.mgr.endpoints.resolver().unwrap().clone();
    let old = resolver.current().unwrap();
    assert!(
        !resolver.reload(false).unwrap(),
        "unchanged files are not reloaded"
    );
    // A renewal writes new files; SIGHUP (or the 60 s mtime recheck) loads them.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let new_der = issue(&ca, &cert, &key, 2);
    assert!(resolver.reload(false).unwrap(), "changed files are reloaded");
    e.mgr.endpoints.reload_tls();
    let now = resolver.current().unwrap();
    assert_ne!(old.cert[0].as_ref(), now.cert[0].as_ref());
    let tls = tls_to(port, &ca.der).await;
    let served = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
    assert_eq!(served, new_der, "new handshakes get the renewed certificate");
    assert_eq!(
        echo(&mut ws, "after").await,
        "echo:after",
        "the open WebSocket survived the reload"
    );
    // #77 #4: a key that is not the certificate's (a reload between the renewal's two renames) keeps the old pair.
    issue(&ca, &cert, &key, 3);
    std::fs::write(&key, rcgen::KeyPair::generate().unwrap().serialize_pem()).unwrap();
    let err = resolver.reload(true).unwrap_err();
    assert!(err.contains("does not belong"), "{err}");
    assert_eq!(resolver.current().unwrap().cert[0].as_ref(), now.cert[0].as_ref());
    let tls = tls_to(port, &ca.der).await;
    let served = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
    assert_eq!(served, new_der, "the old, matching pair is still served");
    // A broken renewal keeps the old certificate.
    std::fs::write(&cert, b"not a certificate").unwrap();
    assert!(resolver.reload(true).is_err());
    assert_eq!(resolver.current().unwrap().cert[0].as_ref(), now.cert[0].as_ref());
    let (s, _) = https_get(port, &ca.der, &format!("/healthz?_token={tok}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
}

/// #77 #2: one sandbox has at most its tunnel budget open at once; an upgraded WebSocket keeps its tunnel (and its
/// connection's listener permit) until it closes; the one over the budget is 503, and closing one frees a slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sandbox_tunnel_budget_holds_open_websockets_and_refuses_one_more() {
    const CAP: usize = 3;
    let Ep { e, ca, port, .. } = ep_env();
    e.mgr.endpoints.set_sandbox_tunnel_cap(CAP);
    let svc = guest_service().await;
    let id = create_running(&e).await;
    let (s, v) = endpoint(&e, &id, svc, false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok = token_of(v["url"].as_str().unwrap());
    let ws_pq = format!("/ws?_token={tok}");
    let mut open = vec![];
    for i in 0..CAP {
        let mut ws = wss(port, &ca.der, &ws_pq).await.unwrap();
        assert_eq!(echo(&mut ws, &format!("n{i}")).await, format!("echo:n{i}"));
        open.push(ws);
    }
    // Upgraded: the WebSockets still hold their tunnels after the 101 hand-off.
    assert_eq!(e.mgr.endpoints.tunnels_in_use(&id), CAP);
    // cap + 1: refused with 503 (a WebSocket and a plain request alike), before any vsock connection is spent.
    let err = wss(port, &ca.der, &ws_pq).await.unwrap_err();
    assert!(err.contains("503"), "{err}");
    let (s, h, b) = https_req(port, &ca.der, &format!("/healthz?_token={tok}"), &[]).await;
    assert_eq!(
        (s, b.as_str(), h.get_all("set-cookie").iter().count()),
        (StatusCode::SERVICE_UNAVAILABLE, "", 0),
        "the proxy's own 503 never sets the session cookie"
    );
    // The open ones keep working.
    for (i, ws) in open.iter_mut().enumerate() {
        assert_eq!(echo(ws, &format!("still{i}")).await, format!("echo:still{i}"));
    }
    // Closing one frees exactly one slot.
    let mut first = open.remove(0);
    first.close(None).await.unwrap();
    while let Some(Ok(_)) = first.next().await {}
    // The client lets go of its socket after the close handshake (until then the splice waits for its EOF).
    drop(first);
    let t = Instant::now();
    while e.mgr.endpoints.tunnels_in_use(&id) >= CAP {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "a closed WebSocket kept its tunnel"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut again = wss(port, &ca.der, &ws_pq).await.unwrap();
    assert_eq!(echo(&mut again, "again").await, "echo:again");
    assert_eq!(e.mgr.endpoints.tunnels_in_use(&id), CAP);
    // A plain request's tunnel is released once its body is done.
    drop(again);
    let t = Instant::now();
    loop {
        let (s, _) = https_get(port, &ca.der, &format!("/healthz?_token={tok}"), &[]).await;
        if s == StatusCode::OK {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "{s}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let t = Instant::now();
    while e.mgr.endpoints.tunnels_in_use(&id) > CAP - 1 {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "a finished request kept its tunnel"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Revoked with the sandbox: its budget goes with it.
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(e.mgr.endpoints.tunnels_in_use(&id), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpoints_without_configuration_are_503() {
    let e = env();
    let id = create_running(&e).await;
    let (s, v) = endpoint(&e, &id, 8080, false).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("endpoint_unconfigured")),
        "{v}"
    );
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["endpoints_enabled"], false);
    // Configured, but no certificate loaded yet: 503 too, never a URL.
    let tls = tempfile::tempdir().unwrap();
    let (c, k) = (tls.path().join("cert.pem"), tls.path().join("key.pem"));
    let e = env_with(move |cfg| {
        cfg.endpoint_host = Some("localhost".into());
        cfg.endpoint_cert = c;
        cfg.endpoint_key = k;
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    e.mgr.endpoints.spawn_private(l);
    let id = create_running(&e).await;
    let (s, v) = endpoint(&e, &id, 8080, false).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("endpoint_unconfigured")),
        "{v}"
    );
    assert!(v["error"]["message"].as_str().unwrap().contains("certificate"));
}

// ---- Phase 5f: balloon page-cache reclaim ----

/// A 1 GiB guest (create_running's size) holding 800 MiB of clean cache: its pulse targets 488 MiB, 438 of it cache.
fn cached_1g() -> crate::backend::BalloonStats {
    let m = crate::config::MIB;
    crate::backend::BalloonStats {
        total_memory: 1000 * m,
        available_memory: 900 * m,
        free_memory: 50 * m,
        disk_caches: 800 * m,
        ..Default::default()
    }
}

fn reclaim_env(hold_ms: u64) -> Env {
    env_with(move |c| {
        c.balloon_reclaim_enabled = true;
        c.balloon_reclaim_hold_ms = hold_ms;
        c.balloon_reclaim_cooldown_s = 0;
    })
}

/// `id`, running, as if (re)started `by_s` seconds ago, and idle: its boot lets go of the sandbox lock only a moment
/// after the row says `running`, and a reclaim tick passes over a busy sandbox.
async fn restarted_ago(e: &Env, id: &str, by_s: i64) {
    drop(e.mgr.hold_lock(id).await);
    e.mgr.db().set_started_at(id, crate::db::now() - by_s).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn balloon_tick_pulses_old_idle_running_sandboxes_and_always_deflates() {
    let e = reclaim_env(400);
    let id = create_running(&e).await;
    e.backend.balloon.set_stats(&id, cached_1g());
    // Plenty of memory: off, nothing read.
    let r = e.mgr.balloon_tick().await;
    assert!(!r.active && r.pulsed.is_empty());
    // Under pressure, but just (re)started: left alone for SBX_BALLOON_RECLAIM_MIN_AGE_S.
    e.probe.mem.store(20_000, Ordering::SeqCst);
    let r = e.mgr.balloon_tick().await;
    assert!(r.active && r.pulsed.is_empty(), "{r:?}");
    assert!(e.backend.balloon.sets(&id).is_empty());
    restarted_ago(&e, &id, 120).await;
    let r = e.mgr.balloon_tick().await;
    assert_eq!(r.pulsed, vec![id.clone()]);
    assert_eq!(e.backend.balloon.sets(&id), vec![488, 0]);
    assert_eq!(e.backend.balloon.get(&id).unwrap().stats.actual_mib, 0);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["ok"], true, "reclaim never touches ok: {h}");
    assert_eq!(h["balloon_reclaim_enabled"], true);
    assert_eq!(h["balloon_reclaim_active"], true);
    assert_eq!(h["balloon_reclaim_pulses_total"], 1);
    assert_eq!(h["balloon_reclaim_reclaimed_mib_total"], 438);
    assert_eq!(h["balloon_reclaim_errors_total"], 0);
    // Its sandbox lock is held (stop/destroy/save/resume): skipped.
    e.backend.balloon.set_stats(&id, cached_1g());
    {
        let _g = e.mgr.hold_lock(&id).await;
        let r = e.mgr.balloon_tick().await;
        assert!(r.pulsed.is_empty(), "{r:?}");
    }
    assert_eq!(e.mgr.balloon_tick().await.pulsed, vec![id.clone()]);
    // Back at SBX_BALLOON_RECLAIM_HIGH_MIB: off again.
    e.probe.mem.store(40_000, Ordering::SeqCst);
    assert!(!e.mgr.balloon_tick().await.active);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["balloon_reclaim_active"], false);
    assert_eq!(h["balloon_reclaim_pulses_total"], 2);
    // A stopped sandbox is never a candidate.
    e.probe.mem.store(20_000, Ordering::SeqCst);
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(e.mgr.balloon_tick().await.pulsed.is_empty());
    assert_eq!(e.mgr.balloon.in_flight(), 0);
}

/// Runs one reclaim tick in the background and waits until its pulse on `id` has inflated (the mock never reaches the
/// target, so it holds until cancelled or `hold_ms`).
async fn pulse_in_flight(e: &Env, id: &str) -> tokio::task::JoinHandle<crate::balloon::TickReport> {
    e.backend.balloon.inflate_pct.store(0, Ordering::SeqCst);
    e.backend.balloon.set_stats(id, cached_1g());
    restarted_ago(e, id, 120).await;
    e.probe.mem.store(20_000, Ordering::SeqCst);
    let mgr = e.mgr.clone();
    let task = tokio::spawn(async move { mgr.balloon_tick().await });
    let t = Instant::now();
    while e.backend.balloon.sets(id).is_empty() {
        assert!(t.elapsed() < Duration::from_secs(5), "no pulse started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(e.mgr.balloon.in_flight(), 1);
    task
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warm_save_cancels_and_deflates_a_pulse_before_it_freezes_the_guest() {
    let e = reclaim_env(20_000);
    let id = create_running(&e).await;
    let task = pulse_in_flight(&e, &id).await;
    let t = Instant::now();
    let (s, v) = save(&e, "w5f", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["frozen"], true, "{v}");
    assert!(
        t.elapsed() < Duration::from_secs(10),
        "the save never waited out the 20 s hold: {:?}",
        t.elapsed()
    );
    assert_eq!(
        e.backend.balloon.sets(&id),
        vec![488, 0],
        "deflated before the freeze"
    );
    assert_eq!(e.backend.balloon.get(&id).unwrap().stats.actual_mib, 0);
    let r = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.pulsed, vec![id.clone()]);
    assert_eq!(e.mgr.balloon.in_flight(), 0);
    assert!(
        !e.mgr.balloon.is_frozen(&id),
        "the freeze guard is gone after the save"
    );
    // The sandbox is unharmed and can be pulsed again later.
    e.backend.balloon.inflate_pct.store(100, Ordering::SeqCst);
    e.backend.balloon.set_stats(&id, cached_1g());
    assert_eq!(e.mgr.balloon_tick().await.pulsed, vec![id.clone()]);
    assert_eq!(e.backend.balloon.sets(&id), vec![488, 0, 488, 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_and_destroy_cancel_a_pulse_in_flight() {
    for action in ["stop", "destroy"] {
        let e = reclaim_env(20_000);
        let id = create_running(&e).await;
        let task = pulse_in_flight(&e, &id).await;
        let t = Instant::now();
        let (s, v) = if action == "stop" {
            call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await
        } else {
            call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await
        };
        assert!(s.is_success(), "{action}: {s} {v}");
        let r = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.pulsed, vec![id.clone()], "{action}");
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "{action}: {:?}",
            t.elapsed()
        );
        assert_eq!(e.mgr.balloon.in_flight(), 0, "{action}");
        assert_eq!(
            e.mgr.balloon.counters.errors_total.load(Ordering::SeqCst),
            0,
            "{action}: a VMM gone mid-pulse is no error"
        );
    }
}

/// #554 P1-1: a balloon a failed deflate left inflated is deflated before a warm save freezes the guest; while that
/// deflate keeps failing the save is a `503` and the guest is never frozen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warm_save_fails_closed_while_the_balloon_will_not_deflate() {
    let e = reclaim_env(400);
    let id = create_running(&e).await;
    e.backend.balloon.set_stats(&id, cached_1g());
    restarted_ago(&e, &id, 120).await;
    e.probe.mem.store(20_000, Ordering::SeqCst);
    e.backend.balloon.fail_deflates.store(2, Ordering::SeqCst);
    assert_eq!(e.mgr.balloon_tick().await.pulsed, vec![id.clone()]);
    assert!(e.mgr.balloon.needs_deflate(&id));
    assert!(
        e.backend.balloon.get(&id).unwrap().stats.actual_mib > 0,
        "left inflated"
    );
    // Still failing: refused, nothing frozen, nothing saved.
    e.backend.balloon.fail_deflates.store(2, Ordering::SeqCst);
    let (s, v) = save(&e, "w5f-closed", &id).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("was not frozen"),
        "{v}"
    );
    let (_, l) = call(&e.app, "GET", "/v1/warm-bases", None).await;
    assert!(!l.to_string().contains("w5f-closed"), "{l}");
    assert!(e.backend.balloon.get(&id).unwrap().stats.actual_mib > 0);
    assert!(!e.mgr.balloon.is_frozen(&id));
    // The deflate works again: deflated first, then frozen and saved.
    let (s, v) = save(&e, "w5f-closed", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["frozen"], true, "{v}");
    assert_eq!(e.backend.balloon.get(&id).unwrap().stats.actual_mib, 0);
    assert!(!e.mgr.balloon.needs_deflate(&id));
    assert_eq!(e.backend.balloon.sets(&id).last(), Some(&0));
}
