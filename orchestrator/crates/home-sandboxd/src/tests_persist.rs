//! OSS Phase 2 tests against the mock backend: persistent sandboxes (journaled upper, delete guard, kill / unclean
//! exit / graceful stop semantics, `needs_fsck` and the unprivileged `e2fsck` on resume, the clean `SIGTERM`
//! shutdown, the startup reconcile), the persistent ceiling, the `.store/<sha256>.erofs` base pins and their alias
//! rules, names and labels (`PATCH`, lookup by name on every route, list filters), the `count` superset, SSE `exec`,
//! the optional `thread`, and the additive SQLite migration.

use crate::config::Config;
use crate::db::{now, Db, Row};
use crate::net::tests::Recorder;
use crate::storage;
use crate::tests::*;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const GIB: u64 = 1 << 30;

fn body(extra: Value) -> Value {
    let mut b = json!({"image": "smoke-docker", "thread": "thr_p", "vcpu": 1, "mem_mib": 512, "disk_gib": 4});
    if let (Some(o), Some(x)) = (b.as_object_mut(), extra.as_object()) {
        for (k, v) in x {
            o.insert(k.clone(), v.clone());
        }
    }
    b
}

/// Create a sandbox with `body(extra)` and wait until it runs.
async fn create_ok(e: &Env, extra: Value) -> String {
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body(extra))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    id
}

fn row(e: &Env, id: &str) -> Row {
    e.mgr.db().get(id).unwrap().unwrap()
}

async fn kill(e: &Env, id: &str) {
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
}

/// Wait (DB) until `id` is in `state`.
async fn wait_db_state(e: &Env, id: &str, state: &str) {
    let t = Instant::now();
    while row(e, id).state != state {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "never {state}: {:?}",
            row(e, id)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn err(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

fn smoke_sha(e: &Env) -> String {
    storage::sha256_file(&e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap()
}

fn read_upper(e: &Env, id: &str, off: u64, n: usize) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    let mut b = vec![0u8; n];
    std::fs::File::open(upper_of(e, id))
        .unwrap()
        .read_exact_at(&mut b, off)
        .unwrap();
    b
}

/// A row put straight into the state DB with its upper dir, last changed `age` seconds ago.
fn put_row(e: &Env, n: u64, state: &str, persistent: bool, age: i64) -> String {
    let id = format!("sbx_{n:016x}");
    let r = Row {
        id: id.clone(),
        thread: "thr_persist".into(),
        project: None,
        image: "smoke-docker".into(),
        state: state.into(),
        vcpu: 1,
        mem_mib: 512,
        disk_gib: 4,
        ip: None,
        cid: None,
        tap: None,
        pid: None,
        created_at: now() - age,
        started_at: None,
        error: None,
        base: None,
        base_sha256: None,
        ttl_s: None,
        inbound: "home-only".into(),
        isolated: false,
        expired_at: None,
        upper_alloc_bytes: Some(4096),
        persistent,
        needs_fsck: false,
        name: None,
        labels: BTreeMap::new(),
        scrub_targets: String::new(),
    };
    e.mgr.db().insert(&r).unwrap();
    e.mgr.db().set_updated_at(&id, now() - age).unwrap();
    std::fs::create_dir_all(e.cfg.vms_dir.join(&id)).unwrap();
    std::fs::write(upper_of(e, &id), b"kept").unwrap();
    id
}

// ---- Persistence & crash recovery ----

/// A persistent create gets a journaled upper, its base pinned in `.store` before it boots, no TTL; `DELETE` without
/// `force` is `409 persistent_sandbox` and stops nothing; `force` destroys it and frees its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_create_is_journaled_pinned_and_delete_guarded() {
    let e = env();
    let id = create_ok(&e, json!({"persistent": true, "name": "keeper"})).await;
    let calls = e.runner.calls();
    let mkfs: Vec<&String> = calls.iter().filter(|c| c.starts_with("mkfs.ext4 ")).collect();
    assert_eq!(mkfs.len(), 1, "{calls:?}");
    assert!(
        mkfs[0].starts_with("mkfs.ext4 -q -F -m 0 -O has_journal -J size=16 -L sbx-upper "),
        "{}",
        mkfs[0]
    );
    let r = row(&e, &id);
    let sha = smoke_sha(&e);
    assert!(r.persistent && !r.needs_fsck);
    assert_eq!(r.base_sha256.as_deref(), Some(sha.as_str()));
    assert_eq!(r.ttl_s, None, "no default TTL for a persistent sandbox");
    let pinned = e.cfg.bases_dir.join(format!(".store/{sha}.erofs"));
    assert!(std::fs::symlink_metadata(&pinned).unwrap().is_file());
    {
        use std::os::unix::fs::MetadataExt;
        let (a, b) = (
            std::fs::metadata(&pinned).unwrap(),
            std::fs::metadata(e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap(),
        );
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "a hard link on one file system"
        );
    }
    // The pin counts once in tier 2 (same inode).
    let (_, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(
        (v["persistent"].as_bool(), v["name"].as_str()),
        (Some(true), Some("keeper")),
        "{v}"
    );
    // An ephemeral upper is journaled the same way.
    let eph = create_ok(&e, json!({})).await;
    assert!(e.runner.calls().iter().any(|c| c
        .starts_with("mkfs.ext4 -q -F -m 0 -O has_journal -J size=16 -L sbx-upper ")
        && c.contains(&eph)));
    for uri in [
        format!("/v1/sandboxes/{id}"),
        format!("/v1/sandboxes/{id}?force=false"),
    ] {
        let (s, v) = call(&e.app, "DELETE", &uri, None).await;
        assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "persistent_sandbox"), "{v}");
    }
    assert_eq!(row(&e, &id).state, "running", "nothing was stopped");
    // By name, with force.
    let (s, v) = call(&e.app, "DELETE", "/v1/sandboxes/keeper?force=true", None).await;
    assert_eq!((s, v["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{v}");
    assert_eq!(row(&e, &id).state, "destroyed");
    assert!(!upper_of(&e, &id).exists());
    // The name is free again.
    let again = create_ok(&e, json!({"name": "keeper"})).await;
    assert_ne!(again, id);
    // An ephemeral one needs no force.
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{eph}"), None).await;
    assert_eq!(s, StatusCode::OK);
}

/// `reapable`, the eviction candidates and `evictable_total` leave persistent rows out: the watchdog reaps and the
/// proactive tier-2 pass evicts the ephemeral ones only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ttl_reap_and_tier2_eviction_skip_persistent_rows() {
    // Reaping.
    let e = env();
    let day = 86_400;
    let p = put_row(&e, 0xa1, "stopped", true, 30 * day);
    let pf = put_row(&e, 0xa2, "failed", true, 30 * day);
    let s = put_row(&e, 0xa3, "stopped", false, 30 * day);
    let f = put_row(&e, 0xa4, "failed", false, 30 * day);
    assert_eq!(e.mgr.db().reapable(now(), now()).unwrap(), [s.clone(), f.clone()]);
    let cands: Vec<String> = e
        .mgr
        .db()
        .oldest_stopped(u32::MAX)
        .unwrap()
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    assert_eq!(cands, std::slice::from_ref(&s));
    assert!(
        !e.mgr.db().expire_and_destroy(&p, None).unwrap(),
        "never a persistent row"
    );
    e.mgr.watchdog_tick().await;
    for id in [&s, &f] {
        assert_eq!(row(&e, id).state, "destroyed", "{id}");
    }
    for id in [&p, &pf] {
        let r = row(&e, id);
        assert!(r.state != "destroyed" && r.expired_at.is_none(), "{r:?}");
    }
    assert!(upper_of(&e, &p).is_file());
    // A persistent sandbox's own ttl_s only stops it: the reaper never touches it afterwards.
    let (st, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{p}"), None).await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Proactive tier-2 eviction: a 100 GiB pool, tier 2 = 50 GiB, high 50% (25 GiB) -> low 10% (5 GiB).
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = 50.0;
        c.tier2_evict_high_pct = 50.0;
        c.tier2_evict_low_pct = 10.0;
    });
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    let p = put_row(&e, 0xb1, "stopped", true, 9000);
    let s = put_row(&e, 0xb2, "stopped", false, 10);
    let fake = |id: &str, b: u64| e.mgr.fake_allocated.lock().unwrap().insert(id.to_string(), b);
    fake(&p, 20 * GIB);
    fake(&s, 10 * GIB);
    // 30 GiB > 25: only the ephemeral one is a candidate (the oldest, persistent, one is never touched).
    assert_eq!(e.mgr.proactive_tier2_evict(100 << 30), 1);
    assert_eq!(row(&e, &s).state, "destroyed");
    assert_eq!(row(&e, &p).state, "stopped");
    // Only persistent rows over the watermark: infeasible, nothing evicted (evictable_total excludes them).
    let p2 = put_row(&e, 0xb3, "stopped", true, 9000);
    fake(&p2, 10 * GIB);
    assert_eq!(e.mgr.proactive_tier2_evict(100 << 30), 0);
    assert!(e.mgr.proactive_infeasible_logged.load(Ordering::SeqCst));
    for id in [&p, &p2] {
        assert_eq!(row(&e, id).state, "stopped");
        assert!(upper_of(&e, id).is_file());
    }
}

/// `kill`, an OOM kill and a SIGTERM from outside a unit stop leave a persistent sandbox `stopped` with `needs_fsck`
/// and its upper (never `failed`); the next resume clears the flag.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_oom_and_unclean_exit_leave_persistent_stopped_with_needs_fsck() {
    let e = env();
    let id = create_ok(&e, json!({"persistent": true})).await;
    scribble(&e, &id, &[(8192, b"precious".to_vec())]);
    kill(&e, &id).await;
    let r = row(&e, &id);
    assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", true));
    assert_eq!(read_upper(&e, &id, 8192, 8), b"precious");
    // Resume: e2fsck (none configured here: a pass) clears the flag first.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &id, "running").await;
    assert!(!row(&e, &id).needs_fsck);
    // OOM: the VMM dies of SIGKILL on its own.
    e.backend.die_of(&id, libc::SIGKILL);
    wait_db_state(&e, &id, "stopped").await;
    let r = row(&e, &id);
    assert!(r.needs_fsck, "{r:?}");
    assert_eq!(r.error.as_deref(), Some("VM exited"));
    assert_eq!(read_upper(&e, &id, 8192, 8), b"precious");
    // A SIGTERM from someone else: `failed` for an ephemeral sandbox (#271 m-A), `stopped` + needs_fsck here.
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_state(&e, &id, "running").await;
    e.backend.die_of(&id, libc::SIGTERM);
    let t = Instant::now();
    while row(&e, &id).state != "stopped" {
        assert_ne!(row(&e, &id).state, "failed");
        assert!(t.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = row(&e, &id);
    assert!(r.needs_fsck);
    assert!(r.error.as_deref().unwrap().contains("SIGTERM"), "{r:?}");
    assert!(upper_of(&e, &id).is_file());
    assert!(e
        .mgr
        .db()
        .reapable(now() + 1_000_000, now() + 1_000_000)
        .unwrap()
        .is_empty());
}

/// A graceful stop whose guest powers off in time is clean (`needs_fsck = 0`); one that had to be killed is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_stop_is_clean_only_when_the_guest_powers_off() {
    let e = env();
    let id = create_ok(&e, json!({"persistent": true})).await;
    let app = e.app.clone();
    let path = format!("/v1/sandboxes/{id}/stop");
    let t = tokio::spawn(async move { call(&app, "POST", &path, None).await });
    wait_db_state(&e, &id, "stopping").await;
    // The mock guest acknowledges Shutdown but its "VMM" never exits by itself: it powers off now.
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.backend.die_of(&id, 0);
    let (s, v) = t.await.unwrap();
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    let r = row(&e, &id);
    assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", false));
    // Resume, then a stop the guest never completes: killed after the 10 s window, needs_fsck.
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_state(&e, &id, "running").await;
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    assert!(row(&e, &id).needs_fsck);
}

fn prow(id: &str, state: &str, persistent: bool, needs_fsck: bool) -> Row {
    Row {
        id: id.into(),
        thread: "thr_x".into(),
        project: None,
        image: "smoke-docker".into(),
        state: state.into(),
        vcpu: 1,
        mem_mib: 512,
        disk_gib: 4,
        ip: None,
        cid: None,
        tap: None,
        pid: None,
        created_at: now() - 60,
        // Booted (Step 4 P2-6: a persistent row that never did is `failed` by the reconcile).
        started_at: Some(now() - 60),
        error: None,
        base: None,
        base_sha256: None,
        ttl_s: None,
        inbound: "home-only".into(),
        isolated: false,
        expired_at: None,
        upper_alloc_bytes: None,
        persistent,
        needs_fsck,
        name: None,
        labels: BTreeMap::new(),
        scrub_targets: String::new(),
    }
}

/// Startup reconcile: persistent live / failed rows become `stopped` + `needs_fsck` with their upper; persistent
/// stopped rows keep their flag; a missing upper is `failed` with an error, never forgotten; rebase leftovers are
/// settled; ephemeral live rows are still destroyed.
#[test]
fn reconcile_keeps_every_persistent_upper() {
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::tempdir().unwrap();
    let cfg = Config {
        run_dir: d.path().join("run"),
        vms_dir: d.path().join("vms"),
        ..Config::default()
    };
    let db = Db::open(&d.path().join("state.db")).unwrap();
    let ids: Vec<String> = (0xc1..=0xc8).map(|n| format!("sbx_{n:016x}")).collect();
    let [running, starting, stopping, failed, stopped_clean, stopped_dirty, missing, eph] =
        <[String; 8]>::try_from(ids.clone()).unwrap();
    for (id, state, p, nf) in [
        (&running, "running", true, false),
        (&starting, "starting", true, false),
        (&stopping, "stopping", true, false),
        (&failed, "failed", true, false),
        (&stopped_clean, "stopped", true, false),
        (&stopped_dirty, "stopped", true, true),
        (&missing, "running", true, false),
        (&eph, "running", false, false),
    ] {
        db.insert(&prow(id, state, p, nf)).unwrap();
        std::fs::create_dir_all(cfg.run_dir.join(id)).unwrap();
        std::fs::create_dir_all(cfg.vms_dir.join(id)).unwrap();
        if id != &missing {
            std::fs::write(cfg.vms_dir.join(id).join("upper.ext4"), format!("data of {id}")).unwrap();
        }
    }
    db.set_updated_at(&stopped_clean, now() - 5000).unwrap();
    // Rebase leftovers: a half-written `.new`, a `.bak` that is the only upper left, a `.bak` next to its upper.
    let vd = |id: &str| cfg.vms_dir.join(id);
    std::fs::write(vd(&running).join("upper.ext4.new"), b"half").unwrap();
    std::fs::rename(
        vd(&stopped_dirty).join("upper.ext4"),
        vd(&stopped_dirty).join("upper.ext4.bak"),
    )
    .unwrap();
    std::fs::write(vd(&stopped_clean).join("upper.ext4.bak"), b"old").unwrap();
    let r = Recorder::new();
    let rep = crate::reconcile::reconcile(&cfg, &db, &r).unwrap();
    assert_eq!(
        (rep.preserved_persistent, rep.persistent_failed, rep.rows),
        (6, 1, 1),
        "{rep:?}"
    );
    for id in [&running, &starting, &stopping, &failed] {
        let x = db.get(id).unwrap().unwrap();
        assert_eq!((x.state.as_str(), x.needs_fsck), ("stopped", true), "{id}");
        assert_eq!(
            std::fs::read(vd(id).join("upper.ext4")).unwrap(),
            format!("data of {id}").as_bytes()
        );
        let m = std::fs::metadata(vd(id).join("upper.ext4")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600, "{id}");
        assert_eq!(x.upper_alloc_bytes, Some(m.blocks() * 512), "{id}");
        assert!(!cfg.run_dir.join(id).exists(), "{id}");
    }
    assert!(!vd(&running).join("upper.ext4.new").exists());
    let c = db.get(&stopped_clean).unwrap().unwrap();
    assert_eq!(
        (c.state.as_str(), c.needs_fsck),
        ("stopped", false),
        "a clean stop stays clean"
    );
    assert!(!vd(&stopped_clean).join("upper.ext4.bak").exists());
    let dirty = db.get(&stopped_dirty).unwrap().unwrap();
    assert_eq!((dirty.state.as_str(), dirty.needs_fsck), ("stopped", true));
    assert_eq!(
        std::fs::read(vd(&stopped_dirty).join("upper.ext4")).unwrap(),
        format!("data of {stopped_dirty}").as_bytes(),
        "restored from .bak"
    );
    let m = db.get(&missing).unwrap().unwrap();
    assert_eq!((m.state.as_str(), m.needs_fsck), ("failed", true));
    assert_eq!(
        m.error.as_deref(),
        Some("upper disk missing on startup reconcile")
    );
    assert!(vd(&missing).is_dir(), "its dir is kept");
    let x = db.get(&eph).unwrap().unwrap();
    assert_eq!(x.state, "destroyed");
    assert!(!vd(&eph).exists());
    // Idempotent: nothing destroyed on a second run, every upper still there.
    let again = crate::reconcile::reconcile(&cfg, &db, &r).unwrap();
    assert_eq!((again.rows, again.preserved_persistent), (0, 6), "{again:?}");
    for id in [&running, &stopped_clean, &stopped_dirty] {
        assert!(vd(id).join("upper.ext4").is_file());
    }
}

/// Step 4 P2-6 / M2: a persistent row whose first boot never finished (`started_at` unset) becomes `failed` on the
/// startup reconcile whatever its state (never `stopped` + `needs_fsck`, which a resume would boot), its files kept;
/// an already-`failed` row keeps its original error across restarts, on this path and on the missing-upper one.
#[test]
fn reconcile_fails_unbooted_persistent_rows_and_keeps_their_first_error() {
    use crate::reconcile::FIRST_BOOT_UNFINISHED;
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::tempdir().unwrap();
    let cfg = Config {
        run_dir: d.path().join("run"),
        vms_dir: d.path().join("vms"),
        ..Config::default()
    };
    let db = Db::open(&d.path().join("state.db")).unwrap();
    let ids: Vec<String> = (0xd1..=0xd6).map(|n| format!("sbx_{n:016x}")).collect();
    let [starting, running, stopped, failed_unbooted, failed_missing, booted] =
        <[String; 6]>::try_from(ids.clone()).unwrap();
    let vd = |id: &str| cfg.vms_dir.join(id);
    for (id, state, booted_at, error, upper) in [
        (&starting, "starting", None, None, true),
        (&running, "running", None, None, true),
        (&stopped, "stopped", None, None, true),
        (
            &failed_unbooted,
            "failed",
            None,
            Some("restore failed: boom"),
            true,
        ),
        (
            &failed_missing,
            "failed",
            Some(now() - 60),
            Some("the original cause"),
            false,
        ),
        (&booted, "running", Some(now() - 60), None, true),
    ] {
        let mut r = prow(id, state, true, false);
        r.started_at = booted_at;
        r.error = error.map(str::to_string);
        db.insert(&r).unwrap();
        std::fs::create_dir_all(vd(id)).unwrap();
        if upper {
            std::fs::write(vd(id).join("upper.ext4"), format!("data of {id}")).unwrap();
        }
    }
    let r = Recorder::new();
    let rep = crate::reconcile::reconcile(&cfg, &db, &r).unwrap();
    assert_eq!(
        (rep.preserved_persistent, rep.persistent_failed, rep.rows),
        (1, 5, 0),
        "{rep:?}"
    );
    let check = |db: &Db| {
        for id in [&starting, &running, &stopped, &failed_unbooted] {
            let x = db.get(id).unwrap().unwrap();
            assert_eq!((x.state.as_str(), x.needs_fsck), ("failed", true), "{id}");
            let want = if id == &failed_unbooted {
                "restore failed: boom"
            } else {
                FIRST_BOOT_UNFINISHED
            };
            assert_eq!(x.error.as_deref(), Some(want), "{id}");
            assert!(x.started_at.is_none(), "{id}");
            let upper = vd(id).join("upper.ext4");
            assert_eq!(
                std::fs::read(&upper).unwrap(),
                format!("data of {id}").as_bytes(),
                "{id}: kept"
            );
            let m = std::fs::metadata(&upper).unwrap();
            assert_eq!(m.mode() & 0o777, 0o600, "{id}: root's again");
            assert_eq!(x.upper_alloc_bytes, Some(m.blocks() * 512), "{id}");
        }
        let m = db.get(&failed_missing).unwrap().unwrap();
        assert_eq!(
            (m.state.as_str(), m.error.as_deref()),
            ("failed", Some("the original cause")),
            "M2: never overwritten by \"upper disk missing\""
        );
        assert!(vd(&failed_missing).is_dir());
        let b = db.get(&booted).unwrap().unwrap();
        assert_eq!((b.state.as_str(), b.needs_fsck), ("stopped", true));
    };
    check(&db);
    // Idempotent: the same states and the same errors after another restart.
    let again = crate::reconcile::reconcile(&cfg, &db, &r).unwrap();
    assert_eq!(
        (again.preserved_persistent, again.persistent_failed, again.rows),
        (1, 5, 0),
        "{again:?}"
    );
    check(&db);
}

/// A stand-in `e2fsck` in a dir every uid can traverse (a root test run drops it to the fsck uid).
fn fsck_stub() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = d.path().join("e2fsck-stub");
    set_stub(&p, "exit 0");
    (d, p)
}

fn set_stub(p: &Path, body: &str) {
    let tmp = p.with_extension("new");
    write_script(&tmp, body);
    std::fs::rename(&tmp, p).unwrap();
}

/// Resume with `needs_fsck`: e2fsck exit 0..=3 clears the flag and boots; errors it leaves uncorrected (exit 4..=7) are
/// `409 upper_corrupt`, the row left `stopped` + `needs_fsck` and the upper intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_runs_e2fsck_and_never_loses_a_corrupt_upper() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let id = create_ok(&e, json!({"persistent": true})).await;
    put_superblock(&e, &id, 1, JOURNALED, 0);
    scribble(&e, &id, &[(4096, b"keep-me!".to_vec())]);
    kill(&e, &id).await;
    let resume = format!("/v1/sandboxes/{id}/resume");
    for bad in [
        "echo 'UNEXPECTED INCONSISTENCY; RUN fsck MANUALLY'; exit 4",
        "exit 5",
    ] {
        set_stub(&stub, bad);
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        assert_eq!(
            (s, err(&v)),
            (StatusCode::CONFLICT, "upper_corrupt"),
            "{bad}: {v}"
        );
        if bad.contains("UNEXPECTED") {
            assert!(
                v["error"]["message"].as_str().unwrap().contains("UNEXPECTED"),
                "{v}"
            );
        }
        let r = row(&e, &id);
        assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", true), "{bad}");
        assert_eq!(read_upper(&e, &id, 4096, 8), b"keep-me!", "{bad}");
    }
    set_stub(&stub, "exit 1");
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &id, "running").await;
    assert!(!row(&e, &id).needs_fsck);
    assert_eq!(read_upper(&e, &id, 4096, 8), b"keep-me!");
    // A clean stop never needs one: no e2fsck runs (a failing stub would refuse the resume).
    set_stub(&stub, "exit 8");
    let app = e.app.clone();
    let path = format!("/v1/sandboxes/{id}/stop");
    let t = tokio::spawn(async move { call(&app, "POST", &path, None).await });
    wait_db_state(&e, &id, "stopping").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.backend.die_of(&id, 0);
    assert_eq!(t.await.unwrap().0, StatusCode::OK);
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &id, "running").await;
}

/// `s_feature_compat` with `EXT4_FEATURE_COMPAT_HAS_JOURNAL`.
const JOURNALED: u32 = 4;

/// Give the mock's unformatted upper the superblock fields the daemon looks at.
fn put_superblock(e: &Env, id: &str, state: u16, compat: u32, errors: u32) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(upper_of(e, id))
        .unwrap();
    for (at, b) in [
        (0x38, &0xEF53u16.to_le_bytes()[..]),
        (0x3A, &state.to_le_bytes()[..]),
        (0x5C, &compat.to_le_bytes()[..]),
        (0x194, &errors.to_le_bytes()[..]),
    ] {
        f.write_all_at(b, 1024 + at).unwrap();
    }
}

/// `(runs, repairs, failures)` as `/v1/health` reports them.
async fn fsck_totals(e: &Env) -> (u64, u64, u64) {
    let (s, v) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let n = |k: &str| v[k].as_u64().unwrap_or_else(|| panic!("no {k}: {v}"));
    (
        n("fsck_runs_total"),
        n("fsck_repairs_total"),
        n("fsck_failures_total"),
    )
}

/// A graceful stop whose guest powers off by itself at once.
async fn stop_cleanly(e: &Env, id: &str) {
    let app = e.app.clone();
    let path = format!("/v1/sandboxes/{id}/stop");
    let t = tokio::spawn(async move { call(&app, "POST", &path, None).await });
    wait_db_state(e, id, "stopping").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.backend.die_of(id, 0);
    let (s, v) = t.await.unwrap();
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
}

/// An ephemeral sandbox is tracked like a persistent one: a kill, a stop its guest never completes and a VMM that
/// exits on its own set `needs_fsck`; a clean stop does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unclean_ephemeral_stops_need_an_fsck_and_clean_ones_do_not() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let id = create_ok(&e, json!({})).await;
    put_superblock(&e, &id, 1, JOURNALED, 0);
    let resume = format!("/v1/sandboxes/{id}/resume");
    let mut runs = 0;
    for how in ["kill", "timeout", "exit"] {
        match how {
            "kill" => kill(&e, &id).await,
            "timeout" => {
                let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
                assert_eq!(s, StatusCode::OK);
            }
            _ => {
                e.backend.die_of(&id, libc::SIGKILL);
                wait_db_state(&e, &id, "stopped").await;
            }
        }
        let r = row(&e, &id);
        assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", true), "{how}");
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{how}: {v}");
        wait_state(&e, &id, "running").await;
        assert!(!row(&e, &id).needs_fsck, "{how}");
        runs += 1;
        assert_eq!(fsck_totals(&e).await, (runs, 0, 0), "{how}");
    }
    stop_cleanly(&e, &id).await;
    assert!(!row(&e, &id).needs_fsck);
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(
        fsck_totals(&e).await,
        (runs, 0, 0),
        "a clean upper is not checked"
    );
}

/// An upper whose row is not flagged is checked by what its superblock says, and by nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_checks_an_unflagged_upper_by_its_superblock() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let id = create_ok(&e, json!({})).await;
    let resume = format!("/v1/sandboxes/{id}/resume");
    set_stub(&stub, "exit 1");
    // (s_state, s_feature_compat, s_error_count) -> whether e2fsck runs.
    let mut n = 0;
    for (state, compat, errors, checked) in [
        (1, JOURNALED, 0, false),
        (0, JOURNALED, 0, false),
        (1, 0, 0, false),
        (0, 0, 0, true),
        (3, JOURNALED, 0, true),
        (1, JOURNALED, 3796, true),
    ] {
        stop_cleanly(&e, &id).await;
        put_superblock(&e, &id, state, compat, errors);
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        wait_state(&e, &id, "running").await;
        n += u64::from(checked);
        assert_eq!(fsck_totals(&e).await, (n, n, 0), "{state} {compat} {errors}");
    }
}

/// An ephemeral upper `e2fsck` cannot repair ends the sandbox: `failed` with its upper kept, `409 snapshot_expired`,
/// and the same answer without another `e2fsck` from then on. The flag is set even where only the superblock told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unrepairable_ephemeral_upper_is_snapshot_expired() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let mut failures = 0;
    for bad in [
        "echo 'UNEXPECTED INCONSISTENCY; RUN fsck MANUALLY'; exit 4",
        "exit 6",
    ] {
        let id = create_ok(&e, json!({})).await;
        stop_cleanly(&e, &id).await;
        put_superblock(&e, &id, 2, 0, 9);
        scribble(&e, &id, &[(4096, b"evidence".to_vec())]);
        assert!(!row(&e, &id).needs_fsck);
        set_stub(&stub, bad);
        let resume = format!("/v1/sandboxes/{id}/resume");
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "snapshot_expired"), "{v}");
        let r = row(&e, &id);
        assert_eq!((r.state.as_str(), r.needs_fsck), ("failed", true), "{bad}");
        let why = r.error.unwrap();
        assert!(
            why.starts_with("upper filesystem corrupt (ext4 errors recorded): "),
            "{why}"
        );
        assert_eq!(read_upper(&e, &id, 4096, 8), b"evidence");
        failures += 1;
        assert_eq!(fsck_totals(&e).await, (failures, 0, failures));
        // Terminal: no second run, whatever e2fsck would say now.
        set_stub(&stub, "exit 0");
        let (s, v) = call(&e.app, "POST", &resume, None).await;
        assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "snapshot_expired"), "{v}");
        assert_eq!(fsck_totals(&e).await, (failures, 0, failures));
    }
    // A persistent one is never lost, and is flagged from then on.
    let id = create_ok(&e, json!({"persistent": true})).await;
    stop_cleanly(&e, &id).await;
    put_superblock(&e, &id, 3, JOURNALED, 0);
    set_stub(&stub, "exit 4");
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "upper_corrupt"), "{v}");
    let r = row(&e, &id);
    assert_eq!((r.state.as_str(), r.needs_fsck), ("stopped", true));
    assert!(upper_of(&e, &id).is_file());
}

/// A stopped sandbox whose row is not flagged but whose superblock asks for an `e2fsck`.
async fn stopped_with_errors(e: &Env, persistent: bool) -> String {
    let id = create_ok(e, json!({ "persistent": persistent })).await;
    stop_cleanly(e, &id).await;
    put_superblock(e, &id, 3, JOURNALED, 7);
    scribble(e, &id, &[(4096, b"keep-me!".to_vec())]);
    assert!(!row(e, &id).needs_fsck);
    id
}

fn launches(e: &Env) -> usize {
    e.backend.launched.lock().unwrap().len()
}

async fn resume(e: &Env, id: &str) -> (StatusCode, Value) {
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await
}

/// `resume` answered `503 code`; the sandbox is `stopped` as before, its upper kept, and nothing was launched.
fn assert_refused(e: &Env, id: &str, got: &(StatusCode, Value), code: &str, launched: usize) {
    let (s, v) = got;
    assert_eq!((*s, err(v)), (StatusCode::SERVICE_UNAVAILABLE, code), "{v}");
    let r = row(e, id);
    assert_eq!((r.state.as_str(), r.ip, r.cid), ("stopped", None, None), "{r:?}");
    assert_eq!(read_upper(e, id, 4096, 8), b"keep-me!");
    assert_eq!(launches(e), launched, "nothing was launched");
}

/// Step 4 P2-2: an `e2fsck` the host could not run to its end is no verdict on the disk. `503`, the row `stopped` and
/// flagged (even where only the superblock asked for the check), however often, and the sandbox comes up once it works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2fsck_the_host_failed_is_retryable() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    for persistent in [false, true] {
        let id = stopped_with_errors(&e, persistent).await;
        let n = launches(&e);
        let before = fsck_totals(&e).await;
        // Killed (the OOM killer), operational error, cancelled, library error, not even started.
        let bads = ["kill -9 $$", "exit 8", "exit 36", "exit 128", ""];
        for bad in bads {
            if bad.is_empty() {
                std::fs::remove_file(&stub).unwrap();
            } else {
                set_stub(&stub, bad);
            }
            assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
            assert!(row(&e, &id).needs_fsck, "{bad:?}");
        }
        let after = fsck_totals(&e).await;
        let ran = bads.len() as u64;
        assert_eq!(after, (before.0 + ran, before.1, before.2 + ran));
        assert_eq!(e.mgr.fsck_timeouts_remembered(), 0);
        set_stub(&stub, "exit 1");
        let (s, v) = resume(&e, &id).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        wait_state(&e, &id, "running").await;
        assert!(!row(&e, &id).needs_fsck);
    }
}

/// Step 4 P2-2: `e2fsck` exits 8 on an upper whose superblock is gone (wiped, or the file cut off inside it), and would
/// for ever: that is damage, not the host's fault. The same exit with the superblock in place stays retryable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_8_is_final_only_without_a_superblock() {
    use std::os::unix::fs::FileExt;
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    for persistent in [false, true] {
        for cut in [false, true] {
            let id = stopped_with_errors(&e, persistent).await;
            let n = launches(&e);
            set_stub(&stub, "exit 8");
            assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
            let f = std::fs::File::options()
                .write(true)
                .open(upper_of(&e, &id))
                .unwrap();
            if cut {
                f.set_len(1500).unwrap();
            } else {
                f.write_all_at(&[0; 1024], 1024).unwrap();
            }
            let len = f.metadata().unwrap().len();
            // Killed before it could say anything: still no verdict.
            set_stub(&stub, "kill -9 $$");
            let (s, v) = resume(&e, &id).await;
            assert_eq!(
                (s, err(&v)),
                (StatusCode::SERVICE_UNAVAILABLE, "capacity_exhausted"),
                "{v}"
            );
            set_stub(&stub, "exit 8");
            let (s, v) = resume(&e, &id).await;
            let want = if persistent {
                ("upper_corrupt", "stopped")
            } else {
                ("snapshot_expired", "failed")
            };
            assert_eq!((s, err(&v)), (StatusCode::CONFLICT, want.0), "{v}");
            let r = row(&e, &id);
            assert_eq!((r.state.as_str(), r.needs_fsck), (want.1, true));
            assert_eq!(std::fs::metadata(upper_of(&e, &id)).unwrap().len(), len, "kept");
            assert_eq!(launches(&e), n);
        }
    }
}

/// Step 4 P2-2: the first `e2fsck` timeout is retryable, the second in a row final (`failed` + `409 snapshot_expired`,
/// or `409 upper_corrupt` for a persistent one), whatever else failed in between. A passed check and a destroy start
/// the count again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_e2fsck_timeout_in_a_row_is_final() {
    const SLOW: &str = "exec /bin/sleep 30";
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| {
        c.e2fsck_bin = stub.clone();
        c.fsck_timeout_s = 1;
    });
    for persistent in [false, true] {
        let id = stopped_with_errors(&e, persistent).await;
        let n = launches(&e);
        set_stub(&stub, SLOW);
        assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
        assert!(row(&e, &id).needs_fsck);
        // A check that passes in between: the next timeout is a first one again.
        set_stub(&stub, "exit 1");
        assert_eq!(resume(&e, &id).await.0, StatusCode::ACCEPTED);
        wait_state(&e, &id, "running").await;
        kill(&e, &id).await;
        assert_eq!(e.mgr.fsck_timeouts_remembered(), 0);
        let n = launches(&e);
        set_stub(&stub, SLOW);
        assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
        set_stub(&stub, "exit 8");
        assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
        set_stub(&stub, SLOW);
        let want = if persistent {
            ("upper_corrupt", "stopped")
        } else {
            ("snapshot_expired", "failed")
        };
        // Final from here on: no wake loop.
        for _ in 0..2 {
            let (s, v) = resume(&e, &id).await;
            assert_eq!((s, err(&v)), (StatusCode::CONFLICT, want.0), "{v}");
            let r = row(&e, &id);
            assert_eq!((r.state.as_str(), r.needs_fsck), (want.1, true));
            assert_eq!(read_upper(&e, &id, 4096, 8), b"keep-me!");
        }
        assert_eq!(launches(&e), n);
        assert_eq!(e.mgr.fsck_timeouts_remembered(), usize::from(persistent));
        e.mgr.destroy_with(&id, true, None).await.unwrap();
        assert_eq!(e.mgr.fsck_timeouts_remembered(), 0, "forgotten with its sandbox");
    }
}

/// Step 4 P2-2: below the pool's floor no `e2fsck` runs (its writes could fail and pass for damage).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_e2fsck_runs_below_the_disk_floor() {
    let (_d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let id = stopped_with_errors(&e, false).await;
    let n = launches(&e);
    set_stub(&stub, "exit 4");
    e.probe.disk.store(500, Ordering::SeqCst);
    e.mgr.watchdog_tick().await;
    assert!(!e.mgr.pool_ok());
    assert_refused(&e, &id, &resume(&e, &id).await, "capacity_exhausted", n);
    assert_eq!(fsck_totals(&e).await, (0, 0, 0));
    e.probe.disk.store(5000, Ordering::SeqCst);
    e.mgr.watchdog_tick().await;
    set_stub(&stub, "exit 1");
    assert_eq!(resume(&e, &id).await.0, StatusCode::ACCEPTED);
    wait_state(&e, &id, "running").await;
}

/// How the daemon stops booting sandboxes, and the code a resume then answers.
#[derive(Clone, Copy, Debug)]
enum Halt {
    Pause,
    Shutdown,
}

impl Halt {
    fn now(self, e: &Env) -> &'static str {
        match self {
            Halt::Pause => {
                std::fs::write(&e.cfg.pause_file, b"").unwrap();
                "provider_paused"
            }
            Halt::Shutdown => {
                e.mgr.begin_shutdown();
                "capacity_exhausted"
            }
        }
    }
}

/// A stand-in `e2fsck` that logs `start` and runs until the returned `go` file exists. Also returns the log.
fn gated_stub(d: &tempfile::TempDir, stub: &Path) -> (PathBuf, PathBuf) {
    let (go, log) = (d.path().join("go"), d.path().join("log"));
    std::fs::write(&log, b"").unwrap();
    std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    set_stub(
        stub,
        &format!(
            "echo start >>{}; while [ ! -e {} ]; do /bin/sleep 0.02; done; exit 1",
            log.display(),
            go.display()
        ),
    );
    (go, log)
}

fn starts(log: &Path) -> usize {
    std::fs::read_to_string(log).unwrap().lines().count()
}

async fn wait_starts(log: &Path, n: usize) {
    let t = Instant::now();
    while starts(log) < n {
        assert!(t.elapsed() < Duration::from_secs(10), "never {n} e2fsck runs");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn spawn_resume(e: &Env, id: &str) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let (app, path) = (e.app.clone(), format!("/v1/sandboxes/{id}/resume"));
    tokio::spawn(async move { call(&app, "POST", &path, None).await })
}

/// Step 4 P2-1: a pause or a shutdown that comes while a resume is in its `e2fsck` stops it there: `503`, the row
/// `stopped`, no VM for the restart's reconcile to destroy. The flag is stored before `e2fsck` starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_or_shutdown_during_the_e2fsck_refuses_the_resume() {
    for (halt, persistent) in [
        (Halt::Pause, false),
        (Halt::Shutdown, false),
        (Halt::Pause, true),
        (Halt::Shutdown, true),
    ] {
        let (d, stub) = fsck_stub();
        let e = env_with(|c| c.e2fsck_bin = stub.clone());
        let id = stopped_with_errors(&e, persistent).await;
        let n = launches(&e);
        let (go, log) = gated_stub(&d, &stub);
        let t = spawn_resume(&e, &id);
        wait_starts(&log, 1).await;
        assert!(row(&e, &id).needs_fsck, "{halt:?}: stored before the run");
        let code = halt.now(&e);
        std::fs::write(&go, b"").unwrap();
        assert_refused(&e, &id, &t.await.unwrap(), code, n);
        assert!(!row(&e, &id).needs_fsck, "{halt:?}: the repair itself counts");
        assert_eq!(fsck_totals(&e).await, (1, 1, 0));
        if let Halt::Pause = halt {
            std::fs::remove_file(&e.cfg.pause_file).unwrap();
            put_superblock(&e, &id, 1, JOURNALED, 0);
            assert_eq!(resume(&e, &id).await.0, StatusCode::ACCEPTED);
            wait_state(&e, &id, "running").await;
        } else {
            // What the P2 was about: the restart keeps the sandbox.
            let (_app, mgr, _) = restarted(&e);
            assert_eq!(mgr.db().get(&id).unwrap().unwrap().state, "stopped");
            assert!(upper_of(&e, &id).is_file());
        }
    }
}

/// At most `SBX_MAX_CONCURRENT_FSCK` runs at once. A resume still waiting for its turn is refused by a pause once it
/// gets it, and by a shutdown at once, without an `e2fsck` of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2fsck_runs_are_bounded_and_a_waiting_resume_is_refused() {
    for halt in [Halt::Pause, Halt::Shutdown] {
        let (d, stub) = fsck_stub();
        let e = env_with(|c| {
            c.e2fsck_bin = stub.clone();
            c.max_concurrent_fsck = 1;
        });
        let (a, b) = (
            stopped_with_errors(&e, false).await,
            stopped_with_errors(&e, false).await,
        );
        let n = launches(&e);
        let (go, log) = gated_stub(&d, &stub);
        let ta = spawn_resume(&e, &a);
        wait_starts(&log, 1).await;
        let tb = spawn_resume(&e, &b);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!tb.is_finished());
        assert_eq!(starts(&log), 1, "the second one waits");
        let code = halt.now(&e);
        if let Halt::Shutdown = halt {
            // Not held up by the first one, which still runs.
            let got = tokio::time::timeout(Duration::from_secs(5), tb)
                .await
                .expect("refused at once");
            assert_refused(&e, &b, &got.unwrap(), code, n);
            assert!(!ta.is_finished());
            std::fs::write(&go, b"").unwrap();
        } else {
            std::fs::write(&go, b"").unwrap();
            assert_refused(&e, &b, &tb.await.unwrap(), code, n);
        }
        assert_refused(&e, &a, &ta.await.unwrap(), code, n);
        assert_eq!(starts(&log), 1, "{halt:?}: no e2fsck for the refused one");
    }
}

/// Step 4 P2-1: the same after the base hash, which may take as long: checked right before the lease and again under
/// the DB lock that takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_or_shutdown_after_the_base_hash_refuses_the_resume() {
    for (halt, under_lock) in [
        (Halt::Pause, false),
        (Halt::Shutdown, false),
        (Halt::Pause, true),
        (Halt::Shutdown, true),
    ] {
        let e = env();
        let id = create_ok(&e, json!({})).await;
        scribble(&e, &id, &[(4096, b"keep-me!".to_vec())]);
        stop_cleanly(&e, &id).await;
        let n = launches(&e);
        // Same bytes, new mtime: the resume has to hash the base again.
        let base = e.cfg.bases_dir.join("smoke-docker.erofs");
        let f = std::fs::File::options().write(true).open(&base).unwrap();
        f.set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        assert!(!e.mgr.base_sum_cached(&base));
        let gate = e.mgr.resume_gate.write().await;
        let t = spawn_resume(&e, &id);
        let t0 = Instant::now();
        while !e.mgr.base_sum_cached(&base) {
            assert!(t0.elapsed() < Duration::from_secs(10), "never hashed its base");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let code = if under_lock {
            // The final admission is held up by the DB lock, past the first check, when the halt comes.
            tokio::task::block_in_place(|| {
                let db = e.mgr.db();
                drop(gate);
                std::thread::sleep(Duration::from_millis(300));
                let code = halt.now(&e);
                drop(db);
                code
            })
        } else {
            let code = halt.now(&e);
            drop(gate);
            code
        };
        assert_refused(&e, &id, &t.await.unwrap(), code, n);
    }
}

/// A caller that gives up while `e2fsck` runs (a client may allow a resume only 5 s) changes nothing: the lock stays held, no
/// second `e2fsck` ever runs beside the first, and the sandbox comes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_dropped_during_its_e2fsck_goes_on_alone() {
    let (d, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    let id = create_ok(&e, json!({})).await;
    kill(&e, &id).await;
    let log = d.path().join("log");
    std::fs::write(&log, b"").unwrap();
    std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    let l = log.display();
    set_stub(
        &stub,
        &format!("echo start >>{l}; /bin/sleep 1; echo end >>{l}; exit 1"),
    );
    let resume = format!("/v1/sandboxes/{id}/resume");
    let gone = tokio::time::timeout(Duration::from_millis(400), call(&e.app, "POST", &resume, None)).await;
    assert!(gone.is_err(), "the first caller gave up mid-check");
    let (s, v) = call(&e.app, "POST", &resume, None).await;
    assert!(matches!(s, StatusCode::OK | StatusCode::ACCEPTED), "{s} {v}");
    wait_state(&e, &id, "running").await;
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "start\nend\n");
    assert_eq!(fsck_totals(&e).await, (1, 1, 0));
}

/// `graceful_shutdown_persistent` stops a running persistent sandbox whose guest powers off in time (`needs_fsck =
/// 0`) and leaves one that does not for the startup reconcile (`stopped` + `needs_fsck = 1` after the restart);
/// ephemeral sandboxes are not waited for (and are destroyed by the reconcile, as before).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_persistent_stops_clean_ones_and_leaves_the_rest() {
    let e = env_with(|c| c.shutdown_grace_s = 5);
    let a = create_ok(&e, json!({"persistent": true})).await;
    let b = create_ok(&e, json!({"persistent": true})).await;
    let c = create_ok(&e, json!({})).await;
    e.mgr.begin_shutdown();
    let m = e.mgr.clone();
    let t0 = Instant::now();
    let task = tokio::spawn(async move { m.graceful_shutdown_persistent().await });
    wait_db_state(&e, &a, "stopping").await;
    wait_db_state(&e, &b, "stopping").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.backend.die_of(&a, 0);
    let rep = task.await.unwrap();
    assert!(t0.elapsed() < Duration::from_secs(8), "bounded by the grace");
    assert_eq!((rep.clean, rep.left), (vec![a.clone()], vec![b.clone()]));
    let ra = row(&e, &a);
    assert_eq!((ra.state.as_str(), ra.needs_fsck), ("stopped", false));
    assert_eq!(row(&e, &b).state, "stopping", "left live for the reconcile");
    assert_eq!(row(&e, &c).state, "running", "ephemeral ones are not waited for");
    let (app, mgr, rep) = restarted(&e);
    assert_eq!(rep.preserved_persistent, 2, "{rep:?}");
    let rb = mgr.db().get(&b).unwrap().unwrap();
    assert_eq!((rb.state.as_str(), rb.needs_fsck), ("stopped", true));
    assert!(!mgr.db().get(&a).unwrap().unwrap().needs_fsck);
    assert_eq!(mgr.db().get(&c).unwrap().unwrap().state, "destroyed");
    let (s, v) = call(&app, "POST", &format!("/v1/sandboxes/{b}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
}

/// `PATCH` toggles `persistent`, `name`, `labels` and `ttl_s`; names stay unique among non-destroyed sandboxes and
/// are freed by a destroy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patch_toggles_persistence_names_labels_and_ttl() {
    let e = env();
    let id = create_ok(&e, json!({"name": "alpha", "ttl_s": 600})).await;
    let p = format!("/v1/sandboxes/{id}");
    let (s, v) = call(&e.app, "PATCH", &p, Some(json!({"persistent": true}))).await;
    assert_eq!(
        (s, v["persistent"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    assert_eq!(v["ttl_s"], 600, "an explicit TTL is kept");
    let sha = smoke_sha(&e);
    assert!(storage::store_base_path(&e.cfg, &sha).is_some(), "pinned");
    let (s, v) = call(&e.app, "DELETE", &p, None).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "persistent_sandbox"));
    // Rename (by its old name), labels, TTL cleared.
    let (s, v) = call(
        &e.app,
        "PATCH",
        "/v1/sandboxes/alpha",
        Some(json!({"name": "beta", "labels": {"env": "dev", "team/x": "a b"}, "ttl_s": null})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["name"].as_str(), v["ttl_s"].is_null()),
        (Some("beta"), true),
        "{v}"
    );
    assert_eq!(v["labels"], json!({"env": "dev", "team/x": "a b"}));
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/alpha", None).await;
    assert_eq!((s, err(&v)), (StatusCode::NOT_FOUND, "not_found"), "{v}");
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/beta", None).await;
    assert_eq!((s, v["id"].as_str()), (StatusCode::OK, Some(id.as_str())));
    // Unique names: on create and on PATCH.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"name": "beta"}))),
    )
    .await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "name_conflict"), "{v}");
    let other = create_ok(&e, json!({"name": "gamma"})).await;
    let (s, v) = call(
        &e.app,
        "PATCH",
        "/v1/sandboxes/gamma",
        Some(json!({"name": "beta"})),
    )
    .await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "name_conflict"), "{v}");
    // Its own name again, and a null name clears it.
    let (s, _) = call(
        &e.app,
        "PATCH",
        "/v1/sandboxes/beta",
        Some(json!({"name": "beta"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(
        &e.app,
        "PATCH",
        &format!("/v1/sandboxes/{other}"),
        Some(json!({"name": null})),
    )
    .await;
    assert_eq!((s, v["name"].is_null()), (StatusCode::OK, true), "{v}");
    // Bad input.
    for b in [
        json!({"ttl_s": 30}),
        json!({"name": "Bad Name"}),
        json!({"name": "sbx_0123"}),
        json!({"name": "count"}),
        json!({"labels": {"bad key": "v"}}),
        json!({"labels": {"k": "a\u{7}b"}}),
    ] {
        let (s, v) = call(&e.app, "PATCH", &p, Some(b.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}: {v}");
    }
    let (s, _) = call(&e.app, "PATCH", &p, Some(json!({"surprise": 1}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "deny_unknown_fields");
    let (s, _) = call(
        &e.app,
        "PATCH",
        "/v1/sandboxes/sbx_00000000000000ff",
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Back to ephemeral: DELETE needs no force, and the name is free after it.
    let (s, v) = call(&e.app, "PATCH", &p, Some(json!({"persistent": false}))).await;
    assert_eq!((s, v["persistent"].as_bool()), (StatusCode::OK, Some(false)));
    let (s, _) = call(&e.app, "DELETE", "/v1/sandboxes/beta", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&e.app, "PATCH", &p, Some(json!({"labels": {}}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a destroyed sandbox: {v}");
    let again = create_ok(&e, json!({"name": "beta"})).await;
    assert_ne!(again, id);
    // A failed sandbox is 409.
    *e.backend.fail_launch.lock().unwrap() = true;
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body(json!({})))).await;
    assert_eq!(s, StatusCode::CREATED);
    let bad = v["id"].as_str().unwrap().to_string();
    wait_db_state(&e, &bad, "failed").await;
    let (s, _) = call(
        &e.app,
        "PATCH",
        &format!("/v1/sandboxes/{bad}"),
        Some(json!({"persistent": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
}

/// The additive migration: a legacy (Phase 5g) database gains `persistent`, `needs_fsck`, `name`, `labels` and the
/// two indexes in place, every old value intact; a second open changes nothing.
#[test]
fn legacy_db_migrates_losslessly_and_idempotently() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("state.db");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(
            "CREATE TABLE sandboxes (id TEXT PRIMARY KEY, thread TEXT NOT NULL, project TEXT, image TEXT NOT NULL,
             state TEXT NOT NULL, vcpu INTEGER NOT NULL, mem_mib INTEGER NOT NULL, disk_gib INTEGER NOT NULL,
             ip TEXT, cid INTEGER, tap TEXT, pid INTEGER, created_at INTEGER NOT NULL, started_at INTEGER,
             updated_at INTEGER NOT NULL, error TEXT, base TEXT, base_sha256 TEXT, ttl_s INTEGER,
             inbound TEXT NOT NULL DEFAULT 'home-only', isolated INTEGER NOT NULL DEFAULT 0, expired_at INTEGER,
             upper_alloc_bytes INTEGER);
             CREATE UNIQUE INDEX sandboxes_ip ON sandboxes(ip) WHERE ip IS NOT NULL;
             INSERT INTO sandboxes VALUES ('sbx_00000000000000a1','thr_old','prj','smoke-docker','stopped',2,1024,8,
               NULL,NULL,NULL,NULL,100,200,300,'VM exited','generic','ab12',600,'open',1,NULL,4096),
             ('sbx_00000000000000a2','thr_old',NULL,'smoke-docker','running',1,512,4,'10.200.0.10',3,'sbx-000000a2',
               77,100,NULL,300,NULL,NULL,NULL,NULL,'home-only',0,NULL,NULL);",
        )
        .unwrap();
    }
    let db = Db::open(&p).unwrap();
    let a = db.get("sbx_00000000000000a1").unwrap().unwrap();
    assert_eq!(
        (
            a.thread.as_str(),
            a.project.as_deref(),
            a.state.as_str(),
            a.vcpu,
            a.mem_mib,
            a.disk_gib,
            a.created_at,
            a.started_at,
            a.error.as_deref(),
        ),
        (
            "thr_old",
            Some("prj"),
            "stopped",
            2,
            1024,
            8,
            100,
            Some(200),
            Some("VM exited")
        )
    );
    assert_eq!(
        (
            a.base.as_deref(),
            a.base_sha256.as_deref(),
            a.ttl_s,
            a.inbound.as_str(),
            a.isolated,
            a.upper_alloc_bytes
        ),
        (Some("generic"), Some("ab12"), Some(600), "open", true, Some(4096))
    );
    assert_eq!(
        (a.persistent, a.needs_fsck, a.name.as_deref(), a.labels.len()),
        (false, false, None, 0)
    );
    let b = db.get("sbx_00000000000000a2").unwrap().unwrap();
    assert_eq!(
        (b.ip.map(|i| i.to_string()), b.cid, b.pid),
        (Some("10.200.0.10".into()), Some(3), Some(77))
    );
    let indexes = |db_path: &Path| -> Vec<String> {
        let c = rusqlite::Connection::open(db_path).unwrap();
        let mut st = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'sandboxes' ORDER BY name")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    };
    let idx = indexes(&p);
    for want in ["sandboxes_name", "sandboxes_persistent_base", "sandboxes_ip"] {
        assert!(idx.iter().any(|i| i == want), "{want}: {idx:?}");
    }
    drop(db);
    let db = Db::open(&p).unwrap(); // idempotent
    assert_eq!(db.get("sbx_00000000000000a1").unwrap().unwrap(), a);
    assert_eq!(indexes(&p), idx);
    // New columns round-trip; the name index refuses a second non-destroyed holder, tagged for the manager.
    let mut n = prow("sbx_00000000000000a3", "stopped", true, true);
    n.name = Some("dev".into());
    n.labels = BTreeMap::from([("env".to_string(), "dev".to_string())]);
    db.insert(&n).unwrap();
    assert_eq!(db.get(&n.id).unwrap().unwrap(), n);
    assert_eq!(db.id_by_name("dev").unwrap().as_deref(), Some(n.id.as_str()));
    let mut dup = prow("sbx_00000000000000a4", "running", false, false);
    dup.name = Some("dev".into());
    let e = db.insert(&dup).unwrap_err();
    assert!(e.starts_with(crate::db::NAME_CONFLICT), "{e}");
    db.release(&n.id, "destroyed", None).unwrap();
    assert_eq!(db.id_by_name("dev").unwrap(), None, "freed by the destroy");
    db.insert(&dup).unwrap();
}

// ---- Persistent quota ceiling ----

/// Create and `PATCH false -> true` over the ceiling are `507 persistent_quota_exceeded` with `used_bytes` /
/// `cap_bytes`; a ceiling of 0 refuses every persistent create; `/v1/health` reports the persistent usage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_quota_refuses_create_and_patch_over_the_ceiling() {
    let e = env_with(|c| c.persistent_cap_gib = Some(10));
    let a = create_ok(&e, json!({"persistent": true, "disk_gib": 8})).await;
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"persistent": true, "disk_gib": 4}))),
    )
    .await;
    assert_eq!(
        (s, err(&v)),
        (StatusCode::INSUFFICIENT_STORAGE, "persistent_quota_exceeded"),
        "{v}"
    );
    assert_eq!(
        (
            v["error"]["used_bytes"].as_u64(),
            v["error"]["cap_bytes"].as_u64()
        ),
        (Some(8 * GIB), Some(10 * GIB)),
        "{v}"
    );
    let eph = create_ok(&e, json!({"disk_gib": 4})).await;
    let patch = format!("/v1/sandboxes/{eph}");
    let (s, v) = call(&e.app, "PATCH", &patch, Some(json!({"persistent": true}))).await;
    assert_eq!(
        (s, err(&v)),
        (StatusCode::INSUFFICIENT_STORAGE, "persistent_quota_exceeded"),
        "{v}"
    );
    assert!(!row(&e, &eph).persistent);
    // Stopped, the first one holds only what it allocates: now the PATCH fits.
    kill(&e, &a).await;
    let (s, v) = call(&e.app, "PATCH", &patch, Some(json!({"persistent": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["persistent_vms"], 2, "{h}");
    assert_eq!(h["persistent_cap_bytes"].as_u64(), Some(10 * GIB), "{h}");
    assert!(
        h["persistent_used_bytes"].as_u64().unwrap() < GIB,
        "physical allocation: {h}"
    );
    assert_eq!(h["version"], env!("CARGO_PKG_VERSION"));
    assert!(h["fs_type"].is_string(), "{h}");
    // Off: every persistent create is refused, ephemeral ones are not.
    let off = env_with(|c| c.persistent_cap_pct = Some(0.0));
    let (s, v) = call(
        &off.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"persistent": true}))),
    )
    .await;
    assert_eq!(
        (s, err(&v)),
        (StatusCode::INSUFFICIENT_STORAGE, "persistent_quota_exceeded"),
        "{v}"
    );
    assert_eq!(v["error"]["cap_bytes"].as_u64(), Some(0));
    create_ok(&off, json!({})).await;
}

/// Resume of a persistent sandbox that would take usage over the ceiling: allowed by default
/// (`persistent_allow_resume_over_cap`), refused with `507` when it is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_over_the_persistent_ceiling_follows_the_policy() {
    for allow in [true, false] {
        let e = env_with(|c| {
            c.persistent_cap_gib = Some(10);
            c.persistent_allow_resume_over_cap = allow;
        });
        let a = create_ok(&e, json!({"persistent": true, "disk_gib": 8})).await;
        kill(&e, &a).await;
        create_ok(&e, json!({"persistent": true, "disk_gib": 4})).await;
        // Live again, `a` would hold its 8 GiB cap next to the 4 GiB one: 12 > 10.
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
        if allow {
            assert_eq!(s, StatusCode::ACCEPTED, "{v}");
            wait_state(&e, &a, "running").await;
        } else {
            assert_eq!(
                (s, err(&v)),
                (StatusCode::INSUFFICIENT_STORAGE, "persistent_quota_exceeded"),
                "{v}"
            );
            assert_eq!(row(&e, &a).state, "stopped");
        }
    }
    // The disk floor binds a resume whatever the policy.
    let e = env();
    let a = create_ok(&e, json!({"persistent": true})).await;
    kill(&e, &a).await;
    e.probe.disk.store(500, Ordering::SeqCst); // 5% free < the 10% floor
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{a}/resume"), None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// ---- Base pinning ----

/// `.store` alias rules: a relative `.store/<sha256>.erofs` symlink to a regular file is accepted; an absolute
/// target, traversal, a chain, a dangling target, a bad digest or a symlinked `.store` are refused.
#[test]
fn store_alias_symlinks_are_accepted_or_refused() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let cfg = Config {
        bases_dir: d.path().join("bases"),
        ..Config::default()
    };
    let store = cfg.bases_dir.join(".store");
    std::fs::create_dir_all(&store).unwrap();
    let sha = "a".repeat(64);
    let sha2 = "b".repeat(64);
    std::fs::write(store.join(format!("{sha}.erofs")), b"base v1").unwrap();
    symlink(format!("{sha}.erofs"), store.join(format!("{sha2}.erofs"))).unwrap();
    let link =
        |name: &str, target: &str| symlink(target, cfg.bases_dir.join(format!("{name}.erofs"))).unwrap();
    link("good", &format!(".store/{sha}.erofs"));
    link(
        "absolute",
        &store.join(format!("{sha}.erofs")).display().to_string(),
    );
    link("dotslash", &format!("./.store/{sha}.erofs"));
    link("traversal", &format!(".store/../.store/{sha}.erofs"));
    link("up", &format!("../bases/.store/{sha}.erofs"));
    link("chain", &format!(".store/{sha2}.erofs"));
    link("dangling", &format!(".store/{}.erofs", "c".repeat(64)));
    link("upper", &format!(".store/{}.erofs", "A".repeat(64)));
    link("short", ".store/abc.erofs");
    link("viaalias", "good.erofs");
    std::fs::write(cfg.bases_dir.join("plain.erofs"), b"plain").unwrap();
    let want = store.join(format!("{sha}.erofs"));
    assert_eq!(storage::base_path(&cfg, "good"), Some(want.clone()));
    assert_eq!(
        storage::base_path(&cfg, "plain"),
        Some(cfg.bases_dir.join("plain.erofs"))
    );
    for bad in [
        "absolute",
        "dotslash",
        "traversal",
        "up",
        "chain",
        "dangling",
        "upper",
        "short",
        "viaalias",
        "nope",
    ] {
        assert_eq!(storage::base_path(&cfg, bad), None, "{bad}");
    }
    let listed: Vec<(String, PathBuf, u64)> = storage::list_bases(&cfg);
    assert_eq!(
        listed,
        [
            ("good".to_string(), want.clone(), 7),
            ("plain".to_string(), cfg.bases_dir.join("plain.erofs"), 5)
        ]
    );
    assert_eq!(storage::store_base_path(&cfg, &sha), Some(want.clone()));
    assert_eq!(
        storage::store_base_path(&cfg, &sha2),
        None,
        "a symlink in the store is not an entry"
    );
    assert_eq!(storage::store_base_path(&cfg, "../x"), None);
    assert_eq!(
        storage::alias_target_sha(Path::new(&format!(".store/{sha}.erofs"))),
        Some(sha.clone())
    );
    assert_eq!(
        storage::alias_target_sha(Path::new(&format!(".store//{sha}.erofs"))),
        None
    );
    // A symlinked `.store` is never trusted.
    let d2 = tempfile::tempdir().unwrap();
    let cfg2 = Config {
        bases_dir: d2.path().join("bases"),
        ..Config::default()
    };
    std::fs::create_dir_all(&cfg2.bases_dir).unwrap();
    symlink(&store, cfg2.bases_dir.join(".store")).unwrap();
    symlink(format!(".store/{sha}.erofs"), cfg2.bases_dir.join("good.erofs")).unwrap();
    assert_eq!(storage::base_path(&cfg2, "good"), None);
    assert!(
        storage::pin_base(&cfg2, &want, &sha).is_err(),
        "never pins through a symlinked .store"
    );
    // Pinning: a hard link, then the existing entry; a bad digest is refused.
    let src = cfg.bases_dir.join("plain.erofs");
    let psha = storage::sha256_file(&src).unwrap();
    let (dst, how) = storage::pin_base(&cfg, &src, &psha).unwrap();
    assert_eq!(
        (dst.clone(), how),
        (store.join(format!("{psha}.erofs")), storage::Pinned::Linked)
    );
    assert_eq!(
        storage::pin_base(&cfg, &src, &psha).unwrap().1,
        storage::Pinned::Existing
    );
    assert!(storage::pin_base(&cfg, &src, "nothex").is_err());
    // Tier 2 counts a pinned (hard-linked) base once.
    let before = storage::bases_bytes(&cfg);
    std::fs::remove_file(&dst).unwrap();
    assert_eq!(storage::bases_bytes(&cfg), before);
}

/// A persistent sandbox resumes on its pinned `.store/<sha256>.erofs` after its alias moved to a new build and after
/// the alias was deleted; an ephemeral one on the same base is `409 snapshot_expired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_resumes_from_the_store_after_its_alias_moves_or_goes() {
    let e = env();
    let sha = smoke_sha(&e);
    let p = create_ok(&e, json!({"persistent": true})).await;
    let q = create_ok(&e, json!({})).await;
    kill(&e, &p).await;
    kill(&e, &q).await;
    let alias = e.cfg.bases_dir.join("smoke-docker.erofs");
    // A new build renamed over the alias (a new inode: the pin keeps the old bytes).
    let tmp = e.cfg.bases_dir.join(".smoke-docker.erofs.new");
    std::fs::write(&tmp, b"erofs v2").unwrap();
    std::fs::rename(&tmp, &alias).unwrap();
    let pinned = e.cfg.bases_dir.join(format!(".store/{sha}.erofs"));
    // An ephemeral one resumes from the store too, when the image it booted is there.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{q}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &q, "running").await;
    let spec = e.backend.launched.lock().unwrap().last().cloned().unwrap();
    assert_eq!((spec.id.as_str(), &spec.rootfs), (q.as_str(), &pinned));
    kill(&e, &q).await;
    for round in ["moved", "deleted"] {
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{p}/resume"), None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{round}: {v}");
        wait_state(&e, &p, "running").await;
        let spec = e.backend.launched.lock().unwrap().last().cloned().unwrap();
        assert_eq!(spec.rootfs, pinned, "{round}");
        assert_eq!(row(&e, &p).base_sha256.as_deref(), Some(sha.as_str()));
        kill(&e, &p).await;
        std::fs::remove_file(&alias).ok();
    }
    // A safe alias symlink is a base like any other (create, list).
    std::os::unix::fs::symlink(
        format!(".store/{sha}.erofs"),
        e.cfg.bases_dir.join("linked.erofs"),
    )
    .unwrap();
    let id = create_ok(&e, json!({"image": "linked"})).await;
    let spec = e.backend.launched.lock().unwrap().last().cloned().unwrap();
    assert_eq!((spec.id.as_str(), spec.rootfs), (id.as_str(), pinned.clone()));
    let (_, v) = call(&e.app, "GET", "/v1/bases", None).await;
    assert_eq!(v["bases"][0]["name"], "linked", "{v}");
    assert_eq!(v["bases"][0]["sha256"], sha);
}

/// An isolated sandbox whose first boot never completed its isolation pass (no `started_at`) is never resumed,
/// persistent or not: a resume skips the pass, so it would boot with the warm base's credential files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_sandbox_that_never_finished_its_first_boot_is_never_resumed() {
    let e = env();
    for (n, persistent) in [(0xa1, true), (0xa2, false)] {
        let src = put_row(&e, n, "stopped", persistent, 60);
        let mut r = e.mgr.db().get(&src).unwrap().unwrap();
        r.id = format!("sbx_{:016x}", n + 0x100);
        r.isolated = true;
        r.base = Some("w1".into());
        r.base_sha256 = Some("0".repeat(64));
        assert!(r.started_at.is_none());
        e.mgr.db().insert(&r).unwrap();
        std::fs::create_dir_all(e.cfg.vms_dir.join(&r.id)).unwrap();
        std::fs::write(upper_of(&e, &r.id), b"kept").unwrap();
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{}/resume", r.id), None).await;
        assert_eq!(
            (s, err(&v)),
            (StatusCode::CONFLICT, "snapshot_expired"),
            "{persistent}: {v}"
        );
        assert!(
            e.backend.launched.lock().unwrap().iter().all(|l| l.id != r.id),
            "never booted"
        );
        assert_eq!(row(&e, &r.id).state, "stopped", "left as it was");
    }
}

/// Step 4 round 2 M2: a persistent sandbox whose first boot never finished (`started_at` unset) is `failed` (its upper
/// kept, `needs_fsck` set) whatever ends it live, exactly as the startup reconcile makes it: its VMM exiting (of
/// SIGKILL, or of a SIGTERM from outside a unit stop), a kill, or a stop that wins the sandbox lock before the boot.
/// Never `stopped`, so never resumed. A persistent create whose boot fails is `failed` too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_death_before_its_first_boot_finished_is_failed() {
    use crate::manager::{FIRST_BOOT_EXITED, FIRST_BOOT_STOPPED};
    let e = env();
    // A booted row made to look as if its first boot had not finished yet (only a finished boot sets `started_at`).
    let unboot = |id: &str| {
        let c = rusqlite::Connection::open(&e.cfg.db_path).unwrap();
        c.busy_timeout(Duration::from_secs(5)).unwrap();
        let n = c
            .execute("UPDATE sandboxes SET started_at = NULL WHERE id = ?1", [id])
            .unwrap();
        assert_eq!(n, 1);
    };
    let failed = |id: &str, why: &str, kept: &[u8]| {
        let r = row(&e, id);
        assert_eq!(
            (r.state.as_str(), r.needs_fsck, r.error.as_deref()),
            ("failed", true, Some(why)),
            "{r:?}"
        );
        assert!(r.started_at.is_none(), "{r:?}");
        assert_eq!(read_upper(&e, id, 0, kept.len()), kept, "its upper is kept");
    };
    // Its VMM exits: SIGKILL (an OOM kill) or a SIGTERM from outside a unit stop.
    for sig in [libc::SIGKILL, libc::SIGTERM] {
        let id = create_ok(&e, json!({"persistent": true})).await;
        scribble(&e, &id, &[(0, b"half-restored".to_vec())]);
        unboot(&id);
        e.backend.die_of(&id, sig);
        let t = Instant::now();
        while row(&e, &id).state != "failed" {
            assert_ne!(row(&e, &id).state, "stopped", "{sig}");
            assert!(t.elapsed() < Duration::from_secs(10), "{sig}: {:?}", row(&e, &id));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        failed(&id, FIRST_BOOT_EXITED, b"half-restored");
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
        assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "snapshot_expired"), "{v}");
    }
    // A kill of its live VMM.
    let id = create_ok(&e, json!({"persistent": true})).await;
    scribble(&e, &id, &[(0, b"half-restored".to_vec())]);
    unboot(&id);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("failed")), "{v}");
    failed(&id, FIRST_BOOT_STOPPED, b"half-restored");
    // A stop or a kill that took the sandbox lock before the create's boot did (`starting`, no VMM yet).
    for (n, route) in [(0xc1, "stop"), (0xc2, "kill")] {
        let id = put_row(&e, n, "starting", true, 0);
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/{route}"), None).await;
        assert_eq!(
            (s, v["state"].as_str()),
            (StatusCode::OK, Some("failed")),
            "{route}: {v}"
        );
        failed(&id, FIRST_BOOT_STOPPED, b"kept");
    }
    // An ephemeral one is unchanged: a kill before its first boot leaves it `stopped`.
    let id = put_row(&e, 0xc3, "starting", false, 0);
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    // A persistent create whose boot fails (the launch fails while the flag is up: the boot runs after the 201).
    *e.backend.fail_launch.lock().unwrap() = true;
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"persistent": true}))),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let bad = v["id"].as_str().unwrap().to_string();
    wait_db_state(&e, &bad, "failed").await;
    *e.backend.fail_launch.lock().unwrap() = false;
    let r = row(&e, &bad);
    assert!(r.started_at.is_none() && r.error.is_some(), "{r:?}");
}

// ---- Generic API v1 ----

/// A sandbox's name works on every `/v1/sandboxes/{id}...` route; an unknown name is `404`, never probed without the
/// token; `count` stays the count route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_resolve_on_every_sandbox_route() {
    let e = env();
    let id = create_ok(&e, json!({"name": "dev-box", "labels": {"env": "dev"}})).await;
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/dev-box", None).await;
    assert_eq!(
        (s, v["id"].as_str(), v["labels"]["env"].as_str()),
        (StatusCode::OK, Some(id.as_str()), Some("dev"))
    );
    let (s, b, _) = call_raw(
        &e.app,
        "POST",
        "/v1/sandboxes/dev-box/exec",
        Some(json!({"cmd": ["sh", "-c", "echo by-name"]})),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&b).contains("\"exit\""),
        "{}",
        String::from_utf8_lossy(&b)
    );
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/dev-box/kill", None).await;
    assert_eq!(
        (s, v["id"].as_str(), v["state"].as_str()),
        (StatusCode::OK, Some(id.as_str()), Some("stopped"))
    );
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/dev-box/stop", None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!((s, v["stopped"].as_u64()), (StatusCode::OK, Some(1)), "{v}");
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/dev-box/resume?x=1", None).await;
    assert_eq!(
        (s, v["id"].as_str()),
        (StatusCode::ACCEPTED, Some(id.as_str())),
        "{v}"
    );
    wait_state(&e, &id, "running").await;
    // Unknown names: 404 (with the token), 401 without it (the name is never looked up).
    for (m, u) in [
        ("GET", "/v1/sandboxes/nobody"),
        ("DELETE", "/v1/sandboxes/nobody"),
        ("POST", "/v1/sandboxes/nobody/resume"),
    ] {
        let (s, v) = call(&e.app, m, u, None).await;
        assert_eq!((s, err(&v)), (StatusCode::NOT_FOUND, "not_found"), "{m} {u}: {v}");
    }
    let (s, _, _) = call_raw(&e.app, "GET", "/v1/sandboxes/dev-box", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call_raw(&e.app, "GET", "/v1/sandboxes/dev-box", None, Some("Bearer wrong")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // `count` is the route, and no sandbox can take that name (nor an id-like one).
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!((s, v["active"].as_u64()), (StatusCode::OK, Some(1)), "{v}");
    for bad in ["count", "sbx_dev", "Dev", "-x"] {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body(json!({"name": bad})))).await;
        assert_eq!(
            (s, err(&v)),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{bad}: {v}"
        );
    }
    // Neither an id nor a name: 400 as before.
    let (s, _) = call(&e.app, "GET", "/v1/sandboxes/-rf", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Warm save takes a name as `sandbox_id` too.
    let (s, v) = save(&e, "from-name", "dev-box").await;
    assert_eq!(
        (s, v["sandbox_id"].as_str()),
        (StatusCode::CREATED, Some(id.as_str())),
        "{v}"
    );
    assert_eq!(e.mgr.resolve_id("dev-box").unwrap(), id);
    assert!(e.mgr.resolve_id("UPPER").is_err());
}

/// `GET /v1/sandboxes` filters (`state`, `persistent`, `base`, `name`, repeatable `label`) and the `count` superset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_filters_and_count_superset() {
    let e = env();
    let a = create_ok(&e, json!({"labels": {"env": "dev", "team": "a"}})).await;
    let b = create_ok(
        &e,
        json!({"persistent": true, "name": "p1", "labels": {"env": "prod"}}),
    )
    .await;
    let c = create_ok(&e, json!({"labels": {"env": "dev", "team": "b"}})).await;
    kill(&e, &c).await;
    let ids = |v: &Value| -> Vec<String> {
        let mut x: Vec<String> = v["sandboxes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap().to_string())
            .collect();
        x.sort();
        x
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    for (q, want) in [
        ("", sorted(vec![a.clone(), b.clone(), c.clone()])),
        ("?state=running", sorted(vec![a.clone(), b.clone()])),
        ("?state=stopped", vec![c.clone()]),
        ("?persistent=true", vec![b.clone()]),
        ("?persistent=false", sorted(vec![a.clone(), c.clone()])),
        ("?label=env=dev", sorted(vec![a.clone(), c.clone()])),
        ("?label=env=dev&label=team=a", vec![a.clone()]),
        ("?label=env%3Ddev&label=team=z", vec![]),
        ("?name=p1", vec![b.clone()]),
        (
            "?base=smoke-docker&state=running&persistent=false",
            vec![a.clone()],
        ),
        ("?base=other", vec![]),
        ("?state=failed", vec![]),
    ] {
        let (s, v) = call(&e.app, "GET", &format!("/v1/sandboxes{q}"), None).await;
        assert_eq!(s, StatusCode::OK, "{q}: {v}");
        assert_eq!(ids(&v), want, "{q}");
    }
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes?label=env=dev&limit=1", None).await;
    assert_eq!(v["sandboxes"].as_array().unwrap().len(), 1);
    assert!(v["next"].is_string(), "{v}");
    for q in [
        "?state=destroyed",
        "?state=bogus",
        "?persistent=maybe",
        "?label=noeq",
        "?label=bad%20key=v",
    ] {
        let (s, v) = call(&e.app, "GET", &format!("/v1/sandboxes{q}"), None).await;
        assert_eq!(
            (s, err(&v)),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{q}: {v}"
        );
    }
    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({"active": 2, "stopped": 1, "persistent": 1, "ephemeral": 2, "max_vms": e.cfg.max_vms,
               "resume_max_vms": e.cfg.max_vms + e.cfg.resume_reserve_vms})
    );
}

async fn exec_with_accept(
    e: &Env,
    id: &str,
    accept: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/v1/sandboxes/{id}/exec"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    if let Some(a) = accept {
        b = b.header(header::ACCEPT, a);
    }
    let req = b
        .body(Body::from(
            json!({"cmd": ["sh", "-c", "echo out; echo err >&2; exit 3"]}).to_string(),
        ))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, String::from_utf8(bytes).unwrap())
}

/// `Accept: text/event-stream` gets the exec frames as SSE events; everything else NDJSON as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_streams_sse_when_asked() {
    let e = env();
    let id = create_ok(&e, json!({})).await;
    let (s, h, b) = exec_with_accept(&e, &id, Some("application/json, Text/Event-Stream")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "text/event-stream");
    assert_eq!(h[header::CACHE_CONTROL], "no-cache");
    let b64 = |s: &str| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, s);
    assert!(
        b.contains(&format!(
            "event: stdout\ndata: {}\n\n",
            json!({"type": "stdout", "b64": b64("out\n")})
        )),
        "{b}"
    );
    assert!(
        b.contains(&format!(
            "event: stderr\ndata: {}\n\n",
            json!({"type": "stderr", "b64": b64("err\n")})
        )),
        "{b}"
    );
    assert!(
        b.ends_with(&format!(
            "event: exit\ndata: {}\n\n",
            json!({"type": "exit", "code": 3, "timed_out": false})
        )),
        "{b}"
    );
    for accept in [None, Some("application/x-ndjson"), Some("*/*")] {
        let (s, h, b) = exec_with_accept(&e, &id, accept).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[header::CONTENT_TYPE], "application/x-ndjson", "{accept:?}");
        let last: Value = serde_json::from_str(b.lines().last().unwrap()).unwrap();
        assert_eq!(
            (last["type"].as_str(), last["code"].as_i64()),
            (Some("exit"), Some(3)),
            "{b}"
        );
        assert!(!b.contains("event:"));
    }
}

/// `thread` is optional (absent or empty); a given one is still validated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thread_is_optional() {
    let e = env();
    for b in [
        json!({"image": "smoke-docker", "vcpu": 1, "mem_mib": 512, "disk_gib": 4}),
        json!({"image": "smoke-docker", "thread": "", "vcpu": 1, "mem_mib": 512, "disk_gib": 4}),
    ] {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(b.clone())).await;
        assert_eq!(s, StatusCode::CREATED, "{b}: {v}");
        let id = v["id"].as_str().unwrap().to_string();
        let v = wait_state(&e, &id, "running").await;
        assert_eq!(v["thread"], "", "{v}");
    }
    let (s, _) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"thread": "a b"}))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(body(json!({"labels": {"k": "v".repeat(257)}}))),
    )
    .await;
    assert_eq!((s, err(&v)), (StatusCode::BAD_REQUEST, "invalid_input"), "{v}");
}

#[test]
fn names_and_labels_validation() {
    for good in ["a", "dev-box", "my.box_2", &"a".repeat(64)] {
        assert!(storage::valid_sandbox_name(good), "{good}");
    }
    for bad in [
        "",
        "sbx_0123456789abcdef",
        "sbx_x",
        "count",
        "bulk-kill",
        "Dev",
        "-x",
        ".x",
        "a/b",
        &"a".repeat(65),
    ] {
        assert!(!storage::valid_sandbox_name(bad), "{bad:?}");
    }
    let l = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    assert!(storage::valid_labels(&l(&[("env", "dev"), ("a.b/c-d_e", "x y ü")])).is_ok());
    assert!(storage::valid_labels(&l(&[("k", &"v".repeat(256))])).is_ok());
    for bad in [
        l(&[("", "v")]),
        l(&[("bad key", "v")]),
        l(&[(&"k".repeat(65), "v")]),
        l(&[("k", &"v".repeat(257))]),
        l(&[("k", "a\nb")]),
        l(&[("k", "a\u{7f}b")]),
        l(&[("k", "a\0b")]),
    ] {
        assert!(storage::valid_labels(&bad).is_err(), "{bad:?}");
    }
    let many: BTreeMap<String, String> = (0..33).map(|i| (format!("k{i}"), "v".into())).collect();
    assert!(storage::valid_labels(&many).is_err());
    assert!(storage::valid_labels(&many.into_iter().take(32).collect()).is_ok());
    assert!(storage::valid_sha256(&"0".repeat(64)) && !storage::valid_sha256(&"F".repeat(64)));
}

/// `persistent_cap_bytes`: percent of the pool, capped by `SBX_PERSISTENT_CAP_GIB`; the backward-compatible default.
#[test]
fn persistent_cap_bytes_formula() {
    use crate::admission::persistent_cap_bytes;
    let c = Config::default();
    assert_eq!(persistent_cap_bytes(&c, 1000 * GIB), 400 * GIB);
    let c = Config {
        persistent_cap_gib: Some(50),
        ..Config::default()
    };
    assert_eq!(persistent_cap_bytes(&c, 1000 * GIB), 50 * GIB);
    let c = Config {
        persistent_cap_pct: Some(0.0),
        ..Config::default()
    };
    assert_eq!(persistent_cap_bytes(&c, 1000 * GIB), 0);
    let rows = vec![
        ("live".to_string(), 8, "running".to_string(), None),
        ("dormant".to_string(), 8, "stopped".to_string(), Some(GIB)),
        ("unmeasured".to_string(), 4, "stopped".to_string(), None),
        ("failed_gone".to_string(), 4, "failed".to_string(), None),
    ];
    let alloc = std::collections::HashMap::from([("live".to_string(), 2 * GIB)]);
    assert_eq!(
        crate::admission::persistent_used_bytes(&rows, &alloc, true),
        (8 + 1 + 4) * GIB
    );
    assert_eq!(
        crate::admission::persistent_used_bytes(&rows, &alloc, false),
        3 * GIB
    );
}
