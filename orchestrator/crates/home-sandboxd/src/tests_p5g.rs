//! Phase 5g API tests against the mock backend: proactive tier-2 watermark eviction in the watchdog, the serialized
//! `@vms/.trash` unlink worker behind every eviction, and the dormant upper allocation cached on its row.

use crate::db::{now, Row};
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const GIB: u64 = 1 << 30;

/// A 100 GiB pool, all free, no OCI reserve, tier 2 = `active_pct` % of it, proactive eviction at `high` -> `low` %
/// of tier 2.
fn watermark_env(active_pct: f64, high: f64, low: f64) -> Env {
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = active_pct;
        c.tier2_evict_high_pct = high;
        c.tier2_evict_low_pct = low;
    });
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    e
}

/// A dormant row put straight into the state DB (as a stop or the startup reconcile leaves it), with its upper dir,
/// last changed `age` seconds ago.
fn put_dormant(e: &Env, n: u64, state: &str, disk_gib: u32, alloc: Option<u64>, age: i64) -> String {
    let id = format!("sbx_{n:016x}");
    let r = Row {
        id: id.clone(),
        thread: "thr_p5g".into(),
        project: None,
        image: "smoke-docker".into(),
        state: state.into(),
        vcpu: 1,
        mem_mib: 512,
        disk_gib,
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
        upper_alloc_bytes: alloc,
        persistent: false,
        needs_fsck: false,
        name: None,
        labels: Default::default(),
        scrub_targets: String::new(),
    };
    e.mgr.db().insert(&r).unwrap();
    e.mgr.db().set_updated_at(&id, now() - age).unwrap();
    std::fs::create_dir_all(e.cfg.vms_dir.join(&id)).unwrap();
    std::fs::write(upper_of(e, &id), b"dormant").unwrap();
    id
}

async fn kill(e: &Env, id: &str) {
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
}

fn fake_alloc(e: &Env, id: &str, bytes: u64) {
    e.mgr.fake_allocated.lock().unwrap().insert(id.to_string(), bytes);
}

fn age(e: &Env, id: &str, secs: i64) {
    e.mgr.db().set_updated_at(id, now() - secs).unwrap();
}

fn state(e: &Env, id: &str) -> (String, bool) {
    let r = e.mgr.db().get(id).unwrap().unwrap();
    (r.state, r.expired_at.is_some())
}

/// Evicted: destroyed + expired, its dir gone from `@vms`, and `resume` is `409 snapshot_expired`.
async fn assert_evicted(e: &Env, id: &str) {
    assert_eq!(state(e, id), ("destroyed".to_string(), true), "{id}");
    assert!(!e.cfg.vms_dir.join(id).exists(), "{id}");
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("snapshot_expired")),
        "{v}"
    );
}

fn assert_kept(e: &Env, id: &str, want: &str) {
    assert_eq!(state(e, id), (want.to_string(), false), "{id}");
    assert!(upper_of(e, id).is_file(), "{id}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_watchdog_evicts_lru_stopped_sandboxes_down_to_the_low_watermark() {
    // 13 GiB tier 2: high 90 % = 11.7 GiB, low 85 % = 11.05 GiB. Three full 4 GiB sleeping uppers (12 GiB) are above it.
    let e = watermark_env(13.0, 90.0, 85.0);
    let (a, b, c) = (
        create_running(&e).await,
        create_running(&e).await,
        create_running(&e).await,
    );
    // Two of them asleep at 4 GiB each, the third running (its 4 GiB cap): 12 GiB, above high.
    for id in [&a, &b] {
        kill(&e, id).await;
        fake_alloc(&e, id, 4 * GIB);
    }
    age(&e, &b, 300);
    age(&e, &a, 100);
    e.mgr.watchdog_tick().await;
    // ~0.95 GiB above low: one victim covers it, the least recently used one. The running sandbox is never a candidate.
    assert_evicted(&e, &b).await;
    assert_kept(&e, &a, "stopped");
    assert_kept(&e, &c, "running");
    assert_eq!(e.mgr.proactive_evictions_total(), 1);
    // 8 GiB now, below high: hysteresis, nothing more.
    e.mgr.watchdog_tick().await;
    assert_kept(&e, &a, "stopped");
    assert_eq!(e.mgr.proactive_evictions_total(), 1);
    // The upper went through `@vms/.trash` and the serialized worker.
    e.mgr.trash.drain().await;
    let trash = e.cfg.vms_dir.join(".trash");
    assert_eq!(std::fs::read_dir(&trash).unwrap().count(), 0);
    assert!(trash.is_dir(), "never `.trash` itself");
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["tier2_evict_high_pct"].as_f64(),
            h["tier2_evict_low_pct"].as_f64(),
            h["proactive_evictions_total"].as_u64(),
            h["trash_pending"].as_u64(),
            h["trash_unlinked_total"].as_u64()
        ),
        (Some(90.0), Some(85.0), Some(1), Some(0), Some(1)),
        "{h}"
    );
    assert_eq!(h["ok"], true, "{h}");
    // Reactive eviction stays the hot-path backstop (Phase 5d): an 8 GiB create beside a (asleep, 4 GiB) and c
    // (running, 4 GiB cap) is 3 GiB over the 13 GiB tier 2, so it evicts a itself.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 8})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_evicted(&e, &a).await;
    assert_eq!(
        e.mgr.proactive_evictions_total(),
        1,
        "reactive evictions are not proactive ones"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proactive_eviction_is_bounded_per_tick_skips_busy_empty_unmeasured_and_never_waits_on_unlinks() {
    // 50 GiB tier 2, high 19 % = 9.5 GiB, low 1 % = 0.5 GiB. What no pass can evict (the live 4 GiB cap, the
    // unmeasured one counted at its 4 GiB cap, the 1 GiB failed upper, the bases) is just under high, so every pass is
    // feasible (Review 1 P2-1) and only the per-tick cap and the candidates bound it.
    let e = watermark_env(50.0, 19.0, 1.0);
    let live = create_running(&e).await;
    let busy = put_dormant(&e, 0xb0, "stopped", 4, Some(GIB), 10_000);
    let empty = put_dormant(&e, 0xb1, "stopped", 4, Some(0), 9_999);
    let unmeasured = put_dormant(&e, 0xb2, "stopped", 4, Some(GIB), 9_998);
    e.mgr.fake_unmeasured.lock().unwrap().insert(unmeasured.clone());
    let failed = put_dormant(&e, 0xb3, "failed", 4, Some(GIB), 9_997);
    let lru: Vec<String> = (0..40)
        .map(|i| put_dormant(&e, 0x100 + i, "stopped", 4, Some(GIB), 9_000 - i as i64))
        .collect();
    let held = e.mgr.hold_lock(&busy).await;
    // Every unlink takes 100 ms: 32 of them would take 3.2 s, and the tick must not wait for any.
    *e.mgr.trash.unlink_delay.lock().unwrap() = Duration::from_millis(100);
    let t = Instant::now();
    e.mgr.watchdog_tick().await;
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "the tick waited on unlinks: {:?}",
        t.elapsed()
    );
    assert!(e.mgr.trash_pending() > 0, "the unlinks run after the tick");
    *e.mgr.trash.unlink_delay.lock().unwrap() = Duration::from_millis(2);
    assert_eq!(e.mgr.proactive_evictions_total(), 32, "at most 32 per tick");
    for id in &lru[..32] {
        assert_eq!(state(&e, id), ("destroyed".to_string(), true), "{id}");
    }
    for id in &lru[32..] {
        assert_kept(&e, id, "stopped");
    }
    // Busy (its lock held), empty (frees nothing) and unmeasured (never evicted on a guess) are passed over; live and
    // failed rows are never candidates.
    for id in [&busy, &empty, &unmeasured] {
        assert_kept(&e, id, "stopped");
    }
    assert_kept(&e, &failed, "failed");
    assert_kept(&e, &live, "running");
    // The next tick goes on from there and takes every eligible one left.
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 40);
    for id in &lru {
        assert_eq!(state(&e, id), ("destroyed".to_string(), true), "{id}");
    }
    // Still above high (live cap + busy + the unmeasured cap + failed): feasible only through busy, which is held, so
    // nothing happens.
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 40);
    // Released, the busy one goes on the next tick.
    drop(held);
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 41);
    assert_evicted(&e, &busy).await;
    for id in [&empty, &unmeasured] {
        assert_kept(&e, id, "stopped");
    }
    assert_kept(&e, &failed, "failed");
    // All 41 unlinks ran through the one worker, never two at once.
    e.mgr.trash.drain().await;
    assert_eq!(e.mgr.trash_unlinked_total(), 41);
    assert_eq!(e.mgr.trash.max_active.load(Ordering::SeqCst), 1);
    assert!(std::fs::read_dir(e.cfg.vms_dir.join(".trash"))
        .unwrap()
        .next()
        .is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proactive_eviction_off_evicts_nothing_and_shutdown_stops_it() {
    let e = watermark_env(50.0, 0.0, 0.0);
    let ids: Vec<String> = (0..10)
        .map(|i| put_dormant(&e, 0x200 + i, "stopped", 4, Some(4 * GIB), 1_000 - i as i64))
        .collect();
    // 40 GiB of a 50 GiB tier 2 (80 %)... and, with more, past 95 %.
    let more: Vec<String> = (0..2)
        .map(|i| put_dormant(&e, 0x300 + i, "stopped", 4, Some(4 * GIB), 500 - i as i64))
        .collect();
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 0);
    for id in ids.iter().chain(&more) {
        assert_kept(&e, id, "stopped");
    }
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(
        (
            h["tier2_evict_high_pct"].as_f64(),
            h["tier2_evict_low_pct"].as_f64()
        ),
        (Some(0.0), Some(0.0)),
        "{h}"
    );
    // On, but the operator pause sentinel exists (Review 1 M9): no pass starts; removed, the next tick evicts.
    let e = watermark_env(50.0, 10.0, 1.0);
    let id = put_dormant(&e, 0x410, "stopped", 4, Some(40 * GIB), 100);
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    assert!(e.mgr.paused());
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 0);
    assert_kept(&e, &id, "stopped");
    std::fs::remove_file(&e.cfg.pause_file).unwrap();
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 1);
    assert_evicted(&e, &id).await;
    // On, but the daemon is shutting down: no pass starts, and `Manager::begin_shutdown` stops the unlink worker
    // (Review 1 M6a).
    let e = watermark_env(50.0, 10.0, 1.0);
    let id = put_dormant(&e, 0x400, "stopped", 4, Some(40 * GIB), 100);
    e.mgr.spawn_trash_worker();
    tokio::time::sleep(Duration::from_millis(20)).await; // waiting on an empty queue
    assert!(!e.mgr.trash.worker_exited.load(Ordering::SeqCst));
    e.mgr.begin_shutdown();
    let t = Instant::now();
    while !e.mgr.trash.worker_exited.load(Ordering::SeqCst) {
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "begin_shutdown never stopped the trash worker"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.proactive_evictions_total(), 0);
    assert_kept(&e, &id, "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proactive_eviction_is_skipped_when_even_every_candidate_could_not_reach_high() {
    // Review 1 P2-1. 13 GiB tier 2: high 50 % = 6.5 GiB, low 40 % = 5.2 GiB. Two running sandboxes hold 8 GiB of caps,
    // above high on their own: evicting the sleeping one would be in vain, so nothing is evicted, tick after tick.
    let e = watermark_env(13.0, 50.0, 40.0);
    let (a, b) = (create_running(&e).await, create_running(&e).await);
    let c = create_running(&e).await;
    kill(&e, &c).await;
    fake_alloc(&e, &c, 4 * GIB);
    for _ in 0..3 {
        e.mgr.watchdog_tick().await;
    }
    assert_eq!(e.mgr.proactive_evictions_total(), 0);
    assert_kept(&e, &c, "stopped");
    assert_kept(&e, &a, "running");
    assert!(
        e.mgr.proactive_infeasible_logged.load(Ordering::SeqCst),
        "logged once for the episode"
    );
    // One of the live ones goes to sleep: 4 GiB of live caps + 8 GiB asleep, and 4 GiB with both evicted is under
    // high, so the pass runs again (and the episode is over): 6.8 GiB above low takes both, the oldest first.
    kill(&e, &a).await;
    fake_alloc(&e, &a, 4 * GIB);
    age(&e, &c, 300);
    age(&e, &a, 100);
    e.mgr.watchdog_tick().await;
    assert!(!e.mgr.proactive_infeasible_logged.load(Ordering::SeqCst));
    assert_eq!(e.mgr.proactive_evictions_total(), 2);
    assert_evicted(&e, &c).await;
    assert_evicted(&e, &a).await;
    assert_kept(&e, &b, "running");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_proactive_eviction_stops_the_pass_after_one_attempt() {
    // Review 1 P2-2: `@vms/.trash` is a regular file, so every eviction fails (systemically) before its row changes.
    let e = watermark_env(50.0, 10.0, 1.0);
    let ids: Vec<String> = (0..10)
        .map(|i| put_dormant(&e, 0x500 + i, "stopped", 4, Some(4 * GIB), 1_000 - i as i64))
        .collect();
    let trash = e.cfg.vms_dir.join(".trash");
    let _ = std::fs::remove_dir_all(&trash);
    std::fs::write(&trash, b"not a dir").unwrap();
    e.mgr.watchdog_tick().await;
    assert_eq!(
        e.mgr.evict_attempts.load(Ordering::SeqCst),
        1,
        "one attempt, not N"
    );
    assert_eq!(e.mgr.proactive_evictions_total(), 0);
    for id in &ids {
        assert_kept(&e, id, "stopped");
    }
    // The next tick tries again (once); fixed, it evicts.
    e.mgr.watchdog_tick().await;
    assert_eq!(e.mgr.evict_attempts.load(Ordering::SeqCst), 2);
    std::fs::remove_file(&trash).unwrap();
    e.mgr.watchdog_tick().await;
    assert!(e.mgr.proactive_evictions_total() > 0);
    assert_evicted(&e, &ids[0]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dormant_uppers_allocation_is_cached_on_stop_and_read_without_an_lstat() {
    use std::os::unix::fs::MetadataExt;
    let e = env();
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(1 << 20, 51))]);
    kill(&e, &id).await;
    let blocks = || std::fs::metadata(upper_of(&e, &id)).unwrap().blocks() * 512;
    let at_stop = blocks();
    assert!(at_stop >= 1 << 20, "{at_stop}");
    let cached = || e.mgr.db().get(&id).unwrap().unwrap().upper_alloc_bytes;
    assert_eq!(cached(), Some(at_stop), "measured once the upper was reclaimed");
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], at_stop);
    // The file grows behind the daemon's back (it cannot, dormant and root's 0600, in production): the cached value is
    // what counts, so no `lstat` read it.
    scribble(&e, &id, &[(8 << 20, noise(4 << 20, 52))]);
    assert!(blocks() > at_stop);
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], at_stop);
    e.mgr.db().set_upper_alloc_bytes(&id, Some(12_345)).unwrap();
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], 12_345);
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(h["stopped_allocated_bytes"].as_u64(), Some(12_345), "{h}");
    // Unmeasured (a pre-5g row): `lstat`ed as before.
    e.mgr.db().set_upper_alloc_bytes(&id, None).unwrap();
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], blocks());
    // The test overrides still win over a cached value.
    e.mgr.db().set_upper_alloc_bytes(&id, Some(1)).unwrap();
    fake_alloc(&e, &id, 3 * GIB);
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], 3 * GIB);
    e.mgr.fake_unmeasured.lock().unwrap().insert(id.clone());
    assert!(!e.mgr.upper_allocations().unwrap().contains_key(&id));
    e.mgr.fake_unmeasured.lock().unwrap().clear();
    e.mgr.fake_allocated.lock().unwrap().clear();
    // Resumed: live again (a VMM may grow it), the cache is gone and it is `lstat`ed every time.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(cached(), None, "cleared with the resume lease");
    wait_state(&e, &id, "running").await;
    assert_eq!(cached(), None);
    assert_eq!(e.mgr.upper_allocations().unwrap()[&id], blocks());
    // Stopped again: measured again, as it is now.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    assert_eq!(cached(), Some(blocks()));
    // Destroyed: gone.
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(cached(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_resume_caches_its_kept_upper_and_a_failed_fresh_boot_caches_nothing() {
    let e = env();
    let id = create_running(&e).await;
    kill(&e, &id).await;
    *e.backend.fail_launch.lock().unwrap() = true;
    let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_state(&e, &id, "failed").await;
    assert!(upper_of(&e, &id).is_file(), "a failed resume keeps its upper");
    let r = e.mgr.db().get(&id).unwrap().unwrap();
    use std::os::unix::fs::MetadataExt;
    let blocks = std::fs::metadata(upper_of(&e, &id)).unwrap().blocks() * 512;
    assert_eq!(r.upper_alloc_bytes, Some(blocks));
    let holders = e.mgr.disk_holders(&e.mgr.db()).unwrap();
    let h = holders.iter().find(|h| h.id == id).unwrap();
    assert_eq!(
        (h.kind, h.upper_alloc_bytes),
        (crate::manager::UpperKind::FailedKept, Some(blocks))
    );
    // A fresh boot that fails loses its files: nothing cached, not a disk holder.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let fresh = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &fresh, "failed").await;
    *e.backend.fail_launch.lock().unwrap() = false;
    assert_eq!(e.mgr.db().get(&fresh).unwrap().unwrap().upper_alloc_bytes, None);
    assert!(!e
        .mgr
        .disk_holders(&e.mgr.db())
        .unwrap()
        .iter()
        .any(|h| h.id == fresh));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_startup_reconcile_backfills_every_kept_stopped_upper() {
    use std::os::unix::fs::MetadataExt;
    let e = env();
    let (a, b) = (create_running(&e).await, create_running(&e).await);
    scribble(&e, &a, &[(0, noise(256 << 10, 61))]);
    kill(&e, &a).await;
    kill(&e, &b).await;
    // As a pre-5g daemon left them: unmeasured.
    for id in [&a, &b] {
        e.mgr.db().set_upper_alloc_bytes(id, None).unwrap();
    }
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!(rep.preserved_stopped, 2, "{rep:?}");
    for id in [&a, &b] {
        let want = std::fs::metadata(upper_of(&e, id)).unwrap().blocks() * 512;
        assert_eq!(
            mgr.db().get(id).unwrap().unwrap().upper_alloc_bytes,
            Some(want),
            "{id}"
        );
        assert_eq!(mgr.upper_allocations().unwrap()[id.as_str()], want);
    }
}
