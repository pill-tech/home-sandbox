//! The exit monitor of a VMM ([`crate::manager::Manager::on_exit`]) against whatever else holds its sandbox's lock: it
//! never takes the lock of a sandbox a stop, destroy, eviction or reap already settled (an eviction or reap right after
//! would pass over a "busy" sandbox), never brings a pruned lock entry back, and still handles a real exit promptly.
//! [`crate::manager::ExitProbe`] holds a monitor at the point each race needs, so no race here depends on timing. Three
//! tests also bound how long a monitor takes on the wall clock, 1 s (over once the lock is free, or once a stop settled
//! the sandbox) or [`UNIT_STOP_GRACE`], 1.5 s (a destroy cuts the grace short): far above what they need.
//!
//! Also here: who else keeps, prunes or orphans a sandbox's `locks` entry (a destroy that could not be recorded, a boot
//! that comes after the `DELETE`).

use crate::db::Row;
use crate::manager::UNIT_STOP_GRACE;
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const GIB: u64 = 1 << 30;

fn row(e: &Env, id: &str) -> Row {
    e.mgr.db().get(id).unwrap().unwrap()
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < Duration::from_secs(10), "never {what}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn at_least(what: &str, n: &AtomicU64, want: u64) {
    until(what, || n.load(Ordering::SeqCst) >= want).await;
}

/// The exit monitor of VMM `gen`, as a boot spawns it.
fn monitor(e: &Env, id: &str, gen: u64) -> JoinHandle<()> {
    let (m, id) = (e.mgr.clone(), id.to_string());
    tokio::spawn(async move { m.on_exit(&id, gen).await })
}

/// Whichever comes first: `h` is over, or it got the sandbox lock (and keeps it for `hold_ms`).
async fn over_or_holding(e: &Env, h: &JoinHandle<()>) {
    until("over or holding the lock", || {
        h.is_finished() || e.mgr.exit_probe.acquired.load(Ordering::SeqCst) > 0
    })
    .await;
}

fn acquired(e: &Env) -> u64 {
    e.mgr.exit_probe.acquired.load(Ordering::SeqCst)
}

async fn joined(h: JoinHandle<()>) {
    tokio::time::timeout(Duration::from_secs(5), h)
        .await
        .expect("the exit monitor is over")
        .unwrap();
}

/// Evict or reap `id`, a `stopped` sandbox: the first attempt must do it.
async fn take_at_once(e: &Env, id: &str, how: &str) {
    let took = match how {
        "evict" => e.mgr.evict_stopped(id, "test").unwrap(),
        _ => e.mgr.reap_if_idle(id).await.unwrap(),
    };
    assert!(took, "{how}: passed over as busy right after its stop");
    assert_eq!(row(e, id).state, "destroyed", "{how}");
}

/// A kill whose exit monitor saw the VMM as current first and goes for the sandbox lock only once the kill answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_sandbox_is_evictable_and_reapable_at_once() {
    for how in ["evict", "reap"] {
        let e = env();
        let id = create_running(&e).await;
        e.mgr.exit_probe.hold_ms.store(500, Ordering::SeqCst);
        let gate = e.mgr.exit_probe.gate.write().await;
        let h = monitor(&e, &id, e.mgr.proc_gen(&id).unwrap());
        at_least("past its first look", &e.mgr.exit_probe.current, 1).await;
        assert_eq!(e.mgr.stop(&id, false, None).await.unwrap().state, "stopped");
        drop(gate);
        over_or_holding(&e, &h).await;
        take_at_once(&e, &id, how).await;
        joined(h).await;
        assert_eq!((acquired(&e), e.mgr.lock_entries()), (0, 0), "{how}");
    }
}

/// A graceful stop whose exit monitor already waits for the sandbox lock the stop holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gracefully_stopped_sandbox_is_evictable_and_reapable_at_once() {
    for how in ["evict", "reap"] {
        let e = env();
        let id = create_running(&e).await;
        e.mgr.exit_probe.hold_ms.store(500, Ordering::SeqCst);
        let gen = e.mgr.proc_gen(&id).unwrap();
        let (m, sid) = (e.mgr.clone(), id.clone());
        let stop = tokio::spawn(async move { m.stop(&sid, true, None).await });
        until("stopping", || row(&e, &id).state == "stopping").await;
        let h = monitor(&e, &id, gen);
        at_least("waiting for the lock", &e.mgr.exit_probe.busy, 1).await;
        // The guest powers off (the mock's never does by itself).
        e.backend.die_of(&id, 0);
        // (Not whether the stop was clean: that depends on whether its shutdown request was answered by then.)
        assert_eq!(stop.await.unwrap().unwrap().state, "stopped");
        take_at_once(&e, &id, how).await;
        joined(h).await;
        assert_eq!((acquired(&e), e.mgr.lock_entries()), (0, 0), "{how}");
    }
}

/// Tier 2 full, its only evictable sandbox stopped a moment ago: the create evicts it instead of answering `503`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_right_after_a_kill_evicts_the_killed_sandbox() {
    // 13 GiB tier 2: one running (4 GiB cap), one killed with 4 GiB allocated, then an 8 GiB create: 3 GiB short.
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = 13.0;
    });
    e.probe.total.store(100 << 30, Ordering::SeqCst);
    e.probe.disk.store(10_000, Ordering::SeqCst);
    let (live, id) = (create_running(&e).await, create_running(&e).await);
    e.mgr.exit_probe.hold_ms.store(500, Ordering::SeqCst);
    let gate = e.mgr.exit_probe.gate.write().await;
    let h = monitor(&e, &id, e.mgr.proc_gen(&id).unwrap());
    at_least("past its first look", &e.mgr.exit_probe.current, 1).await;
    assert_eq!(e.mgr.stop(&id, false, None).await.unwrap().state, "stopped");
    e.mgr.fake_allocated.lock().unwrap().insert(id.clone(), 4 * GIB);
    drop(gate);
    over_or_holding(&e, &h).await;
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 8})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(row(&e, &id).state, "destroyed");
    assert_eq!(row(&e, &live).state, "running");
    joined(h).await;
    assert_eq!(acquired(&e), 0);
}

/// A monitor that looked before a destroy, an eviction or a reap and goes on after it never brings the pruned lock
/// entry back; nor does one that only starts then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_exit_monitor_never_recreates_a_pruned_lock_entry() {
    for how in ["destroy", "evict", "reap"] {
        let e = env();
        let id = create_running(&e).await;
        let gen = e.mgr.proc_gen(&id).unwrap();
        let gate = e.mgr.exit_probe.gate.write().await;
        let h = monitor(&e, &id, gen);
        at_least("past its first look", &e.mgr.exit_probe.current, 1).await;
        if how == "destroy" {
            e.mgr.destroy(&id).await.unwrap();
        } else {
            e.mgr.stop(&id, false, None).await.unwrap();
            take_at_once(&e, &id, how).await;
        }
        assert_eq!(e.mgr.lock_entries(), 0, "{how}: pruned");
        drop(gate);
        joined(h).await;
        assert_eq!(e.mgr.lock_entries(), 0, "{how}: back after a monitor in flight");
        e.mgr.on_exit(&id, gen).await;
        assert_eq!(e.mgr.lock_entries(), 0, "{how}: back after a late monitor");
        assert_eq!(
            (acquired(&e), row(&e, &id).state.as_str()),
            (0, "destroyed"),
            "{how}"
        );
    }
}

/// A VMM that dies while another operation (a save's capture, an update, an export) holds the sandbox lock: its exit
/// is neither dropped nor polled for in a tight loop, and is handled as soon as the lock is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unexpected_exit_waits_for_a_busy_sandbox_lock() {
    let e = env();
    let id = create_running(&e).await;
    let p = &e.mgr.exit_probe;
    let held = e.mgr.hold_lock(&id).await;
    let t = Instant::now();
    e.backend.die_of(&id, libc::SIGKILL);
    // Past the whole backoff ramp (1, 2, 4, 8, 16, 25 ms, ...).
    at_least("waiting at the longest backoff", &p.busy, 10).await;
    let (tries, waited) = (p.busy.load(Ordering::SeqCst), t.elapsed().as_millis() as u64);
    assert!(tries <= 7 + waited / 25, "{tries} tries in {waited} ms");
    assert_eq!((acquired(&e), row(&e, &id).state.as_str()), (0, "running"));
    assert!(e.mgr.proc_gen(&id).is_some());
    drop(held);
    let t = Instant::now();
    at_least("over", &p.finished, 1).await;
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    let r = row(&e, &id);
    assert_eq!(
        (r.state.as_str(), r.needs_fsck, r.error.as_deref()),
        ("stopped", true, Some("VM exited"))
    );
    assert_eq!((r.ip, r.cid, r.tap), (None, None, None), "no leases kept");
    assert_eq!((acquired(&e), e.mgr.proc_gen(&id)), (1, None));
    assert_eq!(e.mgr.lock_entries(), 1, "a stopped sandbox keeps its lock entry");
}

/// #255 P2-A under contention: the unit starts to stop while the monitor waits for the lock: the row stays live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exit_that_waited_into_a_shutdown_is_left_for_the_reconcile() {
    let e = env();
    let id = create_running(&e).await;
    let held = e.mgr.hold_lock(&id).await;
    e.backend.die_of(&id, libc::SIGKILL);
    at_least("waiting for the lock", &e.mgr.exit_probe.busy, 1).await;
    e.mgr.begin_shutdown();
    // Over while the lock is still held: it stopped trying for it.
    at_least("over", &e.mgr.exit_probe.finished, 1).await;
    drop(held);
    left_live(&e, &id);
}

/// A VMM that exits once the unit stops: its monitor does not even try the sandbox lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exit_during_a_shutdown_never_tries_the_sandbox_lock() {
    let e = env();
    let id = create_running(&e).await;
    let held = e.mgr.hold_lock(&id).await;
    e.mgr.begin_shutdown();
    e.backend.die_of(&id, libc::SIGKILL);
    at_least("over", &e.mgr.exit_probe.finished, 1).await;
    assert_eq!(e.mgr.exit_probe.busy.load(Ordering::SeqCst), 0);
    drop(held);
    left_live(&e, &id);
}

/// `id`'s row and upper are as they were, for the startup reconcile, and no monitor ever took its lock.
fn left_live(e: &Env, id: &str) {
    let r = row(e, id);
    assert_eq!(
        (r.state.as_str(), r.needs_fsck, r.error),
        ("running", false, None)
    );
    assert!(upper_of(e, id).is_file());
    assert_eq!(acquired(e), 0);
}

fn sql(e: &Env, stmt: &str) {
    let c = rusqlite::Connection::open(&e.cfg.db_path).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.execute_batch(stmt).unwrap();
}

/// From here on SQLite refuses to make a row `destroyed` (a full disk, an I/O error), until [`allow_destroyed`].
fn refuse_destroyed(e: &Env) {
    sql(
        e,
        "CREATE TRIGGER refuse_destroyed BEFORE UPDATE OF state ON sandboxes WHEN NEW.state = 'destroyed'
         BEGIN SELECT RAISE(ABORT, 'mock: disk I/O error'); END;",
    );
}

fn allow_destroyed(e: &Env) {
    sql(e, "DROP TRIGGER refuse_destroyed;");
}

/// A destroy whose `destroyed` could not be written says so and keeps the row and its lock entry; asked again (a
/// client's second `DELETE`, the watchdog's next reap) it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destroy_that_cannot_be_recorded_is_an_error_and_can_be_retried() {
    let e = env();
    let id = create_running(&e).await;
    let path = format!("/v1/sandboxes/{id}");
    refuse_destroyed(&e);
    let (s, v) = call(&e.app, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(row(&e, &id).state, "running");
    assert_eq!(
        (e.mgr.proc_gen(&id), e.backend.live()),
        (None, 0),
        "its VMM is gone"
    );
    assert_eq!(
        e.mgr.lock_entries(),
        1,
        "the entry of a row that is not destroyed"
    );
    allow_destroyed(&e);
    let (s, v) = call(&e.app, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(row(&e, &id).state, "destroyed");
    assert_eq!(e.mgr.lock_entries(), 0);

    // The watchdog's reap of a stopped one.
    let id = create_running(&e).await;
    e.mgr.stop(&id, false, None).await.unwrap();
    refuse_destroyed(&e);
    assert!(e.mgr.reap_if_idle(&id).await.is_err());
    assert_eq!(
        (row(&e, &id).state.as_str(), e.mgr.lock_entries()),
        ("stopped", 1)
    );
    allow_destroyed(&e);
    take_at_once(&e, &id, "reap").await;
    assert_eq!(e.mgr.lock_entries(), 0);
}

/// Poll `f` once, so it queues for the (fair) sandbox lock behind whoever already waits.
async fn queue(f: &mut (impl std::future::Future<Output = ()> + Unpin)) {
    tokio::select! {
        biased;
        _ = f => panic!("it got a lock that is held"),
        _ = std::future::ready(()) => {}
    }
}

/// A boot that already waits for the lock while a destroy fails to be recorded still boots its `starting` row. The lock
/// it waited for is then still the sandbox's: that VMM's exit is handled, not dropped for want of a lock entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vm_booted_after_a_destroy_that_failed_still_has_its_exit_handled() {
    let e = env();
    let id = create_running(&e).await;
    let first = e.mgr.proc_gen(&id).unwrap();
    let held = e.mgr.hold_lock(&id).await;
    // As between a create's row and its boot.
    sql(
        &e,
        &format!("UPDATE sandboxes SET state = 'starting', started_at = NULL WHERE id = '{id}'"),
    );
    refuse_destroyed(&e);
    let mut destroy = Box::pin(async { assert!(e.mgr.destroy(&id).await.is_err()) });
    queue(&mut destroy).await;
    let mut boot = Box::pin(e.mgr.boot_now(&id, false));
    queue(&mut boot).await;
    drop(held);
    destroy.await;
    boot.await;
    assert_eq!(row(&e, &id).state, "running", "{:?}", row(&e, &id).error);
    assert!(e.mgr.proc_gen(&id).is_some_and(|g| g != first));
    e.backend.die_of(&id, libc::SIGKILL);
    until("handled", || row(&e, &id).state == "stopped").await;
    assert_eq!(row(&e, &id).error.as_deref(), Some("VM exited"));
    allow_destroyed(&e);
    e.mgr.destroy(&id).await.unwrap();
    assert_eq!(e.mgr.lock_entries(), 0);
}

/// A create's boot task (or any request that had looked the row up before) that first asks for the lock once the
/// `DELETE` is over leaves no lock entry behind; a live sandbox keeps its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_after_the_delete_leaves_no_lock_entry_behind() {
    let e = env();
    let live = create_running(&e).await;
    let id = create_running(&e).await;
    e.mgr.destroy(&id).await.unwrap();
    assert_eq!(e.mgr.lock_entries(), 1);
    e.mgr.boot_now(&id, false).await;
    assert_eq!(row(&e, &id).state, "destroyed");
    assert_eq!(e.mgr.lock_entries(), 1, "the boot's");
    // What every other operation takes the lock with.
    let first = e.mgr.lock_sandbox(&id).await;
    assert_eq!(e.mgr.lock_entries(), 1, "pruned as soon as it is held");
    drop(first);
    drop(e.mgr.lock_sandbox(&live).await);
    assert_eq!(e.mgr.lock_entries(), 1, "a live sandbox's entry stays");
    e.mgr.destroy(&live).await.unwrap();
    assert_eq!(e.mgr.lock_entries(), 0);
}

/// The first VMM's monitor, in flight across a stop and a resume, touches neither the second VMM nor the sandbox lock;
/// the second VMM's own exit is still handled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_exit_monitor_leaves_the_resumed_vm_alone() {
    let e = env();
    let id = create_running(&e).await;
    let first = e.mgr.proc_gen(&id).unwrap();
    let gate = e.mgr.exit_probe.gate.write().await;
    let h = monitor(&e, &id, first);
    at_least("past its first look", &e.mgr.exit_probe.current, 1).await;
    e.mgr.stop(&id, false, None).await.unwrap();
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &id, "running").await;
    let second = e.mgr.proc_gen(&id).unwrap();
    assert_ne!(first, second);
    drop(gate);
    joined(h).await;
    e.mgr.on_exit(&id, first).await;
    assert_eq!(acquired(&e), 0);
    assert_eq!(
        (row(&e, &id).state.as_str(), e.mgr.proc_gen(&id)),
        ("running", Some(second))
    );
    e.backend.die_of(&id, libc::SIGKILL);
    wait_state(&e, &id, "stopped").await;
    assert_eq!(acquired(&e), 1);
}

/// #271 m-A: a destroy while the monitor waits out [`UNIT_STOP_GRACE`] ends that wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destroy_ends_the_exit_monitors_sigterm_grace() {
    let e = env();
    let id = create_running(&e).await;
    let t = Instant::now();
    e.backend.die_of(&id, libc::SIGTERM);
    at_least("in its grace", &e.mgr.exit_probe.current, 1).await;
    e.mgr.destroy(&id).await.unwrap();
    at_least("over", &e.mgr.exit_probe.finished, 1).await;
    assert!(t.elapsed() < UNIT_STOP_GRACE, "{:?}", t.elapsed());
    assert_eq!((acquired(&e), e.mgr.lock_entries()), (0, 0));
}

/// #271 m-A: a stop during the monitor's grace settles the sandbox itself (`failed`, after its own grace); the monitor,
/// its grace over first, waits for the stop and then leaves without the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_during_the_sigterm_grace_settles_the_sandbox_alone() {
    let e = env();
    let id = create_running(&e).await;
    e.backend.die_of(&id, libc::SIGTERM);
    at_least("in its grace", &e.mgr.exit_probe.current, 1).await;
    let t = Instant::now();
    let r = e.mgr.stop(&id, false, None).await.unwrap();
    assert!(t.elapsed() >= UNIT_STOP_GRACE, "{:?}", t.elapsed());
    assert_eq!(r.state, "failed");
    assert!(
        r.error
            .as_deref()
            .is_some_and(|m| m.contains("SIGTERM outside a unit stop")),
        "{:?}",
        r.error
    );
    let t = Instant::now();
    at_least("over", &e.mgr.exit_probe.finished, 1).await;
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    assert_eq!((acquired(&e), e.mgr.proc_gen(&id)), (0, None));
}
