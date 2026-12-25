//! A sandbox's final state and its reason (`error`) are one write: whoever reads the row first after it ended, without
//! the sandbox lock (`GET`, a client that acts on the state at once) or after a daemon crash, sees both.
//!
//! Every read here is lockless (`GET /v1/sandboxes/{id}`, `Db::get`), never one that waits for the sandbox lock: that
//! would hide a reason written late. Two things make it deterministic: the mock's `hold_exits` keeps a killed VMM
//! unreaped, so the teardown stays in its reap wait with the lock held while the row is read, and [`watch_ends`] has
//! SQLite itself record the row as each statement that ends it leaves it.

use crate::manager::{FIRST_BOOT_EXITED, FIRST_BOOT_STOPPED, SIGTERM_OUTSIDE_UNIT_STOP};
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn sql(e: &Env) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(&e.cfg.db_path).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c
}

/// From here on every statement that writes a final `state` also records the row's state and error as it leaves them.
fn watch_ends(e: &Env) {
    sql(e)
        .execute_batch(
            "CREATE TABLE ends (n INTEGER PRIMARY KEY, id TEXT, state TEXT, error TEXT);
             CREATE TRIGGER watch_ends AFTER UPDATE OF state ON sandboxes
             WHEN NEW.state IN ('stopped', 'failed', 'destroyed')
             BEGIN INSERT INTO ends (id, state, error) VALUES (NEW.id, NEW.state, NEW.error); END;",
        )
        .unwrap();
}

/// The `(state, error)` of each statement that ended `id` since [`watch_ends`], in order.
fn ends(e: &Env, id: &str) -> Vec<(String, Option<String>)> {
    let c = sql(e);
    let mut st = c
        .prepare("SELECT state, error FROM ends WHERE id = ?1 ORDER BY n")
        .unwrap();
    let it = st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    it.map(Result::unwrap).collect()
}

fn end(state: &str, error: Option<&str>) -> (String, Option<String>) {
    (state.into(), error.map(String::from))
}

/// The row's `(state, error)` now, read without the sandbox lock.
fn now_is(e: &Env, id: &str) -> (String, Option<String>) {
    let r = e.mgr.db().get(id).unwrap().unwrap();
    (r.state, r.error)
}

async fn post(e: &Env, id: &str, route: &str) -> (StatusCode, Value) {
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/{route}"), None).await
}

/// Create a sandbox; its boot goes on in the background.
async fn create(e: &Env, persistent: bool) -> String {
    let body = json!({
        "image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "persistent": persistent
    });
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn running(e: &Env, persistent: bool) -> String {
    let id = create(e, persistent).await;
    wait_state(e, &id, "running").await;
    id
}

/// A booted row made to look as if its first boot had not finished (only a finished boot sets `started_at`).
fn unboot(e: &Env, id: &str) {
    let n = sql(e)
        .execute("UPDATE sandboxes SET started_at = NULL WHERE id = ?1", [id])
        .unwrap();
    assert_eq!(n, 1);
}

/// The next launch has its base image replaced under it, so that boot fails once its VMM runs.
fn fail_next_boot(e: &Env) {
    *e.backend.on_launch.lock().unwrap() = Some(Box::new(|spec| {
        let tmp = spec.rootfs.with_file_name(".replaced.new");
        std::fs::write(&tmp, b"other bytes, another inode").unwrap();
        std::fs::rename(&tmp, &spec.rootfs).unwrap();
    }));
}

/// Poll `GET` until it first answers a final state: that very answer.
async fn first_end(e: &Env, id: &str) -> (String, Option<String>) {
    let t = Instant::now();
    loop {
        let (s, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let state = v["state"].as_str().unwrap();
        if matches!(state, "stopped" | "failed" | "destroyed") {
            return end(state, v["error"].as_str());
        }
        assert!(t.elapsed() < Duration::from_secs(20), "never ended: {v}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// `id` ends in `want` while its killed VMM is not reaped yet (`hold_exits`): the first answer already has the reason,
/// with the teardown still waiting under the sandbox lock. Then the VMM is reaped and nothing changes.
async fn ends_before_its_reap(e: &Env, id: &str, want: (String, Option<String>), what: &str) {
    let got = first_end(e, id).await;
    assert_eq!(got, want, "{what}: the first GET that sees it ended");
    assert_eq!(now_is(e, id), want, "{what}");
    assert!(e.backend.is_unreaped(id), "{what}: its VMM is still there");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), e.mgr.hold_lock(id))
            .await
            .is_err(),
        "{what}: the teardown still holds the sandbox lock"
    );
    e.backend.reap(id);
    drop(e.mgr.hold_lock(id).await);
    assert_eq!(now_is(e, id), want, "{what}: once reaped");
    assert_eq!(ends(e, id), [want], "{what}: ended by one statement");
}

/// A failed boot: `failed` (a create, or an ephemeral resume) or `stopped` (a persistent resume) with the boot's error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_boot_shows_its_error_before_its_vmm_is_reaped() {
    for (persistent, resumed, state) in [
        (false, false, "failed"),
        (true, false, "failed"),
        (false, true, "failed"),
        (true, true, "stopped"),
    ] {
        let what = format!("persistent {persistent}, resumed {resumed}");
        let e = env();
        let id = if resumed {
            let id = running(&e, persistent).await;
            let (s, v) = post(&e, &id, "kill").await;
            assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
            watch_ends(&e);
            e.backend.hold_exits.store(true, Ordering::SeqCst);
            fail_next_boot(&e);
            let (s, v) = post(&e, &id, "resume").await;
            assert_eq!(s, StatusCode::ACCEPTED, "{what}: {v}");
            id
        } else {
            watch_ends(&e);
            e.backend.hold_exits.store(true, Ordering::SeqCst);
            fail_next_boot(&e);
            create(&e, persistent).await
        };
        // The error names the image the VMM opened, known once it was launched.
        let t = Instant::now();
        let rootfs = loop {
            let n = if resumed { 1 } else { 0 };
            if let Some(s) = e.backend.launched.lock().unwrap().get(n) {
                break s.rootfs.clone();
            }
            assert!(t.elapsed() < Duration::from_secs(10), "{what}: never launched");
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        let why = format!(
            "base image {} was replaced while this VM booted",
            rootfs.display()
        );
        ends_before_its_reap(&e, &id, end(state, Some(&why)), &what).await;
        let r = e.mgr.db().get(&id).unwrap().unwrap();
        assert_eq!((r.ip, r.cid, r.tap), (None, None, None), "{what}");
        assert_eq!(r.needs_fsck, persistent && resumed, "{what}");
    }
}

/// Every branch of `stop` that ends a sandbox with a reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_shows_its_error_before_the_vmm_is_reaped() {
    // (persistent, its first boot finished, its VMM was SIGTERMed by someone else, state, error)
    for (persistent, booted, sigterm, state, why) in [
        (true, false, false, "failed", FIRST_BOOT_STOPPED),
        (true, false, true, "failed", FIRST_BOOT_EXITED),
        (true, true, true, "stopped", SIGTERM_OUTSIDE_UNIT_STOP),
        (false, true, true, "failed", SIGTERM_OUTSIDE_UNIT_STOP),
    ] {
        let what = format!("persistent {persistent}, booted {booted}, sigterm {sigterm}");
        let e = env();
        let id = running(&e, persistent).await;
        if !booted {
            unboot(&e, &id);
        }
        watch_ends(&e);
        e.backend.hold_exits.store(true, Ordering::SeqCst);
        if sigterm {
            // Dead of it, not reaped: `on_exit` does not run, the stop below finds it.
            e.backend.die_of(&id, libc::SIGTERM);
        }
        let (app, path) = (e.app.clone(), format!("/v1/sandboxes/{id}/kill"));
        let stop = tokio::spawn(async move { call(&app, "POST", &path, None).await });
        ends_before_its_reap(&e, &id, end(state, Some(why)), &what).await;
        let (s, v) = stop.await.unwrap();
        assert_eq!(
            (s, v["state"].as_str()),
            (StatusCode::OK, Some(state)),
            "{what}: {v}"
        );
    }
}

/// Every branch of `on_exit`: a VMM that went down on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unexpected_exit_writes_its_error_with_the_state() {
    let e = env();
    watch_ends(&e);
    // (persistent, its first boot finished, the signal, state, error)
    for (persistent, booted, signal, state, why) in [
        (true, false, libc::SIGKILL, "failed", FIRST_BOOT_EXITED),
        (true, true, libc::SIGKILL, "stopped", "VM exited"),
        (true, true, libc::SIGTERM, "stopped", SIGTERM_OUTSIDE_UNIT_STOP),
        (false, true, libc::SIGTERM, "failed", SIGTERM_OUTSIDE_UNIT_STOP),
        (false, true, libc::SIGKILL, "stopped", "VM exited"),
    ] {
        let what = format!("persistent {persistent}, booted {booted}, signal {signal}");
        let id = running(&e, persistent).await;
        if !booted {
            unboot(&e, &id);
        }
        e.backend.die_of(&id, signal);
        let want = end(state, Some(why));
        assert_eq!(first_end(&e, &id).await, want, "{what}");
        drop(e.mgr.hold_lock(&id).await);
        assert_eq!(now_is(&e, &id), want, "{what}");
        assert_eq!(ends(&e, &id), [want], "{what}");
    }
}

/// The startup reconcile destroys an ephemeral row, `stopped` without its upper (`expire_and_destroy`) or not
/// `stopped` (`release`), with its reason in the same statement. One that is `failed` keeps why it failed, if it says
/// so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_startup_reconcile_writes_its_error_with_the_state() {
    let e = env();
    let live = running(&e, false).await;
    let stopped = running(&e, false).await;
    let (s, v) = post(&e, &stopped, "kill").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    std::fs::remove_file(upper_of(&e, &stopped)).unwrap();
    let mut failed = vec![];
    for _ in 0..3 {
        let id = running(&e, false).await;
        e.backend.die_of(&id, libc::SIGTERM);
        wait_state(&e, &id, "failed").await;
        drop(e.mgr.hold_lock(&id).await);
        failed.push(id);
    }
    // Two that do not say why they failed.
    for (id, error) in [(&failed[1], None), (&failed[2], Some(""))] {
        let n = sql(&e)
            .execute(
                "UPDATE sandboxes SET error = ?2 WHERE id = ?1",
                rusqlite::params![id, error],
            )
            .unwrap();
        assert_eq!(n, 1);
    }
    watch_ends(&e);
    let (_app, mgr, rep) = restarted(&e);
    assert_eq!(rep.rows, 5, "{rep:?}");
    let reconciled = "destroyed by startup reconcile";
    for (id, expired, why) in [
        (&live, false, reconciled),
        (&stopped, true, reconciled),
        (&failed[0], false, SIGTERM_OUTSIDE_UNIT_STOP),
        (&failed[1], false, reconciled),
        (&failed[2], false, reconciled),
    ] {
        let want = [end("destroyed", Some(why))];
        assert_eq!(ends(&e, id), want, "{id}");
        let r = mgr.db().get(id).unwrap().unwrap();
        assert_eq!([(r.state, r.error)], want, "{id}");
        assert_eq!(r.expired_at.is_some(), expired, "{id}");
    }
}

/// No reason of its own: a clean stop leaves none, and a destroy keeps the one the sandbox ended with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_stop_has_no_error_and_a_destroy_keeps_the_one_there_is() {
    let e = env();
    watch_ends(&e);
    for persistent in [false, true] {
        let id = running(&e, persistent).await;
        let (app, path) = (e.app.clone(), format!("/v1/sandboxes/{id}/stop"));
        let stop = tokio::spawn(async move { call(&app, "POST", &path, None).await });
        let t = Instant::now();
        while now_is(&e, &id).0 != "stopping" {
            assert!(t.elapsed() < Duration::from_secs(10), "never stopping");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The guest acknowledges the shutdown, then its VMM exits by itself.
        tokio::time::sleep(Duration::from_millis(100)).await;
        e.backend.die_of(&id, 0);
        let (s, v) = stop.await.unwrap();
        assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
        // The stop's answer has no `error` field: read the row.
        assert_eq!(
            first_end(&e, &id).await,
            end("stopped", None),
            "persistent {persistent}"
        );
        assert_eq!(ends(&e, &id), [end("stopped", None)], "persistent {persistent}");
    }
    let id = running(&e, false).await;
    e.backend.die_of(&id, libc::SIGTERM);
    let failed = end("failed", Some(SIGTERM_OUTSIDE_UNIT_STOP));
    assert_eq!(first_end(&e, &id).await, failed);
    let (s, v) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert!(s.is_success(), "{s} {v}");
    let destroyed = end("destroyed", Some(SIGTERM_OUTSIDE_UNIT_STOP));
    assert_eq!(now_is(&e, &id), destroyed);
    assert_eq!(ends(&e, &id), [failed, destroyed]);
}
