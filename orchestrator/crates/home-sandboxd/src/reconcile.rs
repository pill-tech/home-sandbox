//! Startup crash-recovery. The daemon holds every VM's control connection, so after a restart, `kill -9`, crash or
//! power loss no running VM from the previous run is trusted: every `starting`/`running`/`stopping`/`failed` row
//! becomes `destroyed` with its files, and every Firecracker process, `sbx-*` TAP, pinned `br-sbx` neighbour entry of
//! the lease pool, per-TAP L2 chain (the `bridge home_sandbox_l2` table is recreated empty), run dir and orphaned
//! upper disk left behind is removed. Clients see those sandboxes gone (`404`) and fail over.
//!
//! Phase 5d: a `stopped` (sleeping) sandbox has no VMM, TAP or lease to lose, only its kept upper, so it survives a
//! restart when that upper verifies: `@vms/<id>` a real dir and `upper.ext4` a regular file in it (no symlink is
//! followed), owned by root again (`0700` dir, `0600` upper, [`storage::reclaim_upper`]). Any stale IP/CID/TAP/PID on
//! the row is cleared; its `updated_at` (LRU age and reap clock) is kept. One that does not verify becomes `destroyed`
//! and expired (a later `resume` is `409 snapshot_expired`) and its files go; so does a `stopped` row that already
//! carries `expired_at` (the daemon died while evicting or reaping it), and every evicted dir left in `@vms/.trash`.
//! The host is clean before the API accepts a request (the listener binds only after this returns).
//! Per-VM cgroups a crash left behind are emptied and removed before this runs ([`crate::cgroup::Tree::remove_stale`]).
//!
//! OSS Phase 2: a `persistent` row is never destroyed here, nor are its files. Its upper is the user's data: a
//! `starting`/`running`/`stopping`/`failed` one (its VMM gone with the old daemon, its upper possibly cut mid-write)
//! becomes `stopped` with `needs_fsck = 1` (the next `resume` repairs it with `e2fsck` first); a `stopped` one keeps
//! its flag; one that never finished its first boot becomes `failed` instead (Step 4 P2-6). Either way the upper is verified (a regular file in a real dir, nothing followed) and root's again, and
//! its allocation recorded. One whose upper is genuinely missing becomes `failed` (`needs_fsck = 1`, an error that
//! says so), never silently forgotten; one whose upper exists but does not verify is `failed` too and its files are
//! left untouched. Leftovers of an interrupted rebase are settled first: `upper.ext4.new` is removed; with the
//! rebase's marker still there (M1, [`crate::bases::REBASE_MARKER`]) and its row not on the rebase's target yet, the
//! crash came before the commit and `upper.ext4.bak` is put back over `upper.ext4`; otherwise `upper.ext4.bak` is put
//! back only when `upper.ext4` is missing, else removed.

use crate::config::Config;
use crate::db::Db;
use crate::net::{self, Runner};
use crate::storage;
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Rows moved to `destroyed`.
    pub rows: usize,
    pub pids: usize,
    pub taps: usize,
    /// Sandbox ids whose run dir and/or disk dir were removed.
    pub dirs: usize,
    pub neighbours: usize,
    /// Phase 5d: `stopped` rows kept with their verified, root-reclaimed upper.
    pub preserved_stopped: usize,
    /// OSS Phase 2: persistent rows kept `stopped` with their verified upper (`needs_fsck` set unless they were
    /// `stopped` already).
    pub preserved_persistent: usize,
    /// OSS Phase 2: persistent rows made `failed` because their upper is missing or does not verify (files kept).
    pub persistent_failed: usize,
}

/// Is this argv a Firecracker of ours (its `--api-sock` lives under `run_dir`)?
pub fn is_our_firecracker(argv: &[String], run_dir: &Path) -> bool {
    let is_fc = argv
        .iter()
        .any(|a| Path::new(a).file_name().is_some_and(|n| n == "firecracker"));
    let sock_ours = argv
        .windows(2)
        .any(|w| w[0] == "--api-sock" && Path::new(&w[1]).starts_with(run_dir));
    is_fc && sock_ours
}

fn our_firecrackers(run_dir: &Path) -> Vec<i32> {
    let me = std::process::id() as i32;
    let mut out = vec![];
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if pid <= 1 || pid == me {
            continue;
        }
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else {
            continue;
        };
        let argv: Vec<String> = raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if is_our_firecracker(&argv, run_dir) {
            out.push(pid);
        }
    }
    out
}

fn sbx_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| storage::valid_id(n))
                .collect()
        })
        .unwrap_or_default()
}

/// Phase 5d: a stopped sandbox's kept upper is usable after a restart: `@vms/<id>` is a directory and
/// `upper.ext4` a regular file in it (`lstat`, so a symlink is neither), and both are root's again (`0700` / `0600`).
/// Phase 5g: returns what the verified upper allocates (`st_blocks * 512` of the final `lstat`), cached on its row.
fn verify_kept_upper(cfg: &Config, id: &str) -> Result<u64, String> {
    use std::os::unix::fs::MetadataExt;
    let dir = storage::vm_dir(cfg, id);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(format!("{} is not a directory", dir.display())),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let upper = dir.join("upper.ext4");
    match std::fs::symlink_metadata(&upper) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(format!("{} is not a regular file", upper.display())),
        Err(e) => return Err(format!("{}: {e}", upper.display())),
    }
    storage::reclaim_upper(cfg, id)?;
    // reclaim_upper treats a vanished file as done: it must still be there.
    match std::fs::symlink_metadata(&upper) {
        Ok(m) if m.is_file() => Ok(m.blocks().saturating_mul(512)),
        _ => Err(format!("{} vanished while it was reclaimed", upper.display())),
    }
}

/// OSS Phase 2: settle what an interrupted rebase left in a persistent sandbox's dir (never following a symlink):
/// `upper.ext4.new` goes. M1: while the rebase's marker is there and `row` does not carry its commit (or cannot be
/// told to), the swap was cut before the commit: `upper.ext4.bak` (the old upper, untouched) is renamed back over
/// `upper.ext4`, the row flagged `needs_fsck` when it may have been committed after all (a rebase onto the base it was
/// already on), and the marker goes. A `.bak` seen with the marker is always that rebase's own old upper: the rebase
/// removes (or is refused on) any older one before it writes the marker (Step 4 round 2 M1). A marker without a `.bak`
/// is a crash before the swap: the current upper and the row stay as they are, and only the marker goes. Otherwise
/// `upper.ext4.bak` is renamed back when `upper.ext4` is missing, else it goes.
fn settle_rebase_leftovers(cfg: &Config, db: &Db, row: &crate::db::Row) {
    use crate::bases::RebaseMarker;
    let id = &row.id;
    let dir = storage::vm_dir(cfg, id);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return;
    }
    let (upper, new, bak) = (
        dir.join("upper.ext4"),
        dir.join("upper.ext4.new"),
        dir.join("upper.ext4.bak"),
    );
    let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    let marker = RebaseMarker::read(&dir);
    if exists(&new) {
        match std::fs::remove_file(&new) {
            Ok(()) => eprintln!(
                "home-sandboxd: {id}: removed an interrupted rebase's {}",
                new.display()
            ),
            Err(e) => eprintln!("home-sandboxd: {id}: {}: {e}", new.display()),
        }
    }
    let bak_is_file = std::fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file());
    if let Some(m) = &marker {
        let committed = m.as_ref().is_some_and(|m| m.committed_on(row));
        if !committed && bak_is_file {
            match std::fs::rename(&bak, &upper).and_then(|()| std::fs::File::open(&dir)?.sync_all()) {
                Ok(()) => eprintln!(
                    "home-sandboxd: {id}: a rebase was cut before its commit: {} restored as the upper",
                    bak.display()
                ),
                Err(e) => {
                    // The marker stays: the next startup tries again.
                    eprintln!("home-sandboxd: {id}: restoring {}: {e}", bak.display());
                    return;
                }
            }
            // Not provably uncommitted (an unreadable marker, or the target is the base it was on): a commit would
            // have cleared `needs_fsck`, which the old upper may still need.
            let uncommitted = m.as_ref().is_some_and(|m| m.uncommitted_on(row));
            if !uncommitted && !row.needs_fsck {
                if let Err(e) = db.set_needs_fsck(id, true) {
                    eprintln!("home-sandboxd: {id}: flagging needs_fsck: {e}");
                }
            }
        }
        if let Err(e) = RebaseMarker::remove(&dir) {
            eprintln!("home-sandboxd: {id}: {e}");
        }
    }
    if !exists(&bak) {
        return;
    }
    if !exists(&upper) && bak_is_file {
        match std::fs::rename(&bak, &upper) {
            Ok(()) => eprintln!(
                "home-sandboxd: {id}: an interrupted rebase left only {}: restored as the upper",
                bak.display()
            ),
            Err(e) => eprintln!("home-sandboxd: {id}: restoring {}: {e}", bak.display()),
        }
    } else {
        match std::fs::remove_file(&bak) {
            Ok(()) => eprintln!(
                "home-sandboxd: {id}: removed an interrupted rebase's {}",
                bak.display()
            ),
            Err(e) => eprintln!("home-sandboxd: {id}: {}: {e}", bak.display()),
        }
    }
}

/// OSS Phase 2 (Step 4 P2-6): the error of a persistent row whose first boot never finished.
pub const FIRST_BOOT_UNFINISHED: &str = "first boot did not finish before daemon restart";

/// OSS Phase 2: one persistent row (see the module docs). Its files are always kept (the caller adds it to the kept
/// ids).
///
/// Step 4 P2-6: one that never booted (`started_at` unset: no first boot and no resume ever began) is `failed`, never
/// `stopped` + `needs_fsck`, whatever its state: a warm create restores straight into its upper, so a crash mid-restore
/// leaves a partial upper that `e2fsck -p` can pass (zeroed data blocks go unnoticed) and a resume would boot. It
/// holds no user data yet. Its upper is still made root's again (best effort) and its allocation recorded when it
/// verifies; an already-`failed` row keeps its original error (M2, [`Db::recover_persistent`]).
fn reconcile_persistent(cfg: &Config, db: &Db, row: &crate::db::Row, rep: &mut Report) -> Result<(), String> {
    let id = &row.id;
    settle_rebase_leftovers(cfg, db, row);
    if row.started_at.is_none() {
        let alloc = verify_kept_upper(cfg, id).ok();
        db.recover_persistent(id, "failed", true, alloc, Some(FIRST_BOOT_UNFINISHED))?;
        eprintln!(
            "home-sandboxd: {id}: persistent sandbox was {} at the restart and never finished its first boot: failed",
            row.state
        );
        rep.persistent_failed += 1;
        return Ok(());
    }
    let was_stopped = row.state == "stopped";
    let upper = storage::vm_dir(cfg, id).join("upper.ext4");
    match verify_kept_upper(cfg, id) {
        Ok(alloc) => {
            // A stopped row keeps its flag and its age; any other was cut by the crash: stopped, needs an e2fsck.
            if was_stopped {
                if !db.clear_stopped_leases(id, Some(alloc))? {
                    return Err(format!("{id}: its row changed while its leases were cleared"));
                }
            } else {
                db.recover_persistent(id, "stopped", true, Some(alloc), None)?;
                eprintln!(
                    "home-sandboxd: {id}: persistent sandbox was {} at the restart: stopped, needs_fsck",
                    row.state
                );
            }
            rep.preserved_persistent += 1;
        }
        Err(e) => {
            let missing = matches!(std::fs::symlink_metadata(&upper),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound);
            let why = if missing {
                "upper disk missing on startup reconcile".to_string()
            } else {
                format!("upper disk unusable on startup reconcile ({e}): kept as it is")
            };
            eprintln!("home-sandboxd: {id}: persistent sandbox: {why}: failed");
            db.recover_persistent(id, "failed", true, None, Some(&why))?;
            rep.persistent_failed += 1;
        }
    }
    Ok(())
}

fn remove_dir(p: &Path) -> Result<bool, String> {
    match std::fs::remove_dir_all(p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

pub fn reconcile(cfg: &Config, db: &Db, runner: &dyn Runner) -> Result<Report, String> {
    let mut rep = Report::default();
    // 1. VMMs first, so nothing holds a TAP or a disk while it is removed.
    let pids = our_firecrackers(&cfg.run_dir);
    for &p in &pids {
        // SAFETY: SIGKILL to a firecracker whose API socket is under our run dir (pid > 1, not us).
        unsafe { libc::kill(p, libc::SIGKILL) };
    }
    let t = Instant::now();
    while pids.iter().any(|p| Path::new(&format!("/proc/{p}")).exists())
        && t.elapsed() < Duration::from_secs(5)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    rep.pids = pids.len();
    // 2. Every row that was live: release leases, mark destroyed. A `stopped` row whose kept upper verifies stays
    //    `stopped` (Phase 5d), without leases.
    let mut kept: HashSet<String> = HashSet::new();
    for row in db.not_destroyed()? {
        if let Some(tap) = &row.tap {
            net::teardown_tap(runner, tap, row.ip, &cfg.bridge);
        }
        // OSS Phase 2: never destroyed here, files kept whatever its state.
        if row.persistent {
            reconcile_persistent(cfg, db, &row, &mut rep)?;
            kept.insert(row.id.clone());
            continue;
        }
        if row.state == "stopped" {
            // A stopped row already marked expired was being evicted or reaped when the daemon died: finish that.
            let why = if row.expired_at.is_some() {
                "it was being evicted or reaped (expired_at set)".to_string()
            } else {
                match verify_kept_upper(cfg, &row.id) {
                    Ok(alloc) if db.clear_stopped_leases(&row.id, Some(alloc))? => {
                        kept.insert(row.id.clone());
                        rep.preserved_stopped += 1;
                        continue;
                    }
                    Ok(_) => "its row changed while its leases were cleared".to_string(),
                    Err(e) => format!("its kept upper is unusable: {e}"),
                }
            };
            eprintln!(
                "home-sandboxd: {}: stopped sandbox not kept after restart ({why}): destroying it",
                row.id
            );
        }
        // A stopped sandbox whose upper did not survive: a later `resume` is `snapshot_expired` (the client then makes a
        // fresh sandbox), not an ambiguous `not_found`. Destroyed and expired in one statement, an earlier
        // `expired_at` kept (#255 m5), and with its reason. A `failed` row that says why it failed keeps that (`None`):
        // the original cause, as for a persistent one (`Db::recover_persistent`).
        let has_cause = row.state == "failed" && row.error.as_deref().is_some_and(|e| !e.is_empty());
        let why = (!has_cause).then_some("destroyed by startup reconcile");
        if row.state == "stopped" {
            db.expire_and_destroy(&row.id, why)?;
        } else {
            db.release(&row.id, "destroyed", why)?;
        }
        rep.rows += 1;
    }
    // 3. Any sbx-* TAP left (rows may be gone, or the DB lost).
    for tap in net::list_sbx_taps(runner) {
        net::teardown_tap(runner, &tap, None, &cfg.bridge);
        rep.taps += 1;
    }
    // 3b. Pinned neighbour entries of the lease pool on br-sbx, then the L2 table recreated empty (drops
    //     every orphaned per-TAP chain). Without the table no TAP could be set up: fail the start.
    for ip in net::list_pinned_neighbours(runner, &cfg.bridge, cfg.ip_first, cfg.ip_last) {
        let a = ip.to_string();
        let _ = runner.run(&["ip", "neigh", "del", &a, "dev", &cfg.bridge]);
        rep.neighbours += 1;
    }
    net::reset_l2_table(runner).map_err(|e| format!("cannot set up the L2 anti-spoofing table: {e}"))?;
    // 4. Every run dir named like a sandbox id (no VMM survived), and every disk dir named like one except the kept
    //    uppers of verified stopped sandboxes (nothing else: jailer/, templates stay). Then whatever evictions left in
    //    `@vms/.trash` (a symlink there is removed, never followed).
    let mut ids: Vec<String> = sbx_entries(&cfg.run_dir);
    ids.extend(sbx_entries(&cfg.vms_dir));
    ids.sort();
    ids.dedup();
    for id in ids {
        if kept.contains(&id) {
            if remove_dir(&storage::run_dir(cfg, &id))? {
                rep.dirs += 1;
            }
        } else {
            storage::remove_vm_files(cfg, &id)?;
            rep.dirs += 1;
        }
    }
    if remove_dir(&storage::trash_dir(cfg))? {
        eprintln!(
            "home-sandboxd: startup reconcile: removed {}",
            storage::trash_dir(cfg).display()
        );
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::now;
    use crate::db::Row;
    use crate::net::tests::Recorder;

    fn row(id: &str, state: &str, tap: &str, ip: &str, cid: u32) -> Row {
        Row {
            id: id.into(),
            thread: "thr_x".into(),
            project: None,
            image: "smoke-docker".into(),
            state: state.into(),
            vcpu: 1,
            mem_mib: 512,
            disk_gib: 4,
            ip: Some(ip.parse().unwrap()),
            cid: Some(cid),
            tap: Some(tap.into()),
            pid: Some(999_999),
            created_at: now(),
            started_at: None,
            error: None,
            base: None,
            base_sha256: None,
            ttl_s: None,
            inbound: "home-only".into(),
            isolated: false,
            expired_at: None,
            upper_alloc_bytes: None,
            persistent: false,
            needs_fsck: false,
            name: None,
            labels: Default::default(),
            scrub_targets: String::new(),
        }
    }

    #[test]
    fn matcher() {
        let rd = Path::new("/run/home-sandboxd/vms");
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_our_firecracker(
            &a(&[
                "/usr/local/bin/firecracker",
                "--api-sock",
                "/run/home-sandboxd/vms/sbx_1/fc.sock"
            ]),
            rd
        ));
        assert!(!is_our_firecracker(
            &a(&["/usr/local/bin/firecracker", "--api-sock", "/tmp/other.sock"]),
            rd
        ));
        assert!(!is_our_firecracker(
            &a(&["/usr/bin/sleep", "--api-sock", "/run/home-sandboxd/vms/x"]),
            rd
        ));
        // Component-wise: a sibling dir whose name merely starts the same is not ours.
        assert!(!is_our_firecracker(
            &a(&[
                "/usr/local/bin/firecracker",
                "--api-sock",
                "/run/home-sandboxd/vms-other/sbx_1/fc.sock"
            ]),
            rd
        ));
    }

    #[test]
    fn cleans_rows_pids_taps_and_files() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            run_dir: d.path().join("run"),
            vms_dir: d.path().join("vms"),
            ..Config::default()
        };
        let db = Db::open(&d.path().join("state.db")).unwrap();
        let (a, b, c) = (
            "sbx_00000000000000aa",
            "sbx_00000000000000bb",
            "sbx_00000000000000cc",
        );
        db.insert(&row(a, "running", "sbx-000000aa", "10.200.0.10", 3))
            .unwrap();
        db.insert(&row(b, "starting", "sbx-000000bb", "10.200.0.11", 4))
            .unwrap();
        let mut gone = row(c, "destroyed", "x", "10.200.0.12", 5);
        gone.ip = None;
        gone.cid = None;
        gone.tap = None;
        db.insert(&gone).unwrap();
        for id in [a, b] {
            std::fs::create_dir_all(cfg.run_dir.join(id)).unwrap();
            std::fs::create_dir_all(cfg.vms_dir.join(id)).unwrap();
            std::fs::write(cfg.vms_dir.join(id).join("upper.ext4"), b"x").unwrap();
        }
        // An orphan upper without a row, and a dir that is not ours.
        std::fs::create_dir_all(cfg.vms_dir.join("sbx_00000000000000dd")).unwrap();
        std::fs::create_dir_all(cfg.vms_dir.join("jailer")).unwrap();
        // A stand-in "firecracker" whose --api-sock points into our run dir.
        let sock = cfg.run_dir.join(a).join("fc.sock");
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 60; true", "firecracker", "--api-sock"])
            .arg(&sock)
            .spawn()
            .unwrap();
        // /proc/<pid>/cmdline of `sh -c script $0 $1 $2` keeps every argument.
        std::thread::sleep(Duration::from_millis(100));
        let r = Recorder::new();
        *r.links.lock().unwrap() = vec!["br-sbx".into(), "sbx-000000aa".into(), "sbx-0000beef".into()];
        *r.neighbours.lock().unwrap() = vec![
            "10.200.9.9 lladdr 06:00:0a:c8:09:09 PERMANENT".into(), // orphan pin, no row
            "10.200.0.1 lladdr aa:bb:cc:dd:ee:ff PERMANENT".into(), // the gateway: never touched
        ];

        let rep = reconcile(&cfg, &db, &r).unwrap();
        assert_eq!(rep.rows, 2);
        assert_eq!(rep.neighbours, 1);
        assert!(r.has("ip neigh del 10.200.9.9 dev br-sbx"));
        assert!(!r.has("ip neigh del 10.200.0.1 "));
        // Row TAPs lose their pinned entry and L2 chain too; the table is recreated empty.
        assert!(r.has("ip neigh del 10.200.0.10 dev br-sbx"));
        assert!(r.has("nft delete chain bridge home_sandbox_l2 tap_000000aa"));
        assert!(r.has("nft delete chain bridge home_sandbox_l2 tap_0000beef"));
        assert!(r.has("delete table bridge home_sandbox_l2"));
        assert!(rep.pids >= 1, "{rep:?}");
        assert_eq!(rep.dirs, 3);
        let status = child.wait().unwrap();
        assert!(!status.success(), "stand-in firecracker must have been killed");
        assert!(r.calls().contains(&"ip link del dev sbx-000000aa".to_string()));
        assert!(r.calls().contains(&"ip link del dev sbx-0000beef".to_string()));
        assert!(r.links.lock().unwrap().iter().all(|l| !l.starts_with("sbx-")));
        for id in [a, b] {
            let row = db.get(id).unwrap().unwrap();
            assert_eq!(row.state, "destroyed");
            assert_eq!((row.ip, row.cid, row.tap, row.pid), (None, None, None, None));
            assert!(!cfg.vms_dir.join(id).exists() && !cfg.run_dir.join(id).exists());
        }
        assert!(cfg.vms_dir.join("jailer").exists());
        assert!(!cfg.vms_dir.join("sbx_00000000000000dd").exists());
        // Second run: nothing left to do.
        let again = reconcile(&cfg, &db, &r).unwrap();
        assert_eq!(again, Report::default());
    }

    /// Phase 5d: a `stopped` row survives when its upper verifies (stale leases cleared, root-reclaimed, run dir
    /// gone, age kept); one with a missing upper, a non-directory disk dir or a symlinked upper is destroyed and
    /// expired; `failed` rows and orphaned disk dirs still go.
    #[test]
    fn keeps_verified_stopped_rows_only() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            run_dir: d.path().join("run"),
            vms_dir: d.path().join("vms"),
            ..Config::default()
        };
        let db = Db::open(&d.path().join("state.db")).unwrap();
        let ok = "sbx_00000000000000a1";
        let no_upper = "sbx_00000000000000a2";
        let linked = "sbx_00000000000000a3";
        let link_dir = "sbx_00000000000000a4";
        let failed = "sbx_00000000000000a5";
        let running = "sbx_00000000000000a6";
        // A stopped row with stale leases (as a crash between teardown and release could leave it).
        db.insert(&row(ok, "stopped", "sbx-000000a1", "10.200.0.21", 11))
            .unwrap();
        db.set_updated_at(ok, now() - 7200).unwrap();
        for (id, state) in [
            (no_upper, "stopped"),
            (linked, "stopped"),
            (link_dir, "stopped"),
            (failed, "failed"),
        ] {
            let mut r = row(id, state, "x", "10.200.0.30", 30);
            (r.ip, r.cid, r.tap, r.pid) = (None, None, None, None);
            db.insert(&r).unwrap();
        }
        db.insert(&row(running, "running", "sbx-000000a6", "10.200.0.26", 16))
            .unwrap();
        let stopping = "sbx_00000000000000a7";
        let half_evicted = "sbx_00000000000000a8";
        db.insert(&row(stopping, "stopping", "sbx-000000a7", "10.200.0.27", 17))
            .unwrap();
        // The daemon died between an eviction's (or reap's) expiry and its teardown: upper intact, expired_at set.
        let mut h = row(half_evicted, "stopped", "x", "10.200.0.28", 18);
        (h.ip, h.cid, h.tap, h.pid) = (None, None, None, None);
        let first_expiry = now() - 5;
        h.expired_at = Some(first_expiry);
        db.insert(&h).unwrap();
        for id in [stopping, half_evicted] {
            std::fs::create_dir_all(cfg.vms_dir.join(id)).unwrap();
            std::fs::write(cfg.vms_dir.join(id).join("upper.ext4"), b"kept bytes").unwrap();
        }
        // An evicted upper whose background unlink never ran.
        let trash = cfg.vms_dir.join(".trash");
        std::fs::create_dir_all(trash.join("sbx_00000000000000b9")).unwrap();
        std::fs::write(trash.join("sbx_00000000000000b9").join("upper.ext4"), b"evicted").unwrap();
        for id in [ok, no_upper, linked, failed, running] {
            std::fs::create_dir_all(cfg.vms_dir.join(id)).unwrap();
            std::fs::create_dir_all(cfg.run_dir.join(id)).unwrap();
        }
        for id in [ok, failed, running] {
            std::fs::write(cfg.vms_dir.join(id).join("upper.ext4"), b"kept bytes").unwrap();
        }
        // Loose modes left behind: the reconcile makes them root's 0700 / 0600 again.
        std::fs::set_permissions(cfg.vms_dir.join(ok), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            cfg.vms_dir.join(ok).join("upper.ext4"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let elsewhere = d.path().join("elsewhere.ext4");
        std::fs::write(&elsewhere, b"not ours").unwrap();
        symlink(&elsewhere, cfg.vms_dir.join(linked).join("upper.ext4")).unwrap();
        // A disk dir that is a symlink to a real dir with an upper in it: not ours to keep or to follow.
        let other_dir = d.path().join("elsewhere-dir");
        std::fs::create_dir_all(&other_dir).unwrap();
        std::fs::write(other_dir.join("upper.ext4"), b"not ours either").unwrap();
        symlink(&other_dir, cfg.vms_dir.join(link_dir)).unwrap();
        std::fs::create_dir_all(cfg.vms_dir.join("sbx_00000000000000ee")).unwrap(); // orphan, no row
        let r = Recorder::new();
        *r.links.lock().unwrap() = vec!["br-sbx".into(), "sbx-000000a1".into(), "sbx-000000a6".into()];

        let rep = reconcile(&cfg, &db, &r).unwrap();
        assert_eq!(rep.preserved_stopped, 1, "{rep:?}");
        assert_eq!(rep.rows, 7, "{rep:?}");
        assert!(!trash.exists(), "evicted leftovers are swept");
        let s = db.get(stopping).unwrap().unwrap();
        assert_eq!((s.state.as_str(), s.expired_at), ("destroyed", None));
        assert!(!cfg.vms_dir.join(stopping).exists());
        let h = db.get(half_evicted).unwrap().unwrap();
        assert_eq!(
            h.state, "destroyed",
            "an expired stopped row is never kept, even with its upper"
        );
        assert_eq!(
            h.expired_at,
            Some(first_expiry),
            "its first expiry is kept (#255 m5)"
        );
        assert!(!cfg.vms_dir.join(half_evicted).exists());
        // The kept one: still stopped, no leases, same age, its upper root's 0600 in a 0700 dir, no run dir.
        let k = db.get(ok).unwrap().unwrap();
        assert_eq!(k.state, "stopped");
        assert_eq!((k.ip, k.cid, k.tap, k.pid), (None, None, None, None));
        assert!(k.expired_at.is_none());
        assert_eq!(db.oldest_stopped(1).unwrap()[0].0, ok);
        assert!(r.has("ip link del dev sbx-000000a1"), "its stale TAP is gone");
        assert!(!cfg.run_dir.join(ok).exists());
        let upper = cfg.vms_dir.join(ok).join("upper.ext4");
        assert_eq!(std::fs::read(&upper).unwrap(), b"kept bytes");
        let (dm, um) = (
            std::fs::metadata(cfg.vms_dir.join(ok)).unwrap(),
            std::fs::metadata(&upper).unwrap(),
        );
        assert_eq!((dm.mode() & 0o777, um.mode() & 0o777), (0o700, 0o600));
        // Phase 5g: its row is backfilled with exactly what the verified upper allocates.
        assert_eq!(k.upper_alloc_bytes, Some(um.blocks() * 512));
        for id in [
            stopping,
            half_evicted,
            no_upper,
            linked,
            link_dir,
            failed,
            running,
        ] {
            assert_eq!(db.get(id).unwrap().unwrap().upper_alloc_bytes, None, "{id}");
        }
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!((dm.uid(), um.uid()), (0, 0));
        }
        // Unverifiable stopped rows: destroyed and expired (resume answers snapshot_expired), files gone.
        for id in [no_upper, linked, link_dir] {
            let x = db.get(id).unwrap().unwrap();
            assert_eq!(x.state, "destroyed", "{id}");
            assert!(x.expired_at.is_some(), "{id}");
            assert!(std::fs::symlink_metadata(cfg.vms_dir.join(id)).is_err(), "{id}");
        }
        assert_eq!(
            std::fs::read(&elsewhere).unwrap(),
            b"not ours",
            "a symlink is never followed"
        );
        assert_eq!(
            std::fs::read(other_dir.join("upper.ext4")).unwrap(),
            b"not ours either"
        );
        // failed and running rows: destroyed (not expired), files gone; the orphan too.
        for id in [failed, running] {
            let x = db.get(id).unwrap().unwrap();
            assert_eq!((x.state.as_str(), x.expired_at), ("destroyed", None), "{id}");
            assert!(
                !cfg.vms_dir.join(id).exists() && !cfg.run_dir.join(id).exists(),
                "{id}"
            );
        }
        assert!(!cfg.vms_dir.join("sbx_00000000000000ee").exists());
        // Second run: only the kept row is reported again, its upper untouched.
        let again = reconcile(&cfg, &db, &r).unwrap();
        assert_eq!(
            again,
            Report {
                preserved_stopped: 1,
                ..Report::default()
            }
        );
        assert_eq!(std::fs::read(&upper).unwrap(), b"kept bytes");
    }

    /// Phase 5d end to end: a sandbox stopped before a daemon restart resumes on its kept upper under the restarted
    /// daemon (a fresh `Manager` over the same DB and dirs); one whose upper vanished is `409 snapshot_expired`; a
    /// running one is destroyed (its kill -9 recovery unchanged).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopped_sandbox_resumes_after_a_restart() {
        use crate::tests::*;
        use axum::http::StatusCode;
        let e = env();
        let kept = create_running(&e).await;
        scribble(&e, &kept, &[(4096, b"survivor".to_vec())]);
        let gone = create_running(&e).await;
        let live = create_running(&e).await;
        for id in [&kept, &gone] {
            let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
            assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
        }
        std::fs::remove_file(upper_of(&e, &gone)).unwrap();
        // What a crashed daemon leaves: the kept sandbox's run dir.
        std::fs::create_dir_all(e.cfg.run_dir.join(&kept)).unwrap();
        let (app, mgr, rep) = restarted(&e);
        assert_eq!((rep.preserved_stopped, rep.rows), (1, 2), "{rep:?}");
        assert_eq!(mgr.lock_entries(), 0);
        assert!(!e.cfg.run_dir.join(&kept).exists());
        assert!(upper_of(&e, &kept).is_file());
        assert_eq!(mgr.db().get(&live).unwrap().unwrap().state, "destroyed");
        assert!(!upper_of(&e, &live).exists());
        let (s, v) = call(&app, "POST", &format!("/v1/sandboxes/{gone}/resume"), None).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::CONFLICT, Some("snapshot_expired")),
            "{v}"
        );
        let (s, v) = call(&app, "POST", &format!("/v1/sandboxes/{kept}/resume"), None).await;
        assert_eq!(
            (s, v["state"].as_str()),
            (StatusCode::ACCEPTED, Some("starting")),
            "{v}"
        );
        let t = std::time::Instant::now();
        loop {
            let (_, v) = call(&app, "GET", &format!("/v1/sandboxes/{kept}"), None).await;
            if v["state"] == "running" {
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(10), "never running: {v}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        use std::os::unix::fs::FileExt;
        let mut b = [0u8; 8];
        std::fs::File::open(upper_of(&e, &kept))
            .unwrap()
            .read_exact_at(&mut b, 4096)
            .unwrap();
        assert_eq!(&b, b"survivor");
    }

    #[test]
    fn no_l2_table_fails_the_start() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            run_dir: d.path().join("run"),
            vms_dir: d.path().join("vms"),
            ..Config::default()
        };
        let db = Db::open_memory().unwrap();
        let r = Recorder::new();
        *r.fail_on.lock().unwrap() = Some("nft -f -".into());
        let e = reconcile(&cfg, &db, &r).unwrap_err();
        assert!(e.contains("L2 anti-spoofing"), "{e}");
    }
}
