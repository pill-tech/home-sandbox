//! Phase 5g: the one background worker that unlinks evicted uppers from `@vms/.trash`.
//!
//! A tier-2 eviction renames `@vms/<id>` into `@vms/.trash/<id>` (O(1)) and hands the path here. Before Phase 5g each
//! eviction spawned its own `remove_dir_all`; a burst of 81 of them contended on Btrfs metadata and stalled the next
//! evictions past `EVICT_DEADLINE` (2026-12-18 01:00Z, `503 active budget`). Now exactly one unlink of an evicted
//! upper runs at a time, across all Tier-2 evictions (`destroy` and the TTL reaps still remove their own files):
//!
//! * [`TrashQueue::enqueue`] is non-blocking and O(1) (safe from the synchronous eviction path). The queue holds at most
//!   [`TRASH_QUEUE_CAP`] entries; past that the entry is not queued but `dirty_sweep` is set, and once the queue is
//!   empty the worker scans `@vms/.trash` and unlinks every sandbox-id entry it finds, so nothing evicted is leaked.
//! * Before each unlink the path is checked again: its parent is `@vms/.trash` itself and its name a valid sandbox id;
//!   a symlink (or any non-directory) is removed itself, never followed. `@vms/.trash` itself is never removed (another
//!   eviction may be staging into it). The sweep skips an id whose eviction is still between its rename and its
//!   row update ([`TrashQueue::staging`]): a failed update renames it back. Any other id it first renames, under the
//!   staging lock, to the private `.sweep-<id>` (Review 1 M1: a later eviction of the same id can then stage into
//!   `.trash/<id>` again without the sweep unlinking it), and unlinks that outside the lock; a `.sweep-<id>` left by
//!   an interrupted sweep goes too.
//! * The worker exits once [`TrashQueue::shutdown`] is called (the daemon is stopping); whatever is left in
//!   `@vms/.trash` goes at the next startup reconcile.
//! * It is started by `main.rs` ([`TrashQueue::spawn_worker`]) and, lazily, by the first enqueue made inside a Tokio
//!   runtime (tests build a `Manager` without `main.rs`); an enqueue outside any runtime only queues.

use crate::storage;
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// At most this many evicted dirs wait in the queue; more set `dirty_sweep` instead (never leaked).
pub const TRASH_QUEUE_CAP: usize = 2048;
/// The sweep's private name of `.trash/<id>` while it unlinks it (never a valid sandbox id, so never staged into).
const SWEEP_PREFIX: &str = ".sweep-";

#[derive(Default)]
struct TrashState {
    queue: VecDeque<(String, PathBuf)>,
    /// An enqueue found the queue full: scan `@vms/.trash` once the queue is empty.
    dirty_sweep: bool,
    /// The overflow of this episode was logged (once per episode).
    overflow_logged: bool,
    /// 0 or 1: an unlink (or a sweep) is running.
    in_flight: usize,
}

/// What the worker does next.
enum Next {
    One(String, PathBuf),
    Sweep,
    Wait,
}

pub struct TrashQueue {
    /// `@vms/.trash`.
    dir: PathBuf,
    state: Mutex<TrashState>,
    notify: tokio::sync::Notify,
    worker_started: AtomicBool,
    shutdown: AtomicBool,
    unlinked_total: AtomicU64,
    /// Ids between their rename into `@vms/.trash` and their row update (the sweep leaves them alone).
    staging: Mutex<HashSet<String>>,
    /// Tests: unlinks running right now, the most ever seen at once, and a delay inside each unlink.
    #[cfg(test)]
    pub(crate) active: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) max_active: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) unlink_delay: Mutex<std::time::Duration>,
    /// Tests: the worker task has returned.
    #[cfg(test)]
    pub(crate) worker_exited: AtomicBool,
}

/// Holds an id in [`TrashQueue::staging`] until dropped.
pub struct Staging<'a> {
    q: &'a TrashQueue,
    id: String,
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        self.q.staging_set().remove(&self.id);
        // A sweep that skipped it waits for this.
        self.q.notify.notify_one();
    }
}

impl TrashQueue {
    pub fn new(trash_dir: PathBuf) -> Arc<TrashQueue> {
        Arc::new(TrashQueue {
            dir: trash_dir,
            state: Mutex::new(TrashState::default()),
            notify: tokio::sync::Notify::new(),
            worker_started: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            unlinked_total: AtomicU64::new(0),
            staging: Mutex::new(HashSet::new()),
            #[cfg(test)]
            active: Default::default(),
            #[cfg(test)]
            max_active: Default::default(),
            #[cfg(test)]
            unlink_delay: Mutex::new(std::time::Duration::ZERO),
            #[cfg(test)]
            worker_exited: AtomicBool::new(false),
        })
    }

    fn st(&self) -> MutexGuard<'_, TrashState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn staging_set(&self) -> MutexGuard<'_, HashSet<String>> {
        self.staging.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Mark `id` as being staged into `@vms/.trash` (until the guard drops: after its row update, or after it was
    /// renamed back).
    pub fn staging(&self, id: &str) -> Staging<'_> {
        self.staging_set().insert(id.to_string());
        Staging {
            q: self,
            id: id.to_string(),
        }
    }

    /// Queue `path` (`@vms/.trash/<id>`) for the worker. Non-blocking, O(1).
    pub fn enqueue(self: &Arc<Self>, id: String, path: PathBuf) {
        {
            let mut st = self.st();
            if st.queue.len() >= TRASH_QUEUE_CAP {
                st.dirty_sweep = true;
                if !st.overflow_logged {
                    st.overflow_logged = true;
                    eprintln!(
                        "home-sandboxd: trash queue full ({TRASH_QUEUE_CAP}): {} and later evictions are swept from {} \
                         once the queue drains",
                        id,
                        self.dir.display()
                    );
                }
            } else {
                st.queue.push_back((id, path));
            }
        }
        self.notify.notify_one();
        self.spawn_worker();
    }

    /// Start the single worker on the current Tokio runtime, once (a no-op outside a runtime, or when it runs).
    pub fn spawn_worker(self: &Arc<Self>) {
        if self
            .worker_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                let me = self.clone();
                h.spawn(async move { me.run().await });
            }
            // No runtime here (a synchronous caller): a later enqueue inside one starts it.
            Err(_) => self.worker_started.store(false, Ordering::SeqCst),
        }
    }

    /// The daemon is stopping: the worker returns after the unlink in flight (if any).
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Evicted dirs queued or being unlinked right now.
    pub fn pending(&self) -> usize {
        let st = self.st();
        st.queue.len() + st.in_flight
    }

    /// Evicted dirs (and stray entries the sweep found) unlinked since the daemon started.
    pub fn unlinked_total(&self) -> u64 {
        self.unlinked_total.load(Ordering::SeqCst)
    }

    /// Nothing queued, nothing in flight, no sweep owed.
    pub fn idle(&self) -> bool {
        let st = self.st();
        st.queue.is_empty() && st.in_flight == 0 && !st.dirty_sweep
    }

    async fn run(self: Arc<Self>) {
        loop {
            if self.is_shutdown() {
                break;
            }
            let next = {
                let mut st = self.st();
                if let Some((id, path)) = st.queue.pop_front() {
                    st.in_flight = 1;
                    Next::One(id, path)
                } else if st.dirty_sweep {
                    st.dirty_sweep = false;
                    st.overflow_logged = false;
                    st.in_flight = 1;
                    Next::Sweep
                } else {
                    Next::Wait
                }
            };
            let me = self.clone();
            match next {
                // A permit left by an enqueue or a shutdown since the state was read wakes this at once.
                Next::Wait => self.notify.notified().await,
                Next::One(id, path) => {
                    let _ = tokio::task::spawn_blocking(move || me.unlink_one(&id, &path)).await;
                    self.st().in_flight = 0;
                }
                Next::Sweep => {
                    let skipped = tokio::task::spawn_blocking(move || me.sweep())
                        .await
                        .unwrap_or(false);
                    {
                        let mut st = self.st();
                        st.in_flight = 0;
                        st.dirty_sweep |= skipped;
                    }
                    // An entry still being staged: sweep again once that eviction finishes (its guard wakes this), not
                    // in a busy loop.
                    if skipped {
                        self.notify.notified().await;
                    }
                }
            }
        }
        #[cfg(test)]
        self.worker_exited.store(true, Ordering::SeqCst);
    }

    /// Unlink one `@vms/.trash/<id>`, checked again first. Blocking. True when something was removed.
    fn unlink_one(&self, id: &str, path: &Path) -> bool {
        self.unlink_entry(id, path, id)
    }

    /// Unlink `path`, which must be the entry `name` (`<id>` or `.sweep-<id>`) of `@vms/.trash` itself, for a valid
    /// sandbox `id`. Blocking. True when something was removed.
    fn unlink_entry(&self, id: &str, path: &Path, name: &str) -> bool {
        let names_ok = name == id || name.strip_prefix(SWEEP_PREFIX) == Some(id);
        if !storage::valid_id(id)
            || !names_ok
            || path.parent() != Some(self.dir.as_path())
            || path.file_name().and_then(|n| n.to_str()) != Some(name)
        {
            eprintln!(
                "home-sandboxd: {id}: refusing to unlink {}: not an entry of {}",
                path.display(),
                self.dir.display()
            );
            return false;
        }
        let m = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => {
                eprintln!("home-sandboxd: {id}: removing the evicted upper: {e}");
                return false;
            }
        };
        #[cfg(test)]
        let _active = self.enter();
        // A symlink (or anything but a real dir) is removed itself; `remove_dir_all` never follows one inside either.
        let r = if m.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
        match r {
            Ok(()) => {
                self.unlinked_total.fetch_add(1, Ordering::SeqCst);
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                eprintln!("home-sandboxd: {id}: removing the evicted upper: {e}");
                false
            }
        }
    }

    /// The overflow sweep: unlink, one by one, every sandbox-id entry of `@vms/.trash` (not one still being staged),
    /// and every `.sweep-<id>` an interrupted sweep left. Blocking. True when it skipped one being staged (another
    /// sweep is owed).
    fn sweep(&self) -> bool {
        let names: Vec<String> = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| {
                    storage::valid_id(n) || n.strip_prefix(SWEEP_PREFIX).is_some_and(storage::valid_id)
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => {
                eprintln!("home-sandboxd: trash sweep: {}: {e}", self.dir.display());
                return false;
            }
        };
        let (mut n, mut skipped) = (0usize, false);
        for name in names {
            if self.is_shutdown() {
                return false;
            }
            let private = match name.strip_prefix(SWEEP_PREFIX) {
                // Left by an interrupted sweep: already ours.
                Some(id) => {
                    if self.unlink_entry(id, &self.dir.join(&name), &name) {
                        n += 1;
                    }
                    continue;
                }
                None => format!("{SWEEP_PREFIX}{name}"),
            };
            {
                // M1: decided and taken under the staging lock, so no eviction of this id can stage (insert, then
                // rename into `.trash/<id>`) between the check and the rename: renamed in before the scan and absent
                // from `staging`, its eviction has finished (the row is destroyed, or it was renamed back and is gone).
                let staging = self.staging_set();
                if staging.contains(&name) {
                    skipped = true;
                    continue;
                }
                // `rename(2)` moves the entry itself (a symlink is never followed), within `.trash`.
                match std::fs::rename(self.dir.join(&name), self.dir.join(&private)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        eprintln!("home-sandboxd: {name}: trash sweep: renaming it to {private}: {e}");
                        continue;
                    }
                }
            }
            if self.unlink_entry(&name, &self.dir.join(&private), &private) {
                n += 1;
            }
        }
        if n > 0 {
            eprintln!(
                "home-sandboxd: trash sweep: unlinked {n} evicted dirs from {}",
                self.dir.display()
            );
        }
        skipped
    }

    /// Tests: count this unlink as running (the guard counts it done).
    #[cfg(test)]
    fn enter(&self) -> ActiveGuard<'_> {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(now, Ordering::SeqCst);
        let d = *self.unlink_delay.lock().unwrap_or_else(|p| p.into_inner());
        if !d.is_zero() {
            std::thread::sleep(d);
        }
        ActiveGuard(self)
    }

    /// Tests: wait (at most 10 s) until nothing is queued, in flight or owed to a sweep.
    #[cfg(test)]
    pub(crate) async fn drain(&self) {
        let t = std::time::Instant::now();
        while !self.idle() {
            assert!(
                t.elapsed() < std::time::Duration::from_secs(10),
                "trash never drained"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

#[cfg(test)]
struct ActiveGuard<'a>(&'a TrashQueue);

#[cfg(test)]
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn id(n: usize) -> String {
        format!("sbx_{n:016x}")
    }

    /// `@vms/.trash/<id>/upper.ext4`, as an eviction leaves it.
    fn staged(dir: &Path, n: usize) -> PathBuf {
        let p = dir.join(id(n));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("upper.ext4"), b"evicted").unwrap();
        p
    }

    fn setup() -> (tempfile::TempDir, PathBuf, Arc<TrashQueue>) {
        let d = tempfile::tempdir().unwrap();
        let trash = d.path().join("vms/.trash");
        std::fs::create_dir_all(&trash).unwrap();
        let q = TrashQueue::new(trash.clone());
        (d, trash, q)
    }

    fn entries(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn trash_unlinks_one_at_a_time_and_drains_everything() {
        let (_d, trash, q) = setup();
        *q.unlink_delay.lock().unwrap() = Duration::from_millis(15);
        let n = 24;
        // Enqueued from many threads at once, as concurrent evictions would.
        let mut hs = vec![];
        for t in 0..4 {
            let (q, trash) = (q.clone(), trash.clone());
            hs.push(std::thread::spawn(move || {
                for i in 0..n / 4 {
                    let k = t * 100 + i;
                    q.enqueue(id(k), staged(&trash, k));
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        q.spawn_worker();
        q.drain().await;
        assert_eq!(entries(&trash), 0, "every evicted dir is gone");
        assert!(trash.is_dir(), "never `.trash` itself");
        assert_eq!(q.pending(), 0);
        assert_eq!(q.unlinked_total(), n as u64);
        assert_eq!(q.max_active.load(Ordering::SeqCst), 1, "one unlink at a time");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_sweeps_the_overflow_instead_of_leaking_it() {
        let (_d, trash, q) = setup();
        // Fill the queue without a worker (no runtime on this thread), then overflow it by 3.
        let fill = {
            let (q, trash) = (q.clone(), trash.clone());
            std::thread::spawn(move || {
                for k in 0..TRASH_QUEUE_CAP + 3 {
                    q.enqueue(id(k), staged(&trash, k));
                }
            })
        };
        fill.join().unwrap();
        assert_eq!(q.pending(), TRASH_QUEUE_CAP, "bounded");
        assert!(!q.idle(), "a sweep is owed");
        // A stray entry no eviction queued (a crash leftover) and a non-id entry the sweep must leave.
        staged(&trash, 0xdead_0000);
        std::fs::write(trash.join("README"), b"not a sandbox").unwrap();
        q.spawn_worker();
        q.drain().await;
        let left: Vec<_> = std::fs::read_dir(&trash)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, ["README"]);
        assert_eq!(q.unlinked_total(), (TRASH_QUEUE_CAP + 4) as u64);
        // M1: a `.sweep-<id>` an interrupted sweep left goes with the next sweep; `.sweep-<not an id>` stays.
        let leftover = trash.join(format!("{SWEEP_PREFIX}{}", id(0xbeef)));
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("upper.ext4"), b"half swept").unwrap();
        std::fs::create_dir_all(trash.join(".sweep-nope")).unwrap();
        staged(&trash, 0xcafe);
        q.st().dirty_sweep = true;
        q.notify.notify_one();
        q.drain().await;
        let mut left: Vec<_> = std::fs::read_dir(&trash)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [".sweep-nope", "README"]);
        assert_eq!(q.unlinked_total(), (TRASH_QUEUE_CAP + 6) as u64);
        assert_eq!(q.max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_sweep_leaves_an_entry_still_being_staged() {
        let (_d, trash, q) = setup();
        let held = q.staging(&id(7));
        staged(&trash, 7);
        q.st().dirty_sweep = true;
        q.spawn_worker();
        // The sweep runs, skips it, owes another one and waits (no busy loop: nothing else is unlinked meanwhile).
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(trash.join(id(7)).is_dir(), "never unlinked mid-staging");
        let owed = q.st().dirty_sweep;
        assert!(owed, "a sweep is still owed");
        assert_eq!(q.unlinked_total(), 0);
        // The eviction finishes: its guard wakes the worker, which sweeps it.
        drop(held);
        q.drain().await;
        assert!(!trash.join(id(7)).exists());
    }

    #[test]
    fn the_sweep_unlinks_only_its_private_name_so_a_restaged_id_survives() {
        // M1: the sweep unlinks `.sweep-X` (X renamed under the staging lock), never `.trash/X` by name: an eviction
        // of X that stages again between that rename and the unlink keeps its new upper.
        let (_d, trash, q) = setup();
        let private = trash.join(format!("{SWEEP_PREFIX}{}", id(8)));
        staged(&trash, 8);
        std::fs::rename(trash.join(id(8)), &private).unwrap();
        let held = q.staging(&id(8));
        staged(&trash, 8);
        assert!(q.unlink_entry(&id(8), &private, &format!("{SWEEP_PREFIX}{}", id(8))));
        assert!(
            trash.join(id(8)).join("upper.ext4").is_file(),
            "the re-staged upper survives"
        );
        // A private name that does not match the id is refused.
        assert!(!q.unlink_entry(&id(9), &trash.join(id(8)), &id(8)));
        // The sweep itself, with X staging, leaves it and owes another sweep; once staged, the next sweep takes it.
        assert!(q.sweep(), "skipped one still staging");
        assert!(trash.join(id(8)).is_dir());
        drop(held);
        assert!(!q.sweep());
        assert_eq!(entries(&trash), 0);
        assert_eq!(q.unlinked_total(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_symlink_in_the_trash_is_removed_never_followed() {
        let (d, trash, q) = setup();
        let target = d.path().join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"not ours").unwrap();
        std::os::unix::fs::symlink(&target, trash.join(id(1))).unwrap();
        // A real staged dir holding a symlink out: only the link goes.
        let p = staged(&trash, 2);
        std::os::unix::fs::symlink(&target, p.join("escape")).unwrap();
        q.enqueue(id(1), trash.join(id(1)));
        q.enqueue(id(2), p);
        q.drain().await;
        assert!(std::fs::symlink_metadata(trash.join(id(1))).is_err());
        assert!(!trash.join(id(2)).exists());
        assert_eq!(std::fs::read(target.join("keep.txt")).unwrap(), b"not ours");
        assert_eq!(q.unlinked_total(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn paths_outside_the_trash_or_with_bad_ids_are_refused() {
        let (d, trash, q) = setup();
        let outside = d.path().join("vms").join(id(3));
        std::fs::create_dir_all(&outside).unwrap();
        let nested = trash.join("sub");
        std::fs::create_dir_all(nested.join(id(4))).unwrap();
        let bad = trash.join("not-an-id");
        std::fs::create_dir_all(&bad).unwrap();
        q.enqueue(id(3), outside.clone());
        q.enqueue(id(4), nested.join(id(4)));
        q.enqueue("not-an-id".into(), bad.clone());
        q.enqueue(id(5), trash.join(id(6))); // name and id disagree
        staged(&trash, 6);
        q.drain().await;
        assert!(outside.is_dir() && nested.join(id(4)).is_dir() && bad.is_dir());
        assert!(trash.join(id(6)).is_dir());
        assert_eq!(q.unlinked_total(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_wakes_and_stops_the_worker() {
        let (_d, trash, q) = setup();
        q.spawn_worker();
        tokio::time::sleep(Duration::from_millis(20)).await; // waiting on an empty queue
        q.shutdown();
        let t = Instant::now();
        while !q.worker_exited.load(Ordering::SeqCst) {
            assert!(t.elapsed() < Duration::from_secs(2), "the worker never exited");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Queued after shutdown: left for the next startup reconcile.
        q.enqueue(id(9), staged(&trash, 9));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(trash.join(id(9)).is_dir());
        assert_eq!(q.pending(), 1);
    }
}
