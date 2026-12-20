//! Host-side virtio-balloon page-cache reclaim (`SBX_BALLOON_RECLAIM`).
//!
//! Free page reporting (Phase 5a) only returns pages a guest frees to its buddy allocator; clean guest page cache stays
//! resident on the host. Live, ~76 % of all Firecracker RSS at 53 VMs was exactly that cache. This controller watches
//! host `MemAvailable` with hysteresis (on below `low_mib`, off again at `high_mib`) and, while on, gives the running
//! guests with the most clean cache a short balloon **pulse**: `PATCH /balloon` to a target the guest can cover from its
//! free memory and clean cache with a cushion left over, wait (at most `hold_ms`) until the balloon is mostly inflated,
//! then **always** deflate back to 0 on every exit path. Inflating makes the guest evict that cache and Firecracker
//! hands the ballooned pages back to the host; deflating gives the guest its RAM back untouched (not resident until
//! used again). Guests keep `deflate_on_oom`, and a pulse stops at once on a guest OOM kill.
//!
//! Non-interference: admission (`HOST_RESERVE_MIB`) never waits on it; it never holds the DB lock across socket I/O;
//! it skips sandboxes whose lock is held (stop, destroy, save, resume) and those a save has frozen, and a save cancels
//! and waits out any pulse on its sandbox, and deflates a balloon a failed deflate left behind, before `FIFREEZE`
//! (fail closed: [`BalloonCtl::freeze`], [`BalloonCtl::ensure_deflated_for_freeze`]).
//!
//! A balloon whose deflate failed twice is kept in `needs_deflate` (#554 P1-1) and retried on every tick before
//! anything else (whether reclaim is on or off, even when `MemAvailable` is unreadable, ignoring cooldown, age, busy
//! and stall), until it deflates or its sandbox stops running.

use crate::backend::{Backend, BalloonErr, BalloonStats, BALLOON_CALL_TIMEOUT};
use crate::config::{Config, MIB};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

/// Balloon statistics read at once per tick.
pub const STATS_CONCURRENCY: usize = 8;
/// Pulses running at once.
pub const PULSE_CONCURRENCY: usize = 4;
/// How often a pulse re-reads the balloon while it holds.
pub const POLL: Duration = Duration::from_millis(250);
/// Pause before the one retry of a failed deflate.
pub const DEFLATE_RETRY: Duration = Duration::from_millis(200);
/// A pulse is done once the balloon reached this share of its target (percent).
pub const REACHED_PCT: u64 = 85;

/// One pulse: the balloon target and the clean cache it is expected to evict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PulsePlan {
    pub target_mib: u32,
    pub expected_cache_mib: u64,
}

/// The pulse a guest of `vm_mem_mib` with these statistics gets, or `None` when it is not worth one.
///
/// The guest's balloon driver takes free pages first and only then evicts cache, so a target is worth a pulse only
/// when it exceeds the guest's free memory by at least `min_reclaim_mib`. The target leaves `max(headroom_mib, mem/5)`
/// of the guest's available memory and at least `max(512, mem/4)` of its RAM to the guest. A guest that ever
/// OOM-killed (or reports nothing yet) is never pulsed.
pub fn compute_pulse_target(vm_mem_mib: u64, s: &BalloonStats, cfg: &Config) -> Option<PulsePlan> {
    if s.oom_kill > 0 || s.total_memory == 0 {
        return None;
    }
    let avail_mib = s.available_memory / MIB;
    let free_mib = s.free_memory / MIB;
    let cache_mib = s.disk_caches / MIB;
    let total_mib = (s.total_memory / MIB).min(vm_mem_mib);
    if cache_mib < cfg.balloon_reclaim_min_cache_mib {
        return None;
    }
    let headroom = cfg.balloon_reclaim_headroom_mib.max(vm_mem_mib / 5);
    let min_guest_mib = 512u64.max(vm_mem_mib / 4);
    let max_target = total_mib.saturating_sub(min_guest_mib);
    let target_mib = avail_mib.saturating_sub(headroom).min(max_target);
    // Never more than the cache there is (available memory also counts other reclaimable memory).
    let expected_cache_mib = target_mib.saturating_sub(free_mib).min(cache_mib);
    if target_mib == 0 || expected_cache_mib < cfg.balloon_reclaim_min_reclaim_mib {
        return None;
    }
    Some(PulsePlan {
        target_mib: u32::try_from(target_mib).ok()?,
        expected_cache_mib,
    })
}

/// A running sandbox the tick may pulse.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: String,
    pub mem_mib: u64,
    /// Seconds since its last boot or resume.
    pub age_s: i64,
    /// Its sandbox lock is held (stop, destroy, save, resume...): never pulsed this tick.
    pub busy: bool,
}

/// Observability (`/v1/health`).
#[derive(Default)]
pub struct Counters {
    pub active: AtomicBool,
    pub pulses_total: AtomicU64,
    pub reclaimed_mib_total: AtomicU64,
    pub errors_total: AtomicU64,
    /// Unix seconds of the last tick (0: never ticked): the controller loop is alive (#554 M5).
    pub last_tick_at: AtomicI64,
}

/// What one tick did (tests and logs).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub active: bool,
    /// Pulsed, in the order they were picked (largest expected cache first).
    pub pulsed: Vec<String>,
    /// Deflated outside a pulse: queued in `needs_deflate`, or found inflated (sorted).
    pub deflated: Vec<String>,
}

struct InFlight {
    gen: u64,
    cancel: watch::Sender<bool>,
    done: watch::Receiver<bool>,
}

#[derive(Default)]
struct State {
    active: bool,
    /// Daemon shutdown: no pulse starts any more.
    stopping: bool,
    /// Sandboxes a save has frozen (or is about to): no pulse starts on them.
    frozen: HashMap<String, usize>,
    in_flight: HashMap<String, InFlight>,
    /// Earliest next pulse per sandbox.
    cooldown: HashMap<String, Instant>,
    /// Last `alloc_stall` seen per sandbox (cleared by each pulse: the first look after it is a fresh baseline).
    stalls: HashMap<String, u64>,
    /// Balloons that may still be inflated: from just before an inflate is requested until a deflate succeeds (or
    /// the VMM is gone). Drained on every tick; a save refuses to freeze while its sandbox is in it.
    needs_deflate: HashSet<String>,
}

pub struct BalloonCtl {
    cfg: Config,
    state: Mutex<State>,
    pub counters: Counters,
    gen: AtomicU64,
}

/// Held by a save from before its cancel-and-wait until after its thaw: no pulse starts on the sandbox meanwhile.
pub struct FreezeGuard {
    ctl: Arc<BalloonCtl>,
    id: String,
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        let mut st = self.ctl.state();
        if let Some(n) = st.frozen.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                st.frozen.remove(&self.id);
            }
        }
    }
}

/// A pulse's registration: dropping it (on every exit path, panics and aborts included) unregisters the pulse and
/// wakes whoever waits for it.
struct PulseGuard {
    ctl: Arc<BalloonCtl>,
    id: String,
    gen: u64,
    done: watch::Sender<bool>,
}

impl Drop for PulseGuard {
    fn drop(&mut self) {
        {
            let mut st = self.ctl.state();
            if st.in_flight.get(&self.id).is_some_and(|f| f.gen == self.gen) {
                st.in_flight.remove(&self.id);
            }
        }
        self.done.send_replace(true);
    }
}

impl BalloonCtl {
    pub fn new(cfg: &Config) -> Arc<BalloonCtl> {
        Arc::new(BalloonCtl {
            cfg: cfg.clone(),
            state: Mutex::new(State::default()),
            counters: Counters::default(),
            gen: AtomicU64::new(1),
        })
    }

    pub fn enabled(&self) -> bool {
        self.cfg.balloon_reclaim_enabled
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Hysteresis: on below `low_mib`, stays on until `MemAvailable >= high_mib`.
    pub fn observe(&self, mem_available_mib: u64) -> bool {
        let mut st = self.state();
        let was = st.active;
        st.active = if was {
            mem_available_mib < self.cfg.balloon_reclaim_high_mib
        } else {
            mem_available_mib < self.cfg.balloon_reclaim_low_mib
        };
        if st.active != was {
            eprintln!(
                "home-sandboxd: balloon reclaim {} (MemAvailable {mem_available_mib} MiB; on below {}, off at {})",
                if st.active { "on" } else { "off" },
                self.cfg.balloon_reclaim_low_mib,
                self.cfg.balloon_reclaim_high_mib
            );
        }
        self.counters.active.store(st.active, Ordering::SeqCst);
        st.active
    }

    /// No pulse starts on `id` until the guard drops.
    pub fn freeze(self: &Arc<Self>, id: &str) -> FreezeGuard {
        *self.state().frozen.entry(id.to_string()).or_insert(0) += 1;
        FreezeGuard {
            ctl: self.clone(),
            id: id.to_string(),
        }
    }

    pub fn is_frozen(&self, id: &str) -> bool {
        self.state().frozen.contains_key(id)
    }

    pub fn in_flight(&self) -> usize {
        self.state().in_flight.len()
    }

    /// `id`'s balloon may still be inflated (a deflate has not succeeded since its last inflate).
    pub fn needs_deflate(&self, id: &str) -> bool {
        self.state().needs_deflate.contains(id)
    }

    /// Ask the pulse on `id` (if any) to stop now; it deflates on its own. Never waits.
    pub fn cancel(&self, id: &str) {
        if let Some(f) = self.state().in_flight.get(id) {
            f.cancel.send_replace(true);
        }
    }

    /// Daemon shutdown: every pulse stops (and deflates), none starts any more.
    pub fn cancel_all(&self) {
        let mut st = self.state();
        st.stopping = true;
        for f in st.in_flight.values() {
            f.cancel.send_replace(true);
        }
    }

    /// Longest a cancelled pulse can take to finish: an inflate call in progress, the deflate and its retry.
    pub fn wait_limit(&self) -> Duration {
        BALLOON_CALL_TIMEOUT * 3 + DEFLATE_RETRY + Duration::from_secs(1)
    }

    /// Cancel the pulse on `id` (if any) and wait until it has deflated and unregistered. `false`: it did not finish
    /// within [`Self::wait_limit`] (the caller must not freeze the guest).
    pub async fn cancel_and_wait(&self, id: &str) -> bool {
        let rx = self.state().in_flight.get(id).map(|f| {
            f.cancel.send_replace(true);
            f.done.clone()
        });
        let Some(mut rx) = rx else {
            return true;
        };
        // A dropped sender (the pulse is gone) counts as done.
        let done = tokio::time::timeout(self.wait_limit(), async move {
            let _ = rx.wait_for(|d| *d).await;
        })
        .await
        .is_ok();
        if !done {
            eprintln!(
                "home-sandboxd: {id}: balloon pulse did not finish within {:?}",
                self.wait_limit()
            );
        }
        done
    }

    /// Register a pulse on `id`, atomically with the frozen check (a save that freezes after this sees it in flight
    /// and waits for it; one that froze before refuses it).
    fn begin(self: &Arc<Self>, id: &str) -> Option<(PulseGuard, watch::Receiver<bool>)> {
        let mut st = self.state();
        if st.stopping || st.frozen.contains_key(id) || st.in_flight.contains_key(id) {
            return None;
        }
        let (cancel, cancel_rx) = watch::channel(false);
        let (done_tx, done) = watch::channel(false);
        let gen = self.gen.fetch_add(1, Ordering::SeqCst);
        st.in_flight
            .insert(id.to_string(), InFlight { gen, cancel, done });
        st.cooldown.insert(
            id.to_string(),
            Instant::now() + Duration::from_secs(self.cfg.balloon_reclaim_cooldown_s),
        );
        Some((
            PulseGuard {
                ctl: self.clone(),
                id: id.to_string(),
                gen,
                done: done_tx,
            },
            cancel_rx,
        ))
    }

    /// Deflate `id` to 0; one retry after [`DEFLATE_RETRY`] while its VMM is still live. A VMM that is gone has no
    /// balloon left to deflate. Success takes `id` out of `needs_deflate`; a second failure puts it there.
    pub async fn deflate(&self, backend: &dyn Backend, id: &str) -> bool {
        let ok = match backend.balloon_set(id, 0).await {
            Ok(()) | Err(BalloonErr::NotLive) => true,
            Err(BalloonErr::Other(e)) => {
                tokio::time::sleep(DEFLATE_RETRY).await;
                match backend.balloon_set(id, 0).await {
                    Ok(()) => {
                        eprintln!("home-sandboxd: {id}: balloon deflate succeeded on retry (first: {e})");
                        true
                    }
                    Err(BalloonErr::NotLive) => true,
                    Err(BalloonErr::Other(e2)) => {
                        self.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                        eprintln!(
                            "home-sandboxd: {id}: BALLOON DEFLATE FAILED twice ({e}; {e2}): queued in needs_deflate, \
                             retried every tick; no warm save freezes it meanwhile"
                        );
                        false
                    }
                }
            }
        };
        let mut st = self.state();
        if ok {
            st.needs_deflate.remove(id);
        } else {
            st.needs_deflate.insert(id.to_string());
        }
        ok
    }

    /// Deflate every id in `ids`, at most [`PULSE_CONCURRENCY`] at once (#554 M4). Returns them, sorted.
    async fn deflate_all(self: &Arc<Self>, backend: &Arc<dyn Backend>, mut ids: Vec<String>) -> Vec<String> {
        ids.sort();
        let sem = Arc::new(Semaphore::new(PULSE_CONCURRENCY));
        let mut js = JoinSet::new();
        for id in ids.clone() {
            let (me, b, sem) = (self.clone(), backend.clone(), sem.clone());
            js.spawn(async move {
                let _p = sem.acquire_owned().await;
                me.deflate(b.as_ref(), &id).await
            });
        }
        while js.join_next().await.is_some() {}
        ids
    }

    /// `save_detached`, with [`Self::freeze`] held: cancel and wait out a pulse on `id`, then deflate its balloon if a
    /// failed deflate left it inflated (or, with reclaim on, its statistics say it is). `false`: it may still be
    /// inflated, so the caller must not `FIFREEZE` the guest (#554 P1-1, fail closed).
    pub async fn ensure_deflated_for_freeze(&self, backend: &dyn Backend, id: &str) -> bool {
        if !self.cancel_and_wait(id).await {
            return false;
        }
        let mut needs = self.needs_deflate(id);
        if !needs && self.enabled() {
            // Anything else that left it inflated (e.g. a daemon restart mid-pulse). Unreadable: nothing known.
            if let Ok(s) = backend.balloon_stats(id).await {
                needs = s.target_mib > 0 || s.actual_mib > 0;
            }
        }
        if needs && !self.deflate(backend, id).await {
            eprintln!("home-sandboxd: {id}: balloon may still be inflated: refusing to freeze the guest");
            return false;
        }
        !self.needs_deflate(id)
    }

    /// One pulse on `id` (statistics `base` read just before). Returns the MiB it reclaimed, or `None` when it did not
    /// start (frozen, already in flight, shutting down). Whatever happens after the inflate is requested, the balloon
    /// is deflated to 0 before this returns.
    pub async fn pulse(
        self: &Arc<Self>,
        backend: &Arc<dyn Backend>,
        id: &str,
        plan: PulsePlan,
        base: &BalloonStats,
    ) -> Option<u64> {
        let (guard, mut cancel) = self.begin(id)?;
        self.counters.pulses_total.fetch_add(1, Ordering::SeqCst);
        let t0 = Instant::now();
        let rss_before = backend.vm_rss_mib(id);
        let mut last: Option<BalloonStats> = None;
        // Before the inflate is requested: a pulse dropped anywhere after this still gets deflated by a later tick.
        self.state().needs_deflate.insert(id.to_string());
        let why = match backend.balloon_set(id, plan.target_mib).await {
            Err(e) => {
                if e != BalloonErr::NotLive {
                    self.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                }
                format!("inflate failed: {e}")
            }
            Ok(()) => {
                let deadline = t0 + Duration::from_millis(self.cfg.balloon_reclaim_hold_ms);
                loop {
                    if *cancel.borrow() {
                        break "cancelled".to_string();
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break "hold timeout".to_string();
                    }
                    tokio::select! {
                        _ = cancel.wait_for(|c| *c) => break "cancelled".to_string(),
                        _ = tokio::time::sleep(POLL.min(deadline - now)) => {}
                    }
                    match backend.balloon_stats(id).await {
                        Err(e) => {
                            if e != BalloonErr::NotLive {
                                self.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                            }
                            break format!("statistics failed: {e}");
                        }
                        Ok(s) => {
                            let oom = s.oom_kill > base.oom_kill;
                            let reached =
                                u64::from(s.actual_mib) * 100 >= u64::from(plan.target_mib) * REACHED_PCT;
                            last = Some(s);
                            if oom {
                                break "guest OOM kill".to_string();
                            }
                            if reached {
                                break "reached".to_string();
                            }
                        }
                    }
                }
            }
        };
        // Unconditional: every path above ends here.
        let deflated = self.deflate(backend.as_ref(), id).await;
        let rss_after = backend.vm_rss_mib(id);
        let reclaimed = match (rss_before, rss_after) {
            (Some(b), Some(a)) if b > a => b - a,
            _ => last
                .as_ref()
                .map(|s| (base.disk_caches.saturating_sub(s.disk_caches) / MIB).min(plan.expected_cache_mib))
                .unwrap_or(0),
        };
        self.counters
            .reclaimed_mib_total
            .fetch_add(reclaimed, Ordering::SeqCst);
        eprintln!(
            "home-sandboxd: {id}: balloon pulse to {} MiB (expected {} MiB of cache): {why}, ~{reclaimed} MiB \
             reclaimed, {} after {} ms",
            plan.target_mib,
            plan.expected_cache_mib,
            if deflated {
                "deflated"
            } else {
                "deflate FAILED twice; queued in needs_deflate"
            },
            t0.elapsed().as_millis()
        );
        // #554 P2-2: the balloon driver's own direct reclaim moved alloc_stall; the next look is a fresh baseline.
        self.state().stalls.remove(id);
        drop(guard);
        Some(reclaimed)
    }

    /// One controller tick: hysteresis on `mem_available_mib`, then (while on) pick and pulse the running sandboxes in
    /// `candidates` (all of them: the maps of departed ones are pruned against it). Awaits its pulses.
    pub async fn tick(
        self: &Arc<Self>,
        backend: &Arc<dyn Backend>,
        mem_available_mib: std::io::Result<u64>,
        candidates: Vec<Candidate>,
    ) -> TickReport {
        let mut rep = TickReport::default();
        self.counters
            .last_tick_at
            .store(crate::db::now(), Ordering::SeqCst);
        // Prune against the running set, and drain needs_deflate first: whatever the hysteresis or MemAvailable say,
        // and ignoring cooldown, age, busy and stall (#554 P1-1).
        let drain: Vec<String> = {
            let mut st = self.state();
            let running: HashSet<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
            let now = Instant::now();
            st.cooldown
                .retain(|id, until| running.contains(id.as_str()) && *until > now);
            st.stalls.retain(|id, _| running.contains(id.as_str()));
            st.needs_deflate.retain(|id| running.contains(id.as_str()));
            st.needs_deflate
                .iter()
                .filter(|id| !st.in_flight.contains_key(*id))
                .cloned()
                .collect()
        };
        if !drain.is_empty() {
            eprintln!("home-sandboxd: balloon reclaim: retrying the deflate of {drain:?}");
            rep.deflated = self.deflate_all(backend, drain).await;
        }
        let mem = match mem_available_mib {
            Ok(m) => m,
            Err(e) => {
                self.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                eprintln!("home-sandboxd: balloon reclaim: MemAvailable unreadable ({e}): tick skipped");
                rep.active = self.counters.active.load(Ordering::SeqCst);
                return rep;
            }
        };
        rep.active = self.observe(mem);
        let now = Instant::now();
        let eligible: Vec<Candidate> = {
            let st = self.state();
            if !rep.active || st.stopping {
                return rep;
            }
            candidates
                .into_iter()
                .filter(|c| {
                    !c.busy
                        && c.age_s >= i64::try_from(self.cfg.balloon_reclaim_min_age_s).unwrap_or(i64::MAX)
                        && !st.cooldown.contains_key(&c.id)
                        && !st.frozen.contains_key(&c.id)
                        && !st.in_flight.contains_key(&c.id)
                        && !st.needs_deflate.contains(&c.id)
                })
                .collect()
        };
        // Statistics, at most STATS_CONCURRENCY at once.
        let sem = Arc::new(Semaphore::new(STATS_CONCURRENCY));
        let mut js = JoinSet::new();
        for c in eligible {
            let (b, sem) = (backend.clone(), sem.clone());
            js.spawn(async move {
                let _p = sem.acquire_owned().await;
                let st = b.balloon_stats(&c.id).await;
                (c, st)
            });
        }
        let mut seen = vec![];
        while let Some(r) = js.join_next().await {
            if let Ok(x) = r {
                seen.push(x);
            }
        }
        let mut plans = vec![];
        let mut leftovers = vec![];
        for (c, st) in seen {
            let s = match st {
                Ok(s) => s,
                Err(BalloonErr::NotLive) => continue,
                Err(e) => {
                    self.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                    eprintln!("home-sandboxd: {}: balloon statistics: {e}", c.id);
                    continue;
                }
            };
            // Found inflated outside a pulse (e.g. a restart mid-pulse): deflated below, before the stall check can
            // back it off (#554 P1-1), and not pulsed this tick.
            if s.actual_mib > 0 || s.target_mib > 0 {
                eprintln!(
                    "home-sandboxd: {}: balloon at {} MiB (target {}) outside a pulse: deflating",
                    c.id, s.actual_mib, s.target_mib
                );
                leftovers.push(c.id);
                continue;
            }
            {
                let mut st = self.state();
                let prev = st.stalls.insert(c.id.clone(), s.alloc_stall);
                if prev.is_some_and(|p| s.alloc_stall > p) {
                    // The guest is short of memory by itself: back off for a cooldown.
                    st.cooldown.insert(
                        c.id.clone(),
                        now + Duration::from_secs(self.cfg.balloon_reclaim_cooldown_s),
                    );
                    continue;
                }
            }
            if let Some(p) = compute_pulse_target(c.mem_mib, &s, &self.cfg) {
                plans.push((c.id, p, s));
            }
        }
        if !leftovers.is_empty() {
            rep.deflated.extend(self.deflate_all(backend, leftovers).await);
            rep.deflated.sort();
        }
        plans.sort_by(|a, b| {
            b.1.expected_cache_mib
                .cmp(&a.1.expected_cache_mib)
                .then(a.0.cmp(&b.0))
        });
        plans.truncate(self.cfg.balloon_reclaim_max_per_tick);
        // Pulses, at most PULSE_CONCURRENCY at once.
        let sem = Arc::new(Semaphore::new(PULSE_CONCURRENCY));
        let mut js = JoinSet::new();
        for (id, plan, base) in plans {
            rep.pulsed.push(id.clone());
            let (me, b, sem) = (self.clone(), backend.clone(), sem.clone());
            js.spawn(async move {
                let _p = sem.acquire_owned().await;
                me.pulse(&b, &id, plan, &base).await
            });
        }
        while js.join_next().await.is_some() {}
        rep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;

    const M: u64 = MIB;

    fn cfg() -> Config {
        Config {
            balloon_reclaim_enabled: true,
            balloon_reclaim_min_age_s: 60,
            balloon_reclaim_hold_ms: 400,
            ..Config::default()
        }
    }

    /// A 2 GiB guest as seen live: 1990 MiB total, 1702 available, 310 free, 1478 cached.
    fn two_gib() -> BalloonStats {
        BalloonStats {
            total_memory: 1990 * M,
            available_memory: 1702 * M,
            free_memory: 310 * M,
            disk_caches: 1478 * M,
            ..Default::default()
        }
    }

    fn setup(c: Config) -> (Arc<BalloonCtl>, Arc<MockBackend>, Arc<dyn Backend>) {
        let mock = Arc::new(MockBackend::default());
        let b: Arc<dyn Backend> = mock.clone();
        (BalloonCtl::new(&c), mock, b)
    }

    fn cand(id: &str, mem: u64) -> Candidate {
        Candidate {
            id: id.into(),
            mem_mib: mem,
            age_s: 3600,
            busy: false,
        }
    }

    /// A 2 GiB guest with `cache` MiB of clean cache and 310 MiB free (available = free + cache - 86).
    fn with_cache(cache: u64) -> BalloonStats {
        BalloonStats {
            total_memory: 1990 * M,
            available_memory: (310 + cache).saturating_sub(86) * M,
            free_memory: 310 * M,
            disk_caches: cache * M,
            ..Default::default()
        }
    }

    #[test]
    fn pulse_target_math() {
        let c = cfg();
        // The live 2 GiB thread: headroom max(384, 409) = 409, floor max(512, 512) = 512, so the target is
        // min(1702 - 409, 1990 - 512) = 1293 MiB, of which 1293 - 310 = 983 MiB must come out of the cache.
        assert_eq!(
            compute_pulse_target(2048, &two_gib(), &c),
            Some(PulsePlan {
                target_mib: 1293,
                expected_cache_mib: 983
            })
        );
        // Too little cache to bother.
        let low = BalloonStats {
            disk_caches: 255 * M,
            ..two_gib()
        };
        assert_eq!(compute_pulse_target(2048, &low, &c), None);
        // The target is all free memory: the balloon would take only free pages, no cache (zero yield).
        let free = BalloonStats {
            free_memory: 1400 * M,
            ..two_gib()
        };
        assert_eq!(compute_pulse_target(2048, &free, &c), None);
        // Just under the minimum yield (1293 - 1102 = 191 < 192), and just at it.
        let under = BalloonStats {
            free_memory: 1102 * M,
            ..two_gib()
        };
        assert_eq!(compute_pulse_target(2048, &under, &c), None);
        let at = BalloonStats {
            free_memory: 1101 * M,
            ..two_gib()
        };
        assert_eq!(
            compute_pulse_target(2048, &at, &c).unwrap().expected_cache_mib,
            192
        );
        // A guest that OOM-killed, or that reported nothing yet, is never pulsed.
        let oom = BalloonStats {
            oom_kill: 1,
            ..two_gib()
        };
        assert_eq!(compute_pulse_target(2048, &oom, &c), None);
        assert_eq!(compute_pulse_target(2048, &BalloonStats::default(), &c), None);
        // headroom_mib above mem/5 wins: 1702 - 1024 = 678, 678 - 310 = 368.
        let big_headroom = Config {
            balloon_reclaim_headroom_mib: 1024,
            ..cfg()
        };
        assert_eq!(
            compute_pulse_target(2048, &two_gib(), &big_headroom),
            Some(PulsePlan {
                target_mib: 678,
                expected_cache_mib: 368
            })
        );
        // 8 GiB guest: headroom 8192/5 = 1638, floor 8192/4 = 2048 binds: min(7900 - 1638, 8100 - 2048) = 6052.
        let eight = BalloonStats {
            total_memory: 8100 * M,
            available_memory: 7900 * M,
            free_memory: 100 * M,
            disk_caches: 7600 * M,
            ..Default::default()
        };
        assert_eq!(
            compute_pulse_target(8192, &eight, &c),
            Some(PulsePlan {
                target_mib: 6052,
                expected_cache_mib: 5952
            })
        );
        // 1 GiB guest: the 512 MiB floor binds (1000 - 512 = 488 < 900 - 384).
        let one = BalloonStats {
            total_memory: 1000 * M,
            available_memory: 900 * M,
            free_memory: 50 * M,
            disk_caches: 800 * M,
            ..Default::default()
        };
        assert_eq!(
            compute_pulse_target(1024, &one, &c),
            Some(PulsePlan {
                target_mib: 488,
                expected_cache_mib: 438
            })
        );
        // A guest that reports more RAM than it was given is clamped to its size; the yield never exceeds its cache.
        let liar = BalloonStats {
            total_memory: 64 * 1024 * M,
            available_memory: 60 * 1024 * M,
            free_memory: 0,
            disk_caches: 300 * M,
            ..Default::default()
        };
        let p = compute_pulse_target(2048, &liar, &c).unwrap();
        assert_eq!((p.target_mib, p.expected_cache_mib), (2048 - 512, 300));
    }

    #[test]
    fn hysteresis_starts_below_low_and_stops_at_high() {
        let (ctl, _, _) = setup(cfg()); // low 24576, high 32768
        for (mem, want) in [
            (40_000, false),
            (24_576, false), // not below low
            (24_575, true),
            (20_000, true),
            (28_000, true), // between low and high: keeps reclaiming
            (32_767, true),
            (32_768, false), // back at high: stops
            (28_000, false), // between, coming from off: stays off
            (24_000, true),
        ] {
            assert_eq!(ctl.observe(mem), want, "MemAvailable {mem}");
            assert_eq!(ctl.counters.active.load(Ordering::SeqCst), want);
        }
    }

    #[tokio::test]
    async fn tick_ranks_filters_and_prunes() {
        let c = Config {
            balloon_reclaim_max_per_tick: 3,
            ..cfg()
        };
        let (ctl, mock, b) = setup(c);
        // Expected cache (target - 310 free): a 905, b 405, c 705, d 205; e (young) and f (busy) would yield more,
        // g has too little cache (200 < 256).
        for (id, cache) in [
            ("a", 1400),
            ("b", 900),
            ("c", 1200),
            ("d", 700),
            ("e", 1300),
            ("f", 1500),
            ("g", 200),
        ] {
            mock.balloon.insert(id, with_cache(cache), Some(1900));
        }
        let mut cands: Vec<Candidate> = ["a", "b", "c", "d", "g"].iter().map(|i| cand(i, 2048)).collect();
        cands.push(Candidate {
            age_s: 59,
            ..cand("e", 2048)
        });
        cands.push(Candidate {
            busy: true,
            ..cand("f", 2048)
        });
        // Above low: nothing is even read.
        let r = ctl.tick(&b, Ok(30_000), cands.clone()).await;
        assert_eq!(r, TickReport::default());
        assert_eq!(mock.balloon.stats_calls.load(Ordering::SeqCst), 0);
        // Below low: largest expected cache first, capped at max_per_tick; young, busy and low-cache ones skipped.
        let r = ctl.tick(&b, Ok(20_000), cands.clone()).await;
        assert!(r.active);
        assert_eq!(r.pulsed, vec!["a", "c", "b"]);
        for id in ["a", "c", "b"] {
            let sets = mock.balloon.sets(id);
            assert_eq!(sets.len(), 2, "{id}: {sets:?}");
            assert_eq!(sets[1], 0, "{id} deflated");
            assert_eq!(mock.balloon.get(id).unwrap().stats.actual_mib, 0);
        }
        for id in ["d", "e", "f", "g"] {
            assert!(mock.balloon.sets(id).is_empty(), "{id}");
        }
        assert_eq!(ctl.counters.pulses_total.load(Ordering::SeqCst), 3);
        assert!(ctl.counters.reclaimed_mib_total.load(Ordering::SeqCst) > 0);
        assert_eq!(ctl.in_flight(), 0);
        // Between low and high: still reclaiming; the three just pulsed are on cooldown, so d is next.
        let r = ctl.tick(&b, Ok(28_000), cands.clone()).await;
        assert_eq!(r.pulsed, vec!["d"]);
        // Departed sandboxes leave no state behind.
        let _ = ctl.tick(&b, Ok(20_000), vec![]).await;
        {
            let st = ctl.state();
            assert!(st.cooldown.is_empty() && st.stalls.is_empty() && st.in_flight.is_empty());
            assert!(st.needs_deflate.is_empty());
        }
    }

    #[tokio::test]
    async fn tick_maps_stay_bounded_over_many_vms() {
        let (ctl, mock, b) = setup(Config {
            balloon_reclaim_max_per_tick: 64,
            balloon_reclaim_hold_ms: 250,
            ..cfg()
        });
        for round in 0..3 {
            let ids: Vec<String> = (0..20).map(|i| format!("r{round}-{i}")).collect();
            for id in &ids {
                mock.balloon.insert(id, with_cache(900), None);
            }
            let cands = ids.iter().map(|i| cand(i, 2048)).collect();
            let r = ctl.tick(&b, Ok(20_000), cands).await;
            assert_eq!(r.pulsed.len(), 20);
            let st = ctl.state();
            assert!(
                st.cooldown.len() <= 20 && st.stalls.len() <= 20,
                "only this round's VMs are kept"
            );
        }
        assert!(
            mock.balloon.inflated_max.load(Ordering::SeqCst) <= PULSE_CONCURRENCY,
            "at most {PULSE_CONCURRENCY} balloons inflated at once"
        );
    }

    #[tokio::test]
    async fn pulses_run_at_most_four_at_once() {
        let (ctl, mock, b) = setup(Config {
            balloon_reclaim_hold_ms: 300,
            ..cfg()
        });
        mock.balloon.inflate_pct.store(0, Ordering::SeqCst); // never reaches its target: holds the full 300 ms
        let ids: Vec<String> = (0..12).map(|i| format!("v{i:02}")).collect();
        for id in &ids {
            mock.balloon.insert(id, with_cache(1000), None);
        }
        let t = Instant::now();
        let r = ctl
            .tick(&b, Ok(20_000), ids.iter().map(|i| cand(i, 2048)).collect())
            .await;
        assert_eq!(r.pulsed.len(), 8, "max_per_tick");
        assert_eq!(
            mock.balloon.inflated_max.load(Ordering::SeqCst),
            PULSE_CONCURRENCY
        );
        assert_eq!(
            mock.balloon.inflated_now.load(Ordering::SeqCst),
            0,
            "all deflated"
        );
        assert!(t.elapsed() >= Duration::from_millis(600), "two waves of four");
    }

    #[tokio::test]
    async fn a_balloon_left_inflated_is_deflated_before_any_pulse() {
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert(
            "x",
            BalloonStats {
                target_mib: 700,
                actual_mib: 650,
                alloc_stall: 9,
                ..with_cache(1400)
            },
            None,
        );
        // Its guest stalls (9 > 1): the leftover check still comes first (#554 P1-1).
        ctl.state().stalls.insert("x".into(), 1);
        let r = ctl.tick(&b, Ok(20_000), vec![cand("x", 2048)]).await;
        assert_eq!(r.deflated, vec!["x"]);
        assert!(r.pulsed.is_empty());
        assert_eq!(mock.balloon.sets("x"), vec![0]);
        assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0);
    }

    #[tokio::test]
    async fn every_pulse_ends_deflated() {
        let plan = PulsePlan {
            target_mib: 1293,
            expected_cache_mib: 983,
        };
        // (label, knobs, deflate expected as the last call)
        type Knob = fn(&MockBackend);
        let cases: Vec<(&str, Knob)> = vec![
            ("reached", |_| {}),
            ("hold timeout", |m| {
                m.balloon.inflate_pct.store(0, Ordering::SeqCst)
            }),
            ("statistics failed", |m| {
                m.balloon.fail_stats.store(true, Ordering::SeqCst)
            }),
            ("guest OOM kill", |m| {
                m.balloon.inflate_pct.store(10, Ordering::SeqCst);
                m.balloon.oom_on_inflate.store(true, Ordering::SeqCst)
            }),
            ("inflate failed", |m| {
                m.balloon.fail_inflate.store(true, Ordering::SeqCst)
            }),
        ];
        for (label, knob) in cases {
            let (ctl, mock, b) = setup(Config {
                balloon_reclaim_hold_ms: 2_000,
                ..cfg()
            });
            mock.balloon.insert("x", two_gib(), Some(2000));
            knob(&mock);
            let t = Instant::now();
            let r = ctl.pulse(&b, "x", plan, &two_gib()).await;
            assert!(r.is_some(), "{label}");
            let sets = mock.balloon.sets("x");
            assert_eq!(sets.last(), Some(&0), "{label}: {sets:?}");
            assert_eq!(sets.first(), Some(&1293), "{label}: {sets:?}");
            let st = mock.balloon.get("x").unwrap().stats;
            assert_eq!((st.target_mib, st.actual_mib), (0, 0), "{label}");
            assert_eq!(ctl.in_flight(), 0, "{label}");
            assert!(!ctl.needs_deflate("x"), "{label}");
            let el = t.elapsed();
            if label == "hold timeout" {
                assert!(el >= Duration::from_millis(1_900), "{label}: {el:?}");
            } else {
                assert!(el < Duration::from_millis(1_500), "{label} exits early: {el:?}");
            }
            let errs = ctl.counters.errors_total.load(Ordering::SeqCst);
            let want_err = matches!(label, "statistics failed" | "inflate failed");
            assert_eq!(errs > 0, want_err, "{label}: errors {errs}");
        }
        // Reclaim accounting: the RSS drop when the VMM's RSS is known, else the cache drop (capped).
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), Some(2000));
        assert_eq!(ctl.pulse(&b, "x", plan, &two_gib()).await, Some(1293));
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), None);
        assert_eq!(ctl.pulse(&b, "x", plan, &two_gib()).await, Some(983));
        assert_eq!(ctl.counters.reclaimed_mib_total.load(Ordering::SeqCst), 983);
    }

    /// #554 P1-1: a balloon whose deflate failed twice stays queued in `needs_deflate` and is deflated on the very next
    /// tick, with the default 120 s cooldown, whether reclaim is on or off, `MemAvailable` readable or not, and its
    /// guest stalling or not; it stays queued while the deflate keeps failing, and is forgotten once it stops running.
    #[tokio::test]
    async fn a_failed_deflate_is_retried_once_then_drained_on_every_tick() {
        let plan = PulsePlan {
            target_mib: 1293,
            expected_cache_mib: 983,
        };
        assert_eq!(cfg().balloon_reclaim_cooldown_s, 120, "the default cooldown");
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), None);
        mock.balloon.fail_deflates.store(1, Ordering::SeqCst);
        ctl.pulse(&b, "x", plan, &two_gib()).await.unwrap();
        assert_eq!(mock.balloon.sets("x"), vec![1293, 0, 0], "retried once");
        assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0);
        assert_eq!(ctl.counters.errors_total.load(Ordering::SeqCst), 0);
        assert!(!ctl.needs_deflate("x"));
        let mem = |label: &str| -> std::io::Result<u64> {
            match label {
                "reclaim on" | "stalling guest" => Ok(20_000),
                "reclaim off" => Ok(40_000),
                _ => Err(std::io::Error::other("no /proc/meminfo")),
            }
        };
        for label in [
            "reclaim on",
            "reclaim off",
            "MemAvailable unreadable",
            "stalling guest",
        ] {
            let (ctl, mock, b) = setup(cfg());
            mock.balloon.insert("x", two_gib(), None);
            mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
            if label == "stalling guest" {
                mock.balloon.stall_on_inflate.store(true, Ordering::SeqCst);
            }
            ctl.pulse(&b, "x", plan, &two_gib()).await.unwrap();
            assert_eq!(ctl.counters.errors_total.load(Ordering::SeqCst), 1, "{label}");
            assert!(ctl.needs_deflate("x"), "{label}");
            assert!(
                mock.balloon.get("x").unwrap().stats.actual_mib > 0,
                "{label}: left inflated"
            );
            if label == "stalling guest" {
                ctl.state().stalls.insert("x".into(), 0); // a baseline the stuck balloon's stalls rose above
            }
            let r = ctl.tick(&b, mem(label), vec![cand("x", 2048)]).await;
            assert_eq!(r.deflated, vec!["x"], "{label}");
            assert!(r.pulsed.is_empty(), "{label}");
            assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0, "{label}");
            assert_eq!(mock.balloon.sets("x").last(), Some(&0), "{label}");
            assert!(!ctl.needs_deflate("x"), "{label}");
        }
        // Still failing: retried on every tick, queued until it works.
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), None);
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        ctl.pulse(&b, "x", plan, &two_gib()).await.unwrap();
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        let r = ctl.tick(&b, Ok(40_000), vec![cand("x", 2048)]).await;
        assert_eq!(r.deflated, vec!["x"]);
        assert!(ctl.needs_deflate("x"));
        assert_eq!(ctl.counters.errors_total.load(Ordering::SeqCst), 2);
        let r = ctl.tick(&b, Ok(40_000), vec![cand("x", 2048)]).await;
        assert_eq!(r.deflated, vec!["x"]);
        assert!(!ctl.needs_deflate("x"));
        assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0);
        // Nothing queued: a tick deflates nothing.
        assert!(ctl
            .tick(&b, Ok(40_000), vec![cand("x", 2048)])
            .await
            .deflated
            .is_empty());
        // No longer running: forgotten.
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        mock.balloon.set_stats("x", two_gib());
        ctl.pulse(&b, "x", plan, &two_gib()).await.unwrap();
        assert!(ctl.needs_deflate("x"));
        let r = ctl.tick(&b, Ok(40_000), vec![]).await;
        assert!(r.deflated.is_empty() && !ctl.needs_deflate("x"));
        // A VMM that is gone needs no deflate and is no error.
        mock.balloon.remove("x");
        let errs = ctl.counters.errors_total.load(Ordering::SeqCst);
        assert!(ctl.deflate(b.as_ref(), "x").await);
        assert_eq!(ctl.counters.errors_total.load(Ordering::SeqCst), errs);
    }

    /// #554 P2-2: the stalls a pulse's own inflate causes never back its guest off; a rise outside a pulse still does.
    #[tokio::test]
    async fn a_pulse_s_own_alloc_stall_never_backs_its_guest_off() {
        let (ctl, mock, b) = setup(Config {
            balloon_reclaim_cooldown_s: 0,
            ..cfg()
        });
        mock.balloon.stall_on_inflate.store(true, Ordering::SeqCst);
        mock.balloon.insert("d", with_cache(900), None);
        let one = vec![cand("d", 2048)];
        assert_eq!(ctl.tick(&b, Ok(20_000), one.clone()).await.pulsed, vec!["d"]);
        assert_eq!(
            mock.balloon.get("d").unwrap().stats.alloc_stall,
            1,
            "the inflate stalled"
        );
        assert!(
            !ctl.state().stalls.contains_key("d"),
            "the pulse cleared its baseline"
        );
        // The next look (fresh cache, the stall count the pulse left): a new baseline, pulsed again, no backoff.
        mock.balloon.set_stats(
            "d",
            BalloonStats {
                alloc_stall: 1,
                ..with_cache(900)
            },
        );
        assert_eq!(ctl.tick(&b, Ok(20_000), one.clone()).await.pulsed, vec!["d"]);
        // A look without a pulse (too little cache) records a baseline...
        mock.balloon.set_stats(
            "d",
            BalloonStats {
                alloc_stall: 2,
                ..with_cache(100)
            },
        );
        assert!(ctl.tick(&b, Ok(20_000), one.clone()).await.pulsed.is_empty());
        assert_eq!(ctl.state().stalls.get("d"), Some(&2));
        // ...and a rise the controller did not cause backs it off for a cooldown.
        mock.balloon.set_stats(
            "d",
            BalloonStats {
                alloc_stall: 5,
                ..with_cache(900)
            },
        );
        assert!(
            ctl.tick(&b, Ok(20_000), one.clone()).await.pulsed.is_empty(),
            "backed off"
        );
        // Steady again: pulsed.
        assert_eq!(ctl.tick(&b, Ok(20_000), one.clone()).await.pulsed, vec!["d"]);
    }

    /// #554 P1-1: `save_detached` never freezes a guest whose balloon may still be inflated.
    #[tokio::test]
    async fn a_save_never_freezes_over_a_balloon_that_did_not_deflate() {
        let plan = PulsePlan {
            target_mib: 1293,
            expected_cache_mib: 983,
        };
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), None);
        let _g = ctl.freeze("x");
        assert!(
            ctl.ensure_deflated_for_freeze(b.as_ref(), "x").await,
            "nothing inflated"
        );
        assert!(mock.balloon.sets("x").is_empty(), "nothing to deflate");
        drop(_g);
        // A double failure left it inflated, and the deflate still fails: refused.
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        ctl.pulse(&b, "x", plan, &two_gib()).await.unwrap();
        let _g = ctl.freeze("x");
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        assert!(!ctl.ensure_deflated_for_freeze(b.as_ref(), "x").await);
        assert!(mock.balloon.get("x").unwrap().stats.actual_mib > 0);
        assert!(ctl.needs_deflate("x"));
        // The deflate works again: deflated first, then allowed.
        assert!(ctl.ensure_deflated_for_freeze(b.as_ref(), "x").await);
        assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0);
        assert!(!ctl.needs_deflate("x"));
        // Inflated without the controller knowing (a restart mid-pulse): read from the statistics and deflated first;
        // refused while that deflate fails.
        let inflated = BalloonStats {
            target_mib: 500,
            actual_mib: 480,
            ..two_gib()
        };
        mock.balloon.set_stats("x", inflated.clone());
        mock.balloon.fail_deflates.store(2, Ordering::SeqCst);
        assert!(!ctl.ensure_deflated_for_freeze(b.as_ref(), "x").await);
        mock.balloon.set_stats("x", inflated);
        assert!(ctl.ensure_deflated_for_freeze(b.as_ref(), "x").await);
        assert_eq!(mock.balloon.get("x").unwrap().stats.target_mib, 0);
        assert!(!ctl.needs_deflate("x"));
    }

    /// `save_detached`'s order: freeze (no new pulse), then cancel-and-wait (the one in flight deflates first), and only
    /// then FIFREEZE.
    #[tokio::test]
    async fn freeze_blocks_new_pulses_and_cancel_and_wait_deflates_first() {
        let plan = PulsePlan {
            target_mib: 1293,
            expected_cache_mib: 983,
        };
        let (ctl, mock, b) = setup(Config {
            balloon_reclaim_hold_ms: 20_000,
            ..cfg()
        });
        mock.balloon.inflate_pct.store(0, Ordering::SeqCst); // holds until cancelled
        mock.balloon.insert("x", two_gib(), None);
        // Frozen: no pulse starts, from a tick or directly.
        {
            let g = ctl.freeze("x");
            assert!(ctl.is_frozen("x"));
            assert_eq!(ctl.pulse(&b, "x", plan, &two_gib()).await, None);
            let r = ctl.tick(&b, Ok(20_000), vec![cand("x", 2048)]).await;
            assert!(r.pulsed.is_empty());
            assert!(mock.balloon.sets("x").is_empty());
            drop(g);
        }
        assert!(!ctl.is_frozen("x"));
        // In flight, then a save: cancel_and_wait returns only once the balloon is back at 0 and the pulse is gone.
        let (c2, b2) = (ctl.clone(), b.clone());
        let task = tokio::spawn(async move { c2.pulse(&b2, "x", plan, &two_gib()).await });
        let t = Instant::now();
        while mock.balloon.sets("x").is_empty() {
            assert!(t.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(ctl.in_flight(), 1);
        let t = Instant::now();
        let _g = ctl.freeze("x");
        assert!(ctl.cancel_and_wait("x").await);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(ctl.in_flight(), 0);
        assert_eq!(mock.balloon.sets("x"), vec![1293, 0]);
        assert_eq!(mock.balloon.get("x").unwrap().stats.actual_mib, 0);
        assert!(task.await.unwrap().is_some());
        // Nothing in flight: returns at once.
        assert!(ctl.cancel_and_wait("y").await);
        // Non-blocking cancel (stop/destroy) and shutdown.
        drop(_g);
        let (c3, b3) = (ctl.clone(), b.clone());
        let task = tokio::spawn(async move { c3.pulse(&b3, "x", plan, &two_gib()).await });
        while ctl.in_flight() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ctl.cancel("x");
        assert!(task.await.unwrap().is_some());
        assert_eq!(mock.balloon.sets("x").last(), Some(&0));
        ctl.cancel_all();
        assert_eq!(
            ctl.pulse(&b, "x", plan, &two_gib()).await,
            None,
            "no pulse after shutdown"
        );
        let r = ctl.tick(&b, Ok(20_000), vec![cand("x", 2048)]).await;
        assert!(r.pulsed.is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_mem_available_skips_the_tick() {
        let (ctl, mock, b) = setup(cfg());
        mock.balloon.insert("x", two_gib(), None);
        let r = ctl
            .tick(&b, Err(std::io::Error::other("no /proc")), vec![cand("x", 2048)])
            .await;
        assert!(r.pulsed.is_empty() && !r.active);
        assert_eq!(ctl.counters.errors_total.load(Ordering::SeqCst), 1);
        assert!(
            ctl.counters.last_tick_at.load(Ordering::SeqCst) > 0,
            "the loop is alive even so"
        );
        assert_eq!(mock.balloon.stats_calls.load(Ordering::SeqCst), 0);
    }
}
