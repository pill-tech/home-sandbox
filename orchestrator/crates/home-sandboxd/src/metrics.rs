//! `GET /metrics`: the daemon's counters and histograms, and their OpenMetrics 1.0 text.
//!
//! [`Metrics`] is what the daemon counts as it runs (atomics only: counting never waits); [`Gauges`] is the host as one
//! scrape found it, read by the API the way `GET /v1/health` reads it. [`render`] puts the two together.
//!
//! No label value comes from a request or a sandbox. Each is a variant of an enum below, a route template of
//! [`crate::api::ROUTES`] or this build's version, so the number of series is fixed when the daemon is built, and no
//! token, id, name, user label, host name or error text can get into a scrape.

use crate::api::ROUTES;
use crate::manager::Fail;
use std::fmt::{Display, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// An enum whose variants are the only values of a label, in the order of their names (so samples come out sorted).
macro_rules! label {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$vdoc])* $variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            const N: usize = Self::ALL.len();

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }
    };
}

label!(
    /// What an admission or a boot is for.
    Mode {
        Create = "create",
        Resume = "resume",
    }
);

label!(
    /// How an admission ended.
    Outcome {
        Admitted = "admitted",
        CapacityExhausted = "capacity_exhausted",
        /// Any other refusal: a bad request, an unknown image, a taken name, a disk that cannot resume, a host failure.
        Error = "error",
        ProviderPaused = "provider_paused",
        QuotaExceeded = "quota_exceeded",
    }
);

label!(
    /// What a new sandbox started from.
    Source {
        Base = "base",
        WarmBase = "warm_base",
    }
);

label!(
    /// Whether a create's image named a warm base.
    Lookup {
        Hit = "hit",
        Miss = "miss",
    }
);

label!(
    /// How a resume ended.
    ResumeResult {
        Error = "error",
        Ok = "ok",
    }
);

label!(
    /// What destroyed a sandbox.
    Trigger {
        Api = "api",
        BulkKill = "bulk_kill",
        Eviction = "eviction",
        Reap = "reap",
    }
);

label!(
    /// Why the API turned a caller away. A refusal's response carries it (as an extension) to where it is counted.
    AuthFailure {
        Forbidden = "forbidden",
        Unauthorized = "unauthorized",
    }
);

label!(
    /// An HTTP status class. `101 Switching Protocols` (a WebSocket that opened) counts as `2xx`.
    Class {
        C2xx = "2xx",
        C3xx = "3xx",
        C4xx = "4xx",
        C5xx = "5xx",
    }
);

label!(
    /// `true` / `false`.
    Flag {
        False = "false",
        True = "true",
    }
);

impl Outcome {
    pub fn of(f: &Fail) -> Outcome {
        match f {
            Fail::Capacity(_) => Outcome::CapacityExhausted,
            Fail::Quota { .. } => Outcome::QuotaExceeded,
            Fail::Coded(_, "provider_paused", _) => Outcome::ProviderPaused,
            _ => Outcome::Error,
        }
    }
}

impl Class {
    fn of(status: u16) -> Class {
        match status {
            0..=299 => Class::C2xx,
            300..=399 => Class::C3xx,
            400..=499 => Class::C4xx,
            _ => Class::C5xx,
        }
    }
}

/// The `route` of a request no route template matches.
pub const UNMATCHED: &str = "unmatched";

/// One counter.
#[derive(Default)]
struct Counter(AtomicU64);

impl Counter {
    fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A counter for each value of a label.
type PerLabel<const N: usize> = [Counter; N];

/// Upper bounds of a histogram's buckets: nanoseconds, and the `le` they are written as.
type Bounds = [(u64, &'static str)];

const MS: u64 = 1_000_000;

const ADMISSION_BOUNDS: &Bounds = &[
    (MS / 2, "0.0005"),
    (MS, "0.001"),
    (5 * MS / 2, "0.0025"),
    (5 * MS, "0.005"),
    (10 * MS, "0.01"),
    (25 * MS, "0.025"),
    (50 * MS, "0.05"),
    (100 * MS, "0.1"),
    (250 * MS, "0.25"),
    (500 * MS, "0.5"),
    (1000 * MS, "1.0"),
];

const BOOT_BOUNDS: &Bounds = &[
    (50 * MS, "0.05"),
    (100 * MS, "0.1"),
    (200 * MS, "0.2"),
    (350 * MS, "0.35"),
    (500 * MS, "0.5"),
    (750 * MS, "0.75"),
    (1000 * MS, "1.0"),
    (2000 * MS, "2.0"),
    (5000 * MS, "5.0"),
    (10_000 * MS, "10.0"),
    (30_000 * MS, "30.0"),
];

/// Durations in fixed buckets.
struct Histogram {
    bounds: &'static Bounds,
    /// How many fell into each bucket alone (not cumulative); the last one is `+Inf`.
    counts: Vec<AtomicU64>,
    sum_ns: AtomicU64,
}

impl Histogram {
    fn new(bounds: &'static Bounds) -> Histogram {
        Histogram {
            bounds,
            counts: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            sum_ns: AtomicU64::new(0),
        }
    }

    fn observe(&self, d: Duration) {
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let i = self.bounds.partition_point(|(le, _)| *le < ns);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
        self.counts[i].fetch_add(1, Ordering::Relaxed);
    }
}

/// Everything the daemon counts from its start on (nothing is kept across a restart).
pub struct Metrics {
    created: PerLabel<{ Source::N }>,
    lookups: PerLabel<{ Lookup::N }>,
    resumed: PerLabel<{ ResumeResult::N }>,
    destroyed: PerLabel<{ Trigger::N }>,
    bulk_kills: PerLabel<{ Flag::N }>,
    boot_failures: Counter,
    /// By [`Mode`].
    admission: [Histogram; Mode::N],
    decisions: [PerLabel<{ Outcome::N }>; Mode::N],
    boot: [Histogram; Mode::N],
    /// The route templates and [`UNMATCHED`], sorted, each with its counters by [`Class`].
    http: Vec<(&'static str, PerLabel<{ Class::N }>)>,
    auth_failures: PerLabel<{ AuthFailure::N }>,
}

impl Default for Metrics {
    fn default() -> Metrics {
        let mut routes: Vec<&'static str> = ROUTES.iter().map(|(_, r)| *r).collect();
        routes.push(UNMATCHED);
        routes.sort_unstable();
        routes.dedup();
        Metrics {
            created: Default::default(),
            lookups: Default::default(),
            resumed: Default::default(),
            destroyed: Default::default(),
            bulk_kills: Default::default(),
            boot_failures: Counter::default(),
            admission: std::array::from_fn(|_| Histogram::new(ADMISSION_BOUNDS)),
            decisions: Default::default(),
            boot: std::array::from_fn(|_| Histogram::new(BOOT_BOUNDS)),
            http: routes.into_iter().map(|r| (r, Default::default())).collect(),
            auth_failures: Default::default(),
        }
    }
}

impl Metrics {
    /// An admission was decided, `took` after the manager got the request.
    pub fn admission(&self, mode: Mode, outcome: Outcome, took: Duration) {
        self.admission[mode as usize].observe(took);
        self.decisions[mode as usize][outcome as usize].inc();
    }

    pub fn created(&self, from: Source) {
        self.created[from as usize].inc();
    }

    pub fn warm_base_lookup(&self, l: Lookup) {
        self.lookups[l as usize].inc();
    }

    pub fn resumed(&self, r: ResumeResult) {
        self.resumed[r as usize].inc();
    }

    pub fn destroyed(&self, by: Trigger) {
        self.destroyed[by as usize].inc();
    }

    pub fn bulk_kill(&self, dry_run: bool) {
        let f = if dry_run { Flag::True } else { Flag::False };
        self.bulk_kills[f as usize].inc();
    }

    /// A sandbox is running, `took` after its boot started.
    pub fn booted(&self, mode: Mode, took: Duration) {
        self.boot[mode as usize].observe(took);
    }

    pub fn boot_failed(&self) {
        self.boot_failures.inc();
    }

    /// A request was answered. `route`: its template, or [`UNMATCHED`] (as is one this build does not know).
    pub fn http_request(&self, route: &str, status: u16) {
        let at = |r: &str| self.http.binary_search_by(|(t, _)| (*t).cmp(r)).ok();
        if let Some(i) = at(route).or_else(|| at(UNMATCHED)) {
            self.http[i].1[Class::of(status) as usize].inc();
        }
    }

    pub fn auth_failure(&self, why: AuthFailure) {
        self.auth_failures[why as usize].inc();
    }
}

/// The host as one scrape found it. `None`: a probe failed, and the metrics that need it are left out.
#[derive(Clone, Debug, Default)]
pub struct Gauges {
    pub up: bool,
    pub paused: bool,
    pub pool_ok: bool,
    pub sandboxes: crate::db::StateCounts,
    pub active_vms: u32,
    pub max_vms: u32,
    pub resume_max_vms: u32,
    pub warm_bases: u64,
    pub endpoints_private: usize,
    pub endpoints_public: usize,
    pub fsck_runs: u64,
    pub fsck_repairs: u64,
    pub fsck_failures: u64,
    pub proactive_evictions: u64,
    pub trash_unlinked: u64,
    pub trash_pending: usize,
    pub balloon_enabled: bool,
    pub balloon_active: bool,
    pub balloon_pulses: u64,
    pub balloon_reclaimed_mib: u64,
    pub balloon_errors: u64,
    pub vcpu_allocated: u32,
    pub vcpu_budget: u32,
    pub resume_vcpu_budget: u32,
    pub ram_allocated_mib: u64,
    pub ram_budget_mib: u64,
    pub ram_starting_mib: u64,
    pub mem_available_mib: Option<u64>,
    pub mem_admittable_mib: Option<u64>,
    pub pool: Option<PoolGauges>,
    pub pool_floor_pct: f64,
    pub active_committed_bytes: u64,
    pub active_caps_bytes: u64,
    pub stopped_allocated_bytes: u64,
    pub snapshots_bytes: u64,
    pub persistent_used_bytes: u64,
    /// Whether every VMM is confined by Landlock, and in a cgroup v2 of its own ([`crate::backend::Confinement`]).
    pub landlock: bool,
    pub cgroup_v2: bool,
}

/// What depends on the pool's size.
#[derive(Clone, Copy, Debug, Default)]
pub struct PoolGauges {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub active_budget_bytes: u64,
    pub snapshots_budget_bytes: u64,
    pub persistent_cap_bytes: u64,
}

/// Writes OpenMetrics text, one family after another.
struct Text(String);

type Labels<'a> = &'a [(&'a str, &'a str)];

impl Text {
    /// A family's metadata. Its unit, if it has one, is the end of its name.
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
        for unit in ["seconds", "bytes"] {
            if name.strip_suffix(unit).is_some_and(|n| n.ends_with('_')) {
                let _ = writeln!(self.0, "# UNIT {name} {unit}");
            }
        }
        let _ = writeln!(self.0, "# HELP {name} {}", escaped(help));
    }

    fn sample(&mut self, name: &str, suffix: &str, labels: Labels, value: impl Display) {
        let _ = write!(self.0, "{name}{suffix}");
        for (i, (k, v)) in labels.iter().enumerate() {
            let open = if i == 0 { '{' } else { ',' };
            let _ = write!(self.0, "{open}{k}=\"{}\"", escaped(v));
        }
        let close = if labels.is_empty() { "" } else { "}" };
        let _ = writeln!(self.0, "{close} {value}");
    }

    fn gauge(&mut self, name: &str, help: &str, value: impl Display) {
        self.family(name, "gauge", help);
        self.sample(name, "", &[], value);
    }

    fn flag(&mut self, name: &str, help: &str, on: bool) {
        self.gauge(name, help, u8::from(on));
    }

    fn counter(&mut self, name: &str, help: &str, value: u64) {
        self.family(name, "counter", help);
        self.sample(name, "_total", &[], value);
    }

    /// One sample for each value of `label`.
    fn gauges(&mut self, name: &str, help: &str, label: &str, values: &[(&str, u64)]) {
        self.family(name, "gauge", help);
        for (v, n) in values {
            self.sample(name, "", &[(label, v)], n);
        }
    }

    fn counters<'a>(
        &mut self,
        name: &str,
        help: &str,
        label: &str,
        values: impl Iterator<Item = &'a str>,
        counts: &[Counter],
    ) {
        self.family(name, "counter", help);
        for (v, n) in values.zip(counts) {
            self.sample(name, "_total", &[(label, v)], n.get());
        }
    }

    /// One histogram for each [`Mode`].
    fn histograms(&mut self, name: &str, help: &str, all: &[Histogram; Mode::N]) {
        self.family(name, "histogram", help);
        for (mode, h) in Mode::ALL.iter().zip(all) {
            let mode = ("mode", mode.as_str());
            // `_count` is what the buckets hold, so the two agree however many are observed meanwhile.
            let mut n = 0;
            let les = h.bounds.iter().map(|(_, le)| *le).chain(["+Inf"]);
            for (le, c) in les.zip(&h.counts) {
                n += c.load(Ordering::Relaxed);
                self.sample(name, "_bucket", &[mode, ("le", le)], n);
            }
            let ns = h.sum_ns.load(Ordering::Relaxed);
            let sum = format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000);
            self.sample(name, "_sum", &[mode], sum);
            self.sample(name, "_count", &[mode], n);
        }
    }
}

/// A label value or help text as OpenMetrics quotes it.
fn escaped(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// `pct` percent as a ratio within `0..=1` (`0` for what is not a number).
fn ratio(pct: f64) -> f64 {
    if pct.is_finite() {
        (pct / 100.0).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn mib(n: u64) -> u64 {
    n.saturating_mul(1 << 20)
}

/// One whole scrape, `# EOF` included.
pub fn render(m: &Metrics, g: &Gauges) -> String {
    let mut t = Text(String::with_capacity(32 << 10));

    t.flag(
        "home_sandbox_up",
        "Whether the daemon takes new sandboxes: ok of GET /v1/health.",
        g.up,
    );
    t.flag(
        "home_sandbox_paused",
        "Whether the operator paused the daemon.",
        g.paused,
    );
    t.flag(
        "home_sandbox_pool_ok",
        "Whether the pool was above its free-space floor at the last check.",
        g.pool_ok,
    );
    t.family("home_sandbox_build", "info", "The daemon build.");
    let version = [("version", env!("CARGO_PKG_VERSION"))];
    t.sample("home_sandbox_build", "_info", &version, 1);

    let s = &g.sandboxes;
    t.gauges(
        "home_sandbox_sandboxes",
        "Sandboxes that are not destroyed, by state.",
        "state",
        &[
            ("failed", s.failed),
            ("running", s.running),
            ("starting", s.starting),
            ("stopped", s.stopped),
            ("stopping", s.stopping),
        ],
    );
    t.gauges(
        "home_sandbox_sandboxes_by_kind",
        "Sandboxes that are not destroyed, by kind.",
        "kind",
        &[("ephemeral", s.ephemeral), ("persistent", s.persistent)],
    );
    t.gauge(
        "home_sandbox_active_vms",
        "Sandboxes starting, running or stopping.",
        g.active_vms,
    );
    t.gauge(
        "home_sandbox_max_vms",
        "Active VMs a create may reach.",
        g.max_vms,
    );
    t.gauge(
        "home_sandbox_resume_max_vms",
        "Active VMs a resume may reach.",
        g.resume_max_vms,
    );
    t.gauge("home_sandbox_warm_bases", "Saved warm bases.", g.warm_bases);
    t.gauges(
        "home_sandbox_endpoints",
        "Open HTTPS endpoints.",
        "visibility",
        &[
            ("private", g.endpoints_private as u64),
            ("public", g.endpoints_public as u64),
        ],
    );

    t.counters(
        "home_sandbox_sandboxes_created",
        "Sandboxes admitted, by what they start from.",
        "source",
        Source::ALL.iter().map(|x| x.as_str()),
        &m.created,
    );
    t.counters(
        "home_sandbox_warm_base_lookups",
        "Images of create requests that named a warm base (hit) or did not (miss).",
        "result",
        Lookup::ALL.iter().map(|x| x.as_str()),
        &m.lookups,
    );
    t.counters(
        "home_sandbox_sandboxes_resumed",
        "Resumes that ended with the sandbox running (ok), or refused or failed (error).",
        "result",
        ResumeResult::ALL.iter().map(|x| x.as_str()),
        &m.resumed,
    );
    t.counters(
        "home_sandbox_sandboxes_destroyed",
        "Sandboxes destroyed, by what destroyed them.",
        "trigger",
        Trigger::ALL.iter().map(|x| x.as_str()),
        &m.destroyed,
    );
    t.counters(
        "home_sandbox_bulk_kills",
        "Bulk-kill requests carried out.",
        "dry_run",
        Flag::ALL.iter().map(|x| x.as_str()),
        &m.bulk_kills,
    );
    t.counter(
        "home_sandbox_boot_failures",
        "Sandbox boots that failed, on create or resume.",
        m.boot_failures.get(),
    );
    t.counter(
        "home_sandbox_fsck_runs",
        "Runs of e2fsck on stopped disks.",
        g.fsck_runs,
    );
    t.counter(
        "home_sandbox_fsck_repairs",
        "Runs of e2fsck that repaired a disk.",
        g.fsck_repairs,
    );
    t.counter(
        "home_sandbox_fsck_failures",
        "Runs of e2fsck that failed.",
        g.fsck_failures,
    );
    t.counter(
        "home_sandbox_proactive_evictions",
        "Stopped sandboxes evicted ahead of need (also counted as destroyed by eviction).",
        g.proactive_evictions,
    );
    t.counter(
        "home_sandbox_trash_unlinked",
        "Disks of evicted sandboxes deleted.",
        g.trash_unlinked,
    );
    t.counter(
        "home_sandbox_balloon_reclaim_pulses",
        "Balloon pulses that reclaimed guest page cache.",
        g.balloon_pulses,
    );
    t.counter(
        "home_sandbox_balloon_reclaim_reclaimed_bytes",
        "Host memory reclaimed by balloon pulses.",
        mib(g.balloon_reclaimed_mib),
    );
    t.counter(
        "home_sandbox_balloon_reclaim_errors",
        "Balloon reclaim errors.",
        g.balloon_errors,
    );

    t.histograms(
        "home_sandbox_admission_duration_seconds",
        "Time from a create or resume request to its verdict.",
        &m.admission,
    );
    let name = "home_sandbox_admission_decisions";
    t.family(name, "counter", "Verdicts on create and resume requests.");
    for (mode, by) in Mode::ALL.iter().zip(&m.decisions) {
        for (o, n) in Outcome::ALL.iter().zip(by) {
            let labels = [("mode", mode.as_str()), ("outcome", o.as_str())];
            t.sample(name, "_total", &labels, n.get());
        }
    }
    t.histograms(
        "home_sandbox_boot_duration_seconds",
        "Time from the start of a boot to the sandbox running.",
        &m.boot,
    );
    // A route shows up with its first request: most pairs never happen.
    let mut asked = m
        .http
        .iter()
        .flat_map(|(route, by)| Class::ALL.iter().zip(by).map(move |(c, n)| (*route, c, n.get())))
        .filter(|(.., n)| *n > 0)
        .peekable();
    if asked.peek().is_some() {
        let name = "home_sandbox_http_requests";
        t.family(
            name,
            "counter",
            "API requests answered, by route and status class.",
        );
        for (route, class, n) in asked {
            let labels = [("route", route), ("class", class.as_str())];
            t.sample(name, "_total", &labels, n);
        }
    }
    t.counters(
        "home_sandbox_auth_failures",
        "API requests refused for their token: none that is valid, or one that may not do it.",
        "reason",
        AuthFailure::ALL.iter().map(|x| x.as_str()),
        &m.auth_failures,
    );

    t.gauge(
        "home_sandbox_vcpu_allocated",
        "vCPUs of the active VMs.",
        g.vcpu_allocated,
    );
    t.gauge(
        "home_sandbox_vcpu_budget",
        "vCPUs a create may reach.",
        g.vcpu_budget,
    );
    t.gauge(
        "home_sandbox_resume_vcpu_budget",
        "vCPUs a resume may reach.",
        g.resume_vcpu_budget,
    );
    t.gauge(
        "home_sandbox_ram_allocated_bytes",
        "Nominal RAM of the active VMs.",
        mib(g.ram_allocated_mib),
    );
    t.gauge(
        "home_sandbox_ram_budget_bytes",
        "Nominal RAM a create may reach.",
        mib(g.ram_budget_mib),
    );
    t.gauge(
        "home_sandbox_ram_starting_bytes",
        "Nominal RAM of the VMs still starting.",
        mib(g.ram_starting_mib),
    );
    if let Some(n) = g.mem_available_mib {
        t.gauge(
            "home_sandbox_memory_available_bytes",
            "MemAvailable of the host.",
            mib(n),
        );
    }
    if let Some(n) = g.mem_admittable_mib {
        t.gauge(
            "home_sandbox_memory_admittable_bytes",
            "Host memory new VMs may still take.",
            mib(n),
        );
    }
    t.flag(
        "home_sandbox_balloon_reclaim_enabled",
        "Whether balloon reclaim is turned on.",
        g.balloon_enabled,
    );
    t.flag(
        "home_sandbox_balloon_reclaim_active",
        "Whether balloon reclaim is under way.",
        g.balloon_active,
    );
    if let Some(p) = &g.pool {
        t.gauge(
            "home_sandbox_pool_total_bytes",
            "Size of the pool file system.",
            p.total_bytes,
        );
        t.gauge(
            "home_sandbox_pool_free_bytes",
            "Space left in the pool file system.",
            p.free_bytes,
        );
        let free = p.free_bytes as f64 * 100.0 / p.total_bytes as f64;
        t.gauge(
            "home_sandbox_pool_free_ratio",
            "Share of the pool that is free.",
            ratio(free),
        );
    }
    t.gauge(
        "home_sandbox_pool_floor_ratio",
        "Share of the pool that must stay free.",
        ratio(g.pool_floor_pct),
    );
    t.gauge(
        "home_sandbox_active_committed_bytes",
        "Disk counted against the active budget: live caps, dormant disks, bases and the OCI reserve.",
        g.active_committed_bytes,
    );
    t.gauge(
        "home_sandbox_active_caps_bytes",
        "Disk caps of the active VMs.",
        g.active_caps_bytes,
    );
    t.gauge(
        "home_sandbox_stopped_allocated_bytes",
        "Disk allocated by sandboxes that are not active.",
        g.stopped_allocated_bytes,
    );
    if let Some(p) = &g.pool {
        t.gauge(
            "home_sandbox_active_budget_bytes",
            "The active disk budget.",
            p.active_budget_bytes,
        );
    }
    t.gauge(
        "home_sandbox_snapshots_bytes",
        "Disk used by warm bases.",
        g.snapshots_bytes,
    );
    if let Some(p) = &g.pool {
        t.gauge(
            "home_sandbox_snapshots_budget_bytes",
            "The disk budget of warm bases.",
            p.snapshots_budget_bytes,
        );
    }
    t.gauge(
        "home_sandbox_persistent_used_bytes",
        "Disk allocated by persistent sandboxes.",
        g.persistent_used_bytes,
    );
    if let Some(p) = &g.pool {
        t.gauge(
            "home_sandbox_persistent_cap_bytes",
            "The disk ceiling of persistent sandboxes.",
            p.persistent_cap_bytes,
        );
    }
    t.gauge(
        "home_sandbox_trash_pending",
        "Disks of evicted sandboxes still to be deleted.",
        g.trash_pending,
    );
    // Per-VM uids and Firecracker's own seccomp filters are not configurable.
    for (name, help, on) in [
        (
            "home_sandbox_confinement_per_vm_uid",
            "Whether every VMM runs under a uid of its own.",
            true,
        ),
        (
            "home_sandbox_confinement_seccomp_enabled",
            "Whether the VMMs run under the Firecracker seccomp filters.",
            true,
        ),
        (
            "home_sandbox_confinement_landlock_enabled",
            "Whether the VMMs are confined by Landlock.",
            g.landlock,
        ),
        (
            "home_sandbox_confinement_cgroup_v2_enabled",
            "Whether the VMMs run in delegated cgroup v2 groups.",
            g.cgroup_v2,
        ),
    ] {
        t.flag(name, help, on);
    }
    t.gauge(
        "home_sandbox_isolated_vms",
        "Active VMs of isolated sandboxes.",
        s.isolated_active,
    );

    t.0.push_str("# EOF\n");
    t.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests_bulk_metrics::{parse_openmetrics, Scrape};

    fn scrape(m: &Metrics, g: &Gauges) -> Scrape {
        let text = render(m, g);
        parse_openmetrics(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    #[test]
    fn label_values_are_sorted_and_plain() {
        fn check<T: Copy>(all: &[T], text: impl Fn(T) -> &'static str) {
            let v: Vec<&str> = all.iter().map(|x| text(*x)).collect();
            let mut sorted = v.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(v, sorted);
            assert!(v.iter().all(|s| escaped(s) == **s));
        }
        check(Mode::ALL, Mode::as_str);
        check(Outcome::ALL, Outcome::as_str);
        check(Source::ALL, Source::as_str);
        check(Lookup::ALL, Lookup::as_str);
        check(ResumeResult::ALL, ResumeResult::as_str);
        check(Trigger::ALL, Trigger::as_str);
        check(AuthFailure::ALL, AuthFailure::as_str);
        check(Class::ALL, Class::as_str);
        check(Flag::ALL, Flag::as_str);
    }

    #[test]
    fn histogram_buckets_are_cumulative_and_inclusive() {
        let m = Metrics::default();
        for d in [
            Duration::ZERO,
            Duration::from_micros(500),
            Duration::from_nanos(500_001),
            Duration::from_secs(1),
            Duration::from_secs(90),
        ] {
            m.admission(Mode::Create, Outcome::Admitted, d);
        }
        let s = scrape(&m, &Gauges::default());
        let le = |le: &str| {
            s.value(
                "home_sandbox_admission_duration_seconds_bucket",
                &[("mode", "create"), ("le", le)],
            )
        };
        assert_eq!(le("0.0005"), 2.0);
        assert_eq!(le("0.001"), 3.0);
        assert_eq!(le("0.5"), 3.0);
        assert_eq!(le("1.0"), 4.0);
        assert_eq!(le("+Inf"), 5.0);
        let of = |suffix: &str, mode: &str| {
            s.value(
                &format!("home_sandbox_admission_duration_seconds_{suffix}"),
                &[("mode", mode)],
            )
        };
        assert_eq!(of("count", "create"), 5.0);
        assert!((of("sum", "create") - 91.001_000_001).abs() < 1e-9);
        assert_eq!((of("count", "resume"), of("sum", "resume")), (0.0, 0.0));
    }

    #[test]
    fn every_refusal_has_an_outcome() {
        let coded = |c| Fail::Coded(503, c, String::new());
        let quota = Fail::Quota {
            used_bytes: 1,
            cap_bytes: 1,
            message: String::new(),
        };
        for (f, want) in [
            (Fail::Capacity(String::new()), Outcome::CapacityExhausted),
            (coded("provider_paused"), Outcome::ProviderPaused),
            (quota, Outcome::QuotaExceeded),
            (coded("unknown_image"), Outcome::Error),
            (Fail::BadRequest(String::new()), Outcome::Error),
            (Fail::Internal(String::new()), Outcome::Error),
        ] {
            assert_eq!(Outcome::of(&f), want, "{f:?}");
        }
    }

    #[test]
    fn requests_are_counted_under_known_routes_only() {
        let m = Metrics::default();
        for (route, status) in [
            ("/v1/sandboxes/{id}/exec/ws", 101),
            ("/v1/sandboxes/{id}", 200),
            ("/v1/sandboxes/{id}", 204),
            ("/v1/sandboxes/{id}", 404),
            ("/metrics", 503),
            (UNMATCHED, 404),
            ("/v1/sandboxes/sbx_0123456789abcdef", 404),
        ] {
            m.http_request(route, status);
        }
        let s = scrape(&m, &Gauges::default());
        let n = |route: &str, class: &str| {
            s.value(
                "home_sandbox_http_requests_total",
                &[("route", route), ("class", class)],
            )
        };
        assert_eq!(n("/v1/sandboxes/{id}/exec/ws", "2xx"), 1.0);
        assert_eq!(n("/v1/sandboxes/{id}", "2xx"), 2.0);
        assert_eq!(n("/v1/sandboxes/{id}", "4xx"), 1.0);
        assert_eq!(n("/metrics", "5xx"), 1.0);
        assert_eq!(n(UNMATCHED, "4xx"), 2.0);
        assert_eq!(s.family("home_sandbox_http_requests").len(), 5);
    }

    #[test]
    fn confinement_is_what_the_gauges_say() {
        for (landlock, cgroup_v2) in [(false, false), (true, false), (false, true)] {
            let g = Gauges {
                landlock,
                cgroup_v2,
                ..Gauges::default()
            };
            let s = scrape(&Metrics::default(), &g);
            let on = |what: &str| s.value(&format!("home_sandbox_confinement_{what}"), &[]) == 1.0;
            assert_eq!(
                (on("landlock_enabled"), on("cgroup_v2_enabled")),
                (landlock, cgroup_v2)
            );
            assert!(on("per_vm_uid") && on("seccomp_enabled"));
        }
    }

    #[test]
    fn failed_probes_leave_their_metrics_out() {
        let m = Metrics::default();
        let blind = scrape(&m, &Gauges::default());
        let seeing = scrape(
            &m,
            &Gauges {
                mem_available_mib: Some(3),
                mem_admittable_mib: Some(2),
                pool: Some(PoolGauges {
                    total_bytes: 400,
                    free_bytes: 100,
                    ..PoolGauges::default()
                }),
                pool_floor_pct: 10.0,
                ..Gauges::default()
            },
        );
        for name in [
            "home_sandbox_memory_available_bytes",
            "home_sandbox_memory_admittable_bytes",
            "home_sandbox_pool_total_bytes",
            "home_sandbox_pool_free_bytes",
            "home_sandbox_pool_free_ratio",
            "home_sandbox_active_budget_bytes",
            "home_sandbox_snapshots_budget_bytes",
            "home_sandbox_persistent_cap_bytes",
        ] {
            assert!(blind.family(name).is_empty(), "{name}");
            assert_eq!(seeing.family(name).len(), 1, "{name}");
        }
        assert_eq!(
            seeing.value("home_sandbox_memory_available_bytes", &[]),
            3_145_728.0
        );
        assert_eq!(seeing.value("home_sandbox_pool_free_ratio", &[]), 0.25);
        assert_eq!(seeing.value("home_sandbox_pool_floor_ratio", &[]), 0.1);
        // A pool of no size, or a floor that is no number, is still a number here.
        let odd = Gauges {
            pool: Some(PoolGauges::default()),
            pool_floor_pct: f64::NAN,
            ..Gauges::default()
        };
        assert_eq!(scrape(&m, &odd).value("home_sandbox_pool_free_ratio", &[]), 0.0);
    }

    #[test]
    fn text_is_escaped() {
        let mut t = Text(String::new());
        t.family("x", "gauge", "a \"b\"\\\nc");
        t.sample("x", "", &[("k", "q\"\\\n")], 1);
        assert_eq!(
            t.0,
            "# TYPE x gauge\n# HELP x a \\\"b\\\"\\\\\\nc\nx{k=\"q\\\"\\\\\\n\"} 1\n"
        );
    }
}
