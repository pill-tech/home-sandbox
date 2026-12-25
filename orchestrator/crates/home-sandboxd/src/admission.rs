//! Request clamps (`400`) and the fail-fast admission controller (`503 capacity_exhausted`).
//!
//! Admission only reads SQLite state plus `/proc/meminfo` and one `statvfs` (both taken before the DB lock),
//! so it answers in well under a millisecond; nothing heavy (disk images, TAPs, Firecracker) starts before it
//! says yes. A probe that cannot be read fails closed. Disk admission counts what every existing upper may
//! still grow to (P2-3), not just today's free space.
//!
//! RAM is gated twice. `MAX_ALLOCATABLE_RAM_MIB` caps the nominal guest RAM of active VMs and may exceed physical RAM
//! (Phase 5: 120 GiB of 2 GiB threads on a ~92 GiB host: guests are demand-paged and mostly idle). What keeps the
//! host out of OOM is the live guard, run on every `create` and both `resume` admissions:
//!
//! ```text
//! need   = req.mem_mib + SBX_VMM_OVERHEAD_MIB
//!        + sum over VMs still `starting` of (mem_mib + SBX_VMM_OVERHEAD_MIB)
//! usable = MemAvailable - HOST_RESERVE_MIB          (saturating; an unreadable MemAvailable refuses)
//! admit only if need <= usable                      (else 503 capacity_exhausted, "host memory pressure")
//! ```
//!
//! The new VM must be able to fault in all of its RAM plus its VMM overhead without touching the reserve: no
//! demand-paging discount is taken for it. VMs still `starting` are charged in full as well: `MemAvailable` was read
//! before they faulted anything in, so a burst of concurrent creates (each seeing the same `MemAvailable`) cannot
//! together promise the same free RAM twice. Once a VM is `running`, its real use is in `MemAvailable`. Guests that
//! later grow past what was free (page cache included) are contained by `OOMPolicy=continue` + the VMMs' `+500`
//! `oom_score_adj`; `SBX_BALLOON_FREE_PAGE_REPORTING` only returns RAM the guest has freed (not its page cache).
//!
//! Phase 5e: a `resume` ([`AdmitMode::Resume`]) is admitted under `MAX_VMS`, `SBX_VCPU_BUDGET` and
//! `MAX_ALLOCATABLE_RAM_MIB` each raised by its `SBX_RESUME_RESERVE_*` (thread tier: 60 create / 72 resume), so a host
//! saturated by fresh creates can still wake sleeping threads. Nothing else moves: the `MemAvailable` guard, the disk
//! floor, the disk commitments and tier 2 bind a resume into the reserve exactly as they bind a create.
//!
//! Disk (Phase 5e, dormant uppers): a live VM (`starting`/`running`/`stopping`) may grow its upper to its cap, so tier
//! 2 counts its cap and the commitments count `cap - allocated`. A dormant upper (`stopped`, or `failed` with its upper
//! still on disk) has no VMM and cannot grow: tier 2 counts only what it already allocates, and it commits nothing more
//! (its blocks are already gone from `statvfs`). A request carries its disk delta in bytes ([`Resources::disk_bytes`]):
//! a create its whole cap, a resume `cap - allocated`, so `stopped -> starting` conserves both sums exactly.

use crate::config::{Config, DISK_GIB, GIB, MEM_MIB, VCPU};
use std::fmt;
use std::io;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    pub vcpu: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    /// Phase 5e: the disk this admission adds to tier 2 and to the commitments, in bytes. A create: its whole cap
    /// (`disk_gib` GiB, what [`resources`] sets); a resume: `cap - allocated` of its dormant upper
    /// ([`Resources::for_resume`]).
    pub disk_bytes: u64,
}

impl Resources {
    /// Phase 5e: what resuming a dormant upper of `disk_gib` GiB that already allocates `allocated` bytes adds.
    pub fn for_resume(vcpu: u32, mem_mib: u32, disk_gib: u32, allocated: u64) -> Resources {
        Resources {
            vcpu,
            mem_mib,
            disk_gib,
            disk_bytes: (u64::from(disk_gib) * GIB).saturating_sub(allocated),
        }
    }
}

/// Phase 5e: which ceilings an admission is decided under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitMode {
    /// `MAX_VMS`, `SBX_VCPU_BUDGET`, `MAX_ALLOCATABLE_RAM_MIB`.
    Create,
    /// The same, each plus its `SBX_RESUME_RESERVE_*`.
    Resume,
}

impl AdmitMode {
    /// `(max VMs, nominal RAM budget MiB, vCPU budget)` this mode admits under (saturating; `Config::validate` refuses
    /// a reserve that would overflow).
    pub fn ceilings(self, cfg: &Config) -> (u32, u64, u32) {
        match self {
            AdmitMode::Create => (cfg.max_vms, cfg.ram_budget_mib, cfg.vcpu_budget),
            AdmitMode::Resume => (
                cfg.max_vms.saturating_add(cfg.resume_reserve_vms),
                cfg.ram_budget_mib.saturating_add(cfg.resume_reserve_ram_mib),
                cfg.vcpu_budget.saturating_add(cfg.resume_reserve_vcpu),
            ),
        }
    }
}

impl fmt::Display for AdmitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AdmitMode::Create => "create",
            AdmitMode::Resume => "resume",
        })
    }
}

fn clamp1(name: &str, v: Option<u32>, (lo, hi, def): (u32, u32, u32)) -> Result<u32, String> {
    match v {
        None => Ok(def),
        Some(v) if (lo..=hi).contains(&v) => Ok(v),
        Some(v) => Err(format!("{name}={v} is out of range {lo}..={hi}")),
    }
}

/// Validate requested sizes; out-of-range is a `400`, missing takes the built-in default.
pub fn resources(
    vcpu: Option<u32>,
    mem_mib: Option<u32>,
    disk_gib: Option<u32>,
) -> Result<Resources, String> {
    resources_for(&Config::default(), vcpu, mem_mib, disk_gib)
}

/// [`resources`] with this daemon's defaults (P2-11: `SBX_DEFAULT_VCPU` / `_MEM_MIB` / `_DISK_GIB`, validated inside
/// the same bounds) for whatever the create left out. The bounds of an explicit size never move.
pub fn resources_for(
    cfg: &Config,
    vcpu: Option<u32>,
    mem_mib: Option<u32>,
    disk_gib: Option<u32>,
) -> Result<Resources, String> {
    let with = |(lo, hi, _): (u32, u32, u32), def: u32| (lo, hi, def);
    let vcpu = clamp1("vcpu", vcpu, with(VCPU, cfg.default_vcpu))?;
    let mem_mib = clamp1("mem_mib", mem_mib, with(MEM_MIB, cfg.default_mem_mib))?;
    let disk_gib = clamp1("disk_gib", disk_gib, with(DISK_GIB, cfg.default_disk_gib))?;
    Ok(Resources {
        vcpu,
        mem_mib,
        disk_gib,
        disk_bytes: u64::from(disk_gib) * GIB,
    })
}

/// What the controller decides on (read under the DB lock).
#[derive(Clone, Copy, Debug, Default)]
pub struct HostState {
    /// VMs in `starting`, `running` or `stopping`.
    pub active_vms: u32,
    /// Sum of `mem_mib` of those VMs.
    pub allocated_mib: u64,
    /// Sum of `vcpu` of those VMs.
    pub allocated_vcpu: u32,
    /// VMs in `starting` and the sum of their `mem_mib`: admitted, not yet resident (see the module docs).
    pub starting_vms: u32,
    pub starting_mib: u64,
    /// Disk still promised to live uppers: for every `starting`/`running`/`stopping` row, `disk_gib` minus what its
    /// upper already allocated. Phase 5e: dormant uppers (`stopped`, or `failed` with an upper) promise nothing.
    pub committed_disk_bytes: u64,
    /// Tier 2: the caps (`disk_gib`) of the live rows plus what every dormant upper already allocates.
    pub active_disk_bytes: u64,
}

/// One `statvfs` of the pool.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DiskStat {
    /// Bytes unprivileged writers can still use (`f_bavail`; Btrfs reports unallocated + free).
    pub free_bytes: u64,
    pub total_bytes: u64,
}

impl DiskStat {
    pub fn free_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.free_bytes as f64 * 100.0 / self.total_bytes as f64
        }
    }
    /// Bytes the floor keeps free.
    pub fn floor_bytes(&self, floor_pct: f64) -> u64 {
        (self.total_bytes as f64 * floor_pct / 100.0).ceil() as u64
    }
}

/// Probes run OUTSIDE the DB mutex (M4): a slow pool never wedges the API.
pub trait Probe: Send + Sync {
    fn mem_available_mib(&self) -> io::Result<u64>;
    fn disk(&self, path: &Path) -> io::Result<DiskStat>;
    fn disk_free_pct(&self, path: &Path) -> io::Result<f64> {
        self.disk(path).map(|d| d.free_pct())
    }
}

pub struct RealProbe;

pub fn parse_mem_available(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb / 1024)
}

impl Probe for RealProbe {
    fn mem_available_mib(&self) -> io::Result<u64> {
        let s = std::fs::read_to_string("/proc/meminfo")?;
        parse_mem_available(&s).ok_or_else(|| io::Error::other("no MemAvailable in /proc/meminfo"))
    }

    fn disk(&self, path: &Path) -> io::Result<DiskStat> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: statvfs fills the zeroed struct; c is a valid NUL-terminated path.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if st.f_blocks == 0 {
            return Err(io::Error::other("statvfs reports 0 blocks"));
        }
        let frsize = if st.f_frsize > 0 { st.f_frsize } else { st.f_bsize };
        Ok(DiskStat {
            free_bytes: st.f_bavail.saturating_mul(frsize),
            total_bytes: st.f_blocks.saturating_mul(frsize),
        })
    }
}

/// Probe readings taken before the DB lock.
pub struct Readings {
    pub mem_available_mib: io::Result<u64>,
    pub disk: io::Result<DiskStat>,
    /// Bytes of the bases dir (EROFS images, kernel, upper templates), counted in tier 2.
    pub bases_bytes: u64,
}

pub fn read_probes(cfg: &Config, probe: &dyn Probe) -> Readings {
    Readings {
        mem_available_mib: probe.mem_available_mib(),
        disk: probe.disk(&cfg.pool_root),
        bases_bytes: crate::storage::bases_bytes(cfg),
    }
}

/// Tier 2 budget in bytes for a pool of `total` bytes.
pub fn active_budget_bytes(cfg: &Config, total: u64) -> u64 {
    (total as f64 * cfg.active_budget_pct / 100.0) as u64
}

/// Tier 1 (cold snapshots) budget in bytes for a pool of `total` bytes.
pub fn snap_budget_bytes(cfg: &Config, total: u64) -> u64 {
    (total as f64 * cfg.snap_budget_pct / 100.0) as u64
}

/// OSS Phase 2: the persistent sandboxes' disk ceiling for a pool of `total` bytes:
/// `total * persistent_cap_pct_effective / 100`, capped at `SBX_PERSISTENT_CAP_GIB` when set. `0`: persistent
/// sandboxes are off.
pub fn persistent_cap_bytes(cfg: &Config, total: u64) -> u64 {
    let pct = (total as f64 * (cfg.persistent_cap_pct_effective() / 100.0)) as u64;
    match cfg.persistent_cap_gib {
        Some(g) => pct.min(g.saturating_mul(GIB)),
        None => pct,
    }
}

/// OSS Phase 2 (M4): the `507 persistent_quota_exceeded` message for `used + add` bytes against a ceiling of `cap`
/// bytes, naming where the ceiling comes from ([`Config::persistent_cap_source`]): an explicit
/// `SBX_PERSISTENT_CAP_PCT=0` and an unset one derived to 0 from a small `SBX_ACTIVE_BUDGET_PCT` read differently.
pub fn persistent_quota_message(cfg: &Config, used: u64, add: u64, cap: u64) -> String {
    let gib = |b: u64| b as f64 / GIB as f64;
    if cap == 0 {
        format!(
            "persistent sandboxes are disabled on this host: the persistent ceiling is 0 ({})",
            cfg.persistent_cap_source()
        )
    } else {
        format!(
            "persistent ceiling: {:.1} GiB held + {:.1} GiB requested > {:.1} GiB ({})",
            gib(used),
            gib(add),
            gib(cap),
            cfg.persistent_cap_source()
        )
    }
}

/// OSS Phase 2: what the non-destroyed persistent sandboxes `rows` (`(id, disk_gib, state, upper_alloc_bytes)`,
/// [`crate::db::Db::persistent_rows`]) hold against the ceiling, given the uppers' allocations `allocated`.
///
/// For admission (`live_at_cap`), as tier 2 counts them: a live upper (`starting`/`running`/`stopping`) at its cap
/// (it may grow to it), a dormant one at what it allocates (its cap when unmeasured, `0` for a `failed` row without an
/// upper). For `/v1/health` (`!live_at_cap`): what every upper physically allocates now.
pub fn persistent_used_bytes(
    rows: &[(String, u32, String, Option<u64>)],
    allocated: &std::collections::HashMap<String, u64>,
    live_at_cap: bool,
) -> u64 {
    rows.iter()
        .map(|(id, gib, state, cached)| {
            let cap = u64::from(*gib) * GIB;
            let alloc = allocated.get(id).copied().or(*cached);
            match state.as_str() {
                "starting" | "running" | "stopping" if live_at_cap => cap,
                "stopped" if live_at_cap => alloc.unwrap_or(cap),
                _ => alloc.unwrap_or(0),
            }
        })
        .fold(0u64, |a, b| a.saturating_add(b))
}

/// `home-sandboxd --check-config` warnings (m7) for a pool of `total` bytes holding `bases` bytes of bases, with
/// the live `@oci-cache` qgroup limit when it could be read.
pub fn config_warnings(cfg: &Config, total: u64, bases: u64, oci_limit: Option<u64>) -> Vec<String> {
    let mut w = vec![];
    let active = active_budget_bytes(cfg, total);
    let reserve = cfg.oci_cache_reserve_gib * GIB;
    if bases + reserve >= active {
        w.push(format!(
            "bases ({:.1} GiB) + SBX_OCI_CACHE_RESERVE_GIB ({} GiB) reach SBX_ACTIVE_BUDGET_PCT ({}% = {:.1} GiB of the \
             {:.1} GiB pool): every create will be refused with 503",
            bases as f64 / GIB as f64,
            cfg.oci_cache_reserve_gib,
            cfg.active_budget_pct,
            active as f64 / GIB as f64,
            total as f64 / GIB as f64
        ));
    }
    match oci_limit {
        Some(l) if l != reserve => w.push(format!(
            "the live @oci-cache qgroup limit is {:.1} GiB but SBX_OCI_CACHE_RESERVE_GIB is {} GiB: tier 2 counts the \
             wrong cache size (set it to OCI_CACHE_MAX_GB)",
            l as f64 / GIB as f64,
            cfg.oci_cache_reserve_gib
        )),
        Some(_) => {}
        None => w.push(format!(
            "could not read the @oci-cache qgroup limit (not Btrfs, quotas off, or not root): \
             SBX_OCI_CACHE_RESERVE_GIB={} is unverified",
            cfg.oci_cache_reserve_gib
        )),
    }
    w
}

/// Which admission gate refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    MaxVms,
    RamBudget,
    VcpuBudget,
    /// `MemAvailable` unreadable, or too low above the host reserve.
    HostMemoryPressure,
    /// The pool could not be `statvfs`ed.
    DiskProbe,
    DiskFloor,
    DiskCommitments,
    ActiveBudget,
}

impl Gate {
    /// Refusals that evicting `stopped` sandboxes' kept uppers can cure (`create` and, Phase 5e, `resume`). A
    /// positive list: every other gate never evicts. Phase 5e: only tier 2. A dormant upper commits nothing, so evicting
    /// one frees no `DiskCommitments` at once (its blocks reach `statvfs` only after the background unlink and Btrfs'
    /// next commit).
    pub fn evictable(self) -> bool {
        matches!(self, Gate::ActiveBudget)
    }
}

/// A `503` admission refusal: the gate, its message, and for the disk gates how many bytes are missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub gate: Gate,
    pub msg: String,
    /// `DiskCommitments` / `ActiveBudget`: bytes the request is over by (what evictions must free); else 0.
    pub short_bytes: u64,
}

impl Refusal {
    fn new(gate: Gate, msg: String) -> Refusal {
        Refusal {
            gate,
            msg,
            short_bytes: 0,
        }
    }
}

/// RAM the VMs still `starting` are charged by the `MemAvailable` guard: their guest RAM plus VMM overhead each.
pub fn starting_charge_mib(cfg: &Config, host: &HostState) -> u64 {
    host.starting_mib + u64::from(host.starting_vms) * cfg.vmm_overhead_mib
}

/// What the `MemAvailable` guard could still admit right now (`/v1/health` `mem_admittable_mib`): one VM of `m` MiB
/// fits when `m + SBX_VMM_OVERHEAD_MIB` is at most this.
pub fn mem_admittable_mib(cfg: &Config, mem_available_mib: u64, host: &HostState) -> u64 {
    mem_available_mib
        .saturating_sub(cfg.host_reserve_mib)
        .saturating_sub(starting_charge_mib(cfg, host))
}

/// The admission decision for one new VM. `Err` carries the `503` message.
pub fn admit(cfg: &Config, r: &Readings, host: HostState, req: Resources) -> Result<(), String> {
    admit_gated(cfg, r, host, req).map_err(|f| f.msg)
}

/// [`admit`], saying which gate refused (a `create`).
pub fn admit_gated(cfg: &Config, r: &Readings, host: HostState, req: Resources) -> Result<(), Refusal> {
    admit_gated_for(cfg, r, host, req, AdmitMode::Create)
}

/// [`admit_gated`] under the ceilings of `mode` (Phase 5e: a `resume` may use the resume reserve).
pub fn admit_gated_for(
    cfg: &Config,
    r: &Readings,
    host: HostState,
    req: Resources,
    mode: AdmitMode,
) -> Result<(), Refusal> {
    let (max_vms, ram_budget_mib, vcpu_budget) = mode.ceilings(cfg);
    if host.active_vms >= max_vms {
        return Err(Refusal::new(
            Gate::MaxVms,
            format!("max concurrent VMs reached ({}/{max_vms})", host.active_vms),
        ));
    }
    let want = host.allocated_mib.saturating_add(u64::from(req.mem_mib));
    if want > ram_budget_mib {
        return Err(Refusal::new(
            Gate::RamBudget,
            format!(
                "RAM budget exhausted: {} MiB allocated + {} MiB requested > {ram_budget_mib} MiB",
                host.allocated_mib, req.mem_mib
            ),
        ));
    }
    if u64::from(host.allocated_vcpu) + u64::from(req.vcpu) > u64::from(vcpu_budget) {
        return Err(Refusal::new(
            Gate::VcpuBudget,
            format!(
                "vCPU budget exhausted: {} allocated + {} requested > {vcpu_budget}",
                host.allocated_vcpu, req.vcpu
            ),
        ));
    }
    let avail = match &r.mem_available_mib {
        Ok(a) => *a,
        Err(e) => {
            return Err(Refusal::new(
                Gate::HostMemoryPressure,
                format!("cannot read host MemAvailable: {e}"),
            ))
        }
    };
    let usable = avail.saturating_sub(cfg.host_reserve_mib);
    let pending = starting_charge_mib(cfg, &host);
    let need = u64::from(req.mem_mib) + cfg.vmm_overhead_mib + pending;
    if need > usable {
        return Err(Refusal::new(
            Gate::HostMemoryPressure,
            format!(
                "host memory pressure: MemAvailable {avail} MiB - reserve {} MiB < {} MiB requested + {} MiB VMM overhead \
                 + {pending} MiB for {} VM(s) still starting",
                cfg.host_reserve_mib, req.mem_mib, cfg.vmm_overhead_mib, host.starting_vms
            ),
        ));
    }
    let d = match &r.disk {
        Ok(d) => *d,
        Err(e) => {
            return Err(Refusal::new(
                Gate::DiskProbe,
                format!("cannot statvfs {}: {e}", cfg.pool_root.display()),
            ))
        }
    };
    let free = d.free_pct();
    if free < cfg.disk_floor_pct {
        return Err(Refusal::new(
            Gate::DiskFloor,
            format!(
                "disk floor: {} has {free:.1}% free < {}% floor",
                cfg.pool_root.display(),
                cfg.disk_floor_pct
            ),
        ));
    }
    // P2-3: every live upper may still grow to its cap, and so may this one (a resume: by what its upper has not
    // allocated yet). All of that must fit above the floor. Dormant uppers cannot grow (Phase 5e).
    let headroom = d.free_bytes.saturating_sub(d.floor_bytes(cfg.disk_floor_pct));
    let need = req.disk_bytes.saturating_add(host.committed_disk_bytes);
    if need > headroom {
        return Err(Refusal {
            gate: Gate::DiskCommitments,
            msg: format!(
                "disk commitments: {:.1} GiB requested ({mode}) + {:.1} GiB promised to live uppers > {:.1} GiB free above the {}% floor",
                req.disk_bytes as f64 / GIB as f64,
                host.committed_disk_bytes as f64 / GIB as f64,
                headroom as f64 / GIB as f64,
                cfg.disk_floor_pct
            ),
            short_bytes: need - headroom,
        });
    }
    // Tier 2: live uppers at their caps, dormant ones at what they allocate, this request's delta, the bases and the
    // OCI cache's reserve stay within SBX_ACTIVE_BUDGET_PCT of the pool (tier 1, the snapshots, has its own share; the
    // floor is tier 3).
    let budget = active_budget_bytes(cfg, d.total_bytes);
    let uppers = host.active_disk_bytes.saturating_add(req.disk_bytes);
    let active = uppers
        .saturating_add(r.bases_bytes)
        .saturating_add(cfg.oci_cache_reserve_gib.saturating_mul(GIB));
    if active > budget {
        return Err(Refusal {
            gate: Gate::ActiveBudget,
            msg: format!(
                "active budget: {:.1} GiB of uppers (live caps + dormant allocations, this {mode} included) + {:.1} GiB bases + {} GiB OCI cache > {:.1} GiB ({}% of the pool)",
                uppers as f64 / GIB as f64,
                r.bases_bytes as f64 / GIB as f64,
                cfg.oci_cache_reserve_gib,
                budget as f64 / GIB as f64,
                cfg.active_budget_pct
            ),
            short_bytes: active - budget,
        });
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    pub const TIB: u64 = 1 << 40;

    pub struct FakeProbe {
        pub mem: AtomicU64,
        /// Free percent * 100 of `total`.
        pub disk: AtomicU64,
        pub total: AtomicU64,
        pub fail: AtomicBool,
        /// When > 0: the `disk_drop_after`-th `disk()` call and later ones report 1% free.
        pub disk_drop_after: AtomicU64,
        pub disk_calls: AtomicU64,
    }

    impl FakeProbe {
        pub fn new(mem_mib: u64, free_pct: f64) -> FakeProbe {
            FakeProbe {
                mem: AtomicU64::new(mem_mib),
                disk: AtomicU64::new((free_pct * 100.0) as u64),
                total: AtomicU64::new(4 * TIB),
                fail: Default::default(),
                disk_drop_after: AtomicU64::new(0),
                disk_calls: AtomicU64::new(0),
            }
        }
    }

    impl Probe for FakeProbe {
        fn mem_available_mib(&self) -> io::Result<u64> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("probe down"));
            }
            Ok(self.mem.load(Ordering::SeqCst))
        }
        fn disk(&self, _: &Path) -> io::Result<DiskStat> {
            let total = self.total.load(Ordering::SeqCst);
            let n = self.disk_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let after = self.disk_drop_after.load(Ordering::SeqCst);
            let pct = if after > 0 && n >= after {
                100
            } else {
                self.disk.load(Ordering::SeqCst)
            };
            Ok(DiskStat {
                free_bytes: (total as u128 * pct as u128 / 10_000) as u64,
                total_bytes: total,
            })
        }
    }

    fn st(n: u32, mib: u64) -> HostState {
        HostState {
            active_vms: n,
            allocated_mib: mib,
            allocated_vcpu: n * 2,
            starting_vms: 0,
            starting_mib: 0,
            committed_disk_bytes: 0,
            active_disk_bytes: 0,
        }
    }

    fn adm(cfg: &Config, p: &FakeProbe, h: HostState, r: Resources) -> Result<(), String> {
        admit(cfg, &read_probes(cfg, p), h, r)
    }

    #[test]
    fn clamps() {
        assert_eq!(
            resources(None, None, None).unwrap(),
            Resources {
                vcpu: 2,
                mem_mib: 2048,
                disk_gib: 16,
                disk_bytes: 16 * GIB,
            }
        );
        assert!(resources(Some(0), None, None).is_err());
        assert!(resources(Some(17), None, None).is_err());
        assert!(resources(None, Some(511), None).is_err());
        assert!(resources(None, Some(32769), None).is_err());
        assert!(resources(None, None, Some(3)).is_err());
        assert_eq!(
            resources(None, None, Some(257)).unwrap_err(),
            "disk_gib=257 is out of range 4..=256"
        );
        for gib in [64, 65, 128, 256] {
            let r = resources(Some(16), Some(32768), Some(gib)).unwrap();
            assert_eq!((r.disk_gib, r.disk_bytes), (gib, u64::from(gib) * GIB));
        }
        assert!(resources(Some(1), Some(512), Some(4)).is_ok());
    }

    #[test]
    fn every_gate_rejects_fast() {
        let cfg = Config::default();
        let ok = FakeProbe::new(90_000, 50.0);
        let r = resources(Some(2), None, None).unwrap();
        let t = Instant::now();
        assert!(adm(&cfg, &ok, st(0, 0), r).is_ok());
        // max VMs
        assert!(adm(&cfg, &ok, st(16, 0), r)
            .unwrap_err()
            .contains("max concurrent"));
        // RAM budget: 80 GiB total, 39 x 2 GiB = 78 GiB allocated (VM cap raised so RAM binds), a 40th fits, a 41st
        // does not.
        let wide = Config {
            max_vms: 64,
            vcpu_budget: 128,
            ..Config::default()
        };
        assert!(adm(&wide, &ok, st(39, 39 * 2048), r).is_ok());
        assert!(adm(&wide, &ok, st(40, 40 * 2048), r)
            .unwrap_err()
            .contains("RAM budget"));
        // live MemAvailable minus the 12 GiB reserve, for the 2 GiB default plus 64 MiB of VMM overhead
        let tight = FakeProbe::new(12288 + 2048 + 64 - 1, 50.0);
        assert!(adm(&cfg, &tight, st(0, 0), r)
            .unwrap_err()
            .contains("memory pressure"));
        let just = FakeProbe::new(12288 + 2048 + 64, 50.0);
        assert!(adm(&cfg, &just, st(0, 0), r).is_ok());
        // 10% disk floor
        let full = FakeProbe::new(90_000, 9.9);
        assert!(adm(&cfg, &full, st(0, 0), r).unwrap_err().contains("disk floor"));
        // probe failure fails closed
        let down = FakeProbe::new(90_000, 50.0);
        down.fail.store(true, Ordering::SeqCst);
        assert!(adm(&cfg, &down, st(0, 0), r).is_err());
        assert!(t.elapsed().as_millis() < 500);
    }

    /// The Phase 5 tier daemon.env: 60 VMs, 120 vCPUs, 120 GiB nominal RAM on a host with ~92 GiB; Phase 5e: plus a
    /// 12 VM / 24 vCPU / 24 GiB resume reserve.
    fn thread_tier() -> Config {
        let mut c = Config::default();
        c.apply_env(
            "MAX_VMS=60\nSBX_VCPU_BUDGET=120\nMAX_ALLOCATABLE_RAM_MIB=122880\nHOST_RESERVE_MIB=12288\n\
             SBX_OCI_CACHE_RESERVE_GIB=50\nSBX_STOPPED_TTL_S=1209600\nSBX_RESUME_RESERVE_VMS=12\n\
             SBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=24576\n",
        )
        .unwrap();
        c.validate().unwrap();
        c
    }

    fn gate_for(
        cfg: &Config,
        p: &FakeProbe,
        h: HostState,
        r: Resources,
        mode: AdmitMode,
    ) -> Result<(), Refusal> {
        admit_gated_for(cfg, &read_probes(cfg, p), h, r, mode)
    }

    /// `n` live thread VMs (2 vCPU / 2 GiB each).
    fn threads(n: u32) -> HostState {
        st(n, u64::from(n) * 2048)
    }

    #[test]
    fn create_stops_at_60_while_resume_goes_to_72() {
        let cfg = thread_tier();
        let p = FakeProbe::new(200_000, 50.0);
        let def = resources(None, None, None).unwrap();
        let resume = Resources::for_resume(2, 2048, 16, 0);
        assert_eq!(AdmitMode::Create.ceilings(&cfg), (60, 122_880, 120));
        assert_eq!(AdmitMode::Resume.ceilings(&cfg), (72, 147_456, 144));
        let t = Instant::now();
        // 59 live: one more of either kind.
        assert!(gate_for(&cfg, &p, threads(59), def, AdmitMode::Create).is_ok());
        assert!(gate_for(&cfg, &p, threads(59), resume, AdmitMode::Resume).is_ok());
        // 60/60: a create is refused on the VM count, every resume up to the 72nd is admitted.
        let f = gate_for(&cfg, &p, threads(60), def, AdmitMode::Create).unwrap_err();
        assert_eq!(f.gate, Gate::MaxVms);
        assert!(f.msg.contains("(60/60)"), "{f:?}");
        for n in 60..72 {
            assert!(
                gate_for(&cfg, &p, threads(n), resume, AdmitMode::Resume).is_ok(),
                "resume #{}",
                n + 1
            );
            assert_eq!(
                gate_for(&cfg, &p, threads(n), def, AdmitMode::Create)
                    .unwrap_err()
                    .gate,
                Gate::MaxVms,
                "create at {n}"
            );
        }
        // 72/72: the reserve is used up.
        let f = gate_for(&cfg, &p, threads(72), resume, AdmitMode::Resume).unwrap_err();
        assert_eq!(f.gate, Gate::MaxVms);
        assert!(f.msg.contains("(72/72)"), "{f:?}");
        // The reserve's vCPUs and RAM bind on their own too: 144 vCPUs and 147456 MiB nominal.
        let mut h = threads(65);
        h.allocated_vcpu = 143;
        let f = gate_for(&cfg, &p, h, resume, AdmitMode::Resume).unwrap_err();
        assert_eq!(f.gate, Gate::VcpuBudget);
        assert!(f.msg.contains("143 allocated + 2 requested > 144"), "{f:?}");
        h.allocated_vcpu = 142;
        assert!(gate_for(&cfg, &p, h, resume, AdmitMode::Resume).is_ok());
        let mut h = threads(65);
        h.allocated_mib = 147_456 - 2047;
        let f = gate_for(&cfg, &p, h, resume, AdmitMode::Resume).unwrap_err();
        assert_eq!(f.gate, Gate::RamBudget);
        assert!(f.msg.contains("> 147456 MiB"), "{f:?}");
        h.allocated_mib = 147_456 - 2048;
        assert!(gate_for(&cfg, &p, h, resume, AdmitMode::Resume).is_ok());
        // A create never sees the reserve: 120 vCPUs and 122880 MiB stay its budgets.
        let mut h = threads(50);
        h.allocated_vcpu = 119;
        assert_eq!(
            gate_for(&cfg, &p, h, def, AdmitMode::Create).unwrap_err().gate,
            Gate::VcpuBudget
        );
        let mut h = threads(50);
        h.allocated_mib = 122_880 - 2047;
        assert_eq!(
            gate_for(&cfg, &p, h, def, AdmitMode::Create).unwrap_err().gate,
            Gate::RamBudget
        );
        // `admit` / `admit_gated` stay the create path.
        assert!(admit(&cfg, &read_probes(&cfg, &p), threads(60), resume).is_err());
        assert_eq!(
            admit_gated(&cfg, &read_probes(&cfg, &p), threads(60), resume)
                .unwrap_err()
                .gate,
            Gate::MaxVms
        );
        // Without a reserve (the built-in default), a resume has exactly the create ceilings.
        let plain = Config::default();
        assert_eq!(
            AdmitMode::Resume.ceilings(&plain),
            AdmitMode::Create.ceilings(&plain)
        );
        assert_eq!(
            gate_for(&plain, &p, threads(16), resume, AdmitMode::Resume)
                .unwrap_err()
                .gate,
            Gate::MaxVms
        );
        assert!(t.elapsed().as_millis() < 500, "{:?}", t.elapsed());
    }

    #[test]
    fn a_resume_into_the_reserve_keeps_every_safety_gate() {
        let cfg = thread_tier();
        let resume = Resources::for_resume(2, 2048, 16, 0);
        let h = threads(66);
        // The live MemAvailable guard: exactly as for a create, nothing reserved for the reserve.
        let e = gate_for(
            &cfg,
            &FakeProbe::new(12_288 + 2048 + 63, 50.0),
            h,
            resume,
            AdmitMode::Resume,
        )
        .unwrap_err();
        assert_eq!(e.gate, Gate::HostMemoryPressure);
        assert!(gate_for(
            &cfg,
            &FakeProbe::new(12_288 + 2048 + 64, 50.0),
            h,
            resume,
            AdmitMode::Resume
        )
        .is_ok());
        let mut starting = h;
        starting.starting_vms = 1;
        starting.starting_mib = 2048;
        assert_eq!(
            gate_for(
                &cfg,
                &FakeProbe::new(12_288 + 2048 + 64, 50.0),
                starting,
                resume,
                AdmitMode::Resume
            )
            .unwrap_err()
            .gate,
            Gate::HostMemoryPressure,
            "a VM still starting is charged in full"
        );
        let down = FakeProbe::new(90_000, 50.0);
        down.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            gate_for(&cfg, &down, h, resume, AdmitMode::Resume)
                .unwrap_err()
                .gate,
            Gate::HostMemoryPressure
        );
        // The pool floor.
        assert_eq!(
            gate_for(&cfg, &FakeProbe::new(90_000, 9.9), h, resume, AdmitMode::Resume)
                .unwrap_err()
                .gate,
            Gate::DiskFloor
        );
        // Disk commitments: 1 TiB at 12 % free is ~20.5 GiB of headroom; live uppers promise 10 GiB, the resume's
        // empty 16 GiB upper 16 more.
        let p = FakeProbe::new(90_000, 12.0);
        p.total.store(TIB, Ordering::SeqCst);
        let mut hd = h;
        hd.committed_disk_bytes = 10 * GIB;
        let f = gate_for(&cfg, &p, hd, resume, AdmitMode::Resume).unwrap_err();
        assert_eq!(f.gate, Gate::DiskCommitments);
        assert!(f.msg.contains("(resume)"), "{f:?}");
        // Tier 2 (65 % of 1 TiB = 665.6 GiB, minus the 50 GiB OCI reserve).
        let p = FakeProbe::new(90_000, 80.0);
        p.total.store(TIB, Ordering::SeqCst);
        let mut ha = h;
        ha.active_disk_bytes = 600 * GIB;
        let f = gate_for(&cfg, &p, ha, resume, AdmitMode::Resume).unwrap_err();
        assert_eq!(f.gate, Gate::ActiveBudget);
        assert!(f.msg.contains("this resume included"), "{f:?}");
    }

    #[test]
    fn a_resume_is_charged_exactly_its_uppers_unallocated_cap() {
        assert_eq!(Resources::for_resume(2, 2048, 16, 10 * GIB).disk_bytes, 6 * GIB);
        assert_eq!(Resources::for_resume(2, 2048, 16, 0).disk_bytes, 16 * GIB);
        assert_eq!(
            Resources::for_resume(2, 2048, 16, 17 * GIB).disk_bytes,
            0,
            "an upper over its cap (metadata) adds nothing"
        );
        assert_eq!(resources(None, None, Some(4)).unwrap().disk_bytes, 4 * GIB);
        let mut cfg = thread_tier();
        cfg.oci_cache_reserve_gib = 0;
        // 1 TiB, 11 % free: ~10.2 GiB of headroom above the floor. A fresh 16 GiB create does not fit; resuming a
        // dormant 16 GiB upper that already holds 10 GiB adds only 6 GiB and does.
        let p = FakeProbe::new(90_000, 11.0);
        p.total.store(TIB, Ordering::SeqCst);
        let h = threads(10);
        let create = resources(None, None, None).unwrap();
        let resume = Resources::for_resume(2, 2048, 16, 10 * GIB);
        assert_eq!(
            gate_for(&cfg, &p, h, create, AdmitMode::Create).unwrap_err().gate,
            Gate::DiskCommitments
        );
        assert!(gate_for(&cfg, &p, h, resume, AdmitMode::Resume).is_ok());
        // Tier 2 conserves bytes across `stopped -> starting`: the dormant 10 GiB already counted, plus the 6 GiB
        // delta, is exactly the 16 GiB cap the live row counts afterwards. 1 TiB at 80 % free: tier 2 is 665.6 GiB.
        let p = FakeProbe::new(90_000, 80.0);
        p.total.store(TIB, Ordering::SeqCst);
        let budget = active_budget_bytes(&cfg, TIB);
        let others = budget - 16 * GIB - 4096; // the rest of tier 2, leaving the bases' room
        let r = Readings {
            mem_available_mib: Ok(90_000),
            disk: p.disk(Path::new("/")),
            bases_bytes: 4096,
        };
        let mut before = h;
        before.active_disk_bytes = others + 10 * GIB; // dormant: its allocation
        assert!(admit_gated_for(&cfg, &r, before, resume, AdmitMode::Resume).is_ok());
        before.active_disk_bytes += 1;
        let f = admit_gated_for(&cfg, &r, before, resume, AdmitMode::Resume).unwrap_err();
        assert_eq!((f.gate, f.short_bytes), (Gate::ActiveBudget, 1));
    }

    #[test]
    fn memory_guard_binds_before_the_overcommitted_ram_budget() {
        let cfg = thread_tier();
        let def = resources(None, None, None).unwrap();
        assert_eq!(def.mem_mib, 2048);
        // 45 threads (90 GiB nominal) are well inside the 120 GiB budget, 120 vCPUs and 60 VMs...
        let h = st(45, 45 * 2048);
        let t = Instant::now();
        assert!(adm(&cfg, &FakeProbe::new(40_000, 50.0), h, def).is_ok());
        // ...but once they are resident and MemAvailable nears HOST_RESERVE_MIB, a 46th is refused at once.
        for avail in [0, 12_288, 12_288 + 2048, 12_288 + 2048 + 63] {
            let e = adm(&cfg, &FakeProbe::new(avail, 50.0), h, def).unwrap_err();
            assert!(
                e.contains("host memory pressure") && e.contains("64 MiB VMM overhead"),
                "{avail}: {e}"
            );
        }
        assert!(adm(&cfg, &FakeProbe::new(12_288 + 2048 + 64, 50.0), h, def).is_ok());
        // A larger explicit size needs all of its RAM free above the reserve, not just the default's.
        let large = resources(Some(8), Some(16384), Some(64)).unwrap();
        assert!(adm(&cfg, &FakeProbe::new(12_288 + 16384, 50.0), h, large)
            .unwrap_err()
            .contains("host memory pressure"));
        assert!(t.elapsed().as_millis() < 500, "{:?}", t.elapsed());
    }

    #[test]
    fn memory_guard_charges_vms_still_starting() {
        let cfg = thread_tier();
        let def = resources(None, None, None).unwrap();
        // 20 GiB free above the reserve: room for 9 defaults at 2048 + 64 MiB each (19008 MiB), not 10.
        let p = FakeProbe::new(12_288 + 20_480, 50.0);
        let mut h = st(0, 0);
        for n in 0..9 {
            h.starting_vms = n;
            h.starting_mib = u64::from(n) * 2048;
            h.active_vms = n;
            h.allocated_mib = h.starting_mib;
            h.allocated_vcpu = n * 2;
            assert!(adm(&cfg, &p, h, def).is_ok(), "the {}th of a burst", n + 1);
        }
        h.starting_vms = 9;
        h.starting_mib = 9 * 2048;
        let e = adm(&cfg, &p, h, def).unwrap_err();
        assert!(e.contains("for 9 VM(s) still starting"), "{e}");
        // Once they run, their real use is in MemAvailable instead and they are not charged twice.
        h.starting_vms = 0;
        h.starting_mib = 0;
        assert!(adm(&cfg, &p, h, def).is_ok());
        assert_eq!(starting_charge_mib(&cfg, &st(0, 0)), 0);
        let mut s2 = st(2, 4096);
        s2.starting_vms = 2;
        s2.starting_mib = 4096;
        assert_eq!(starting_charge_mib(&cfg, &s2), 4096 + 128);
        assert_eq!(mem_admittable_mib(&cfg, 12_288 + 10_000, &s2), 10_000 - 4224);
        assert_eq!(mem_admittable_mib(&cfg, 100, &s2), 0);
    }

    #[test]
    fn memory_guard_fails_closed_and_honours_a_custom_overhead() {
        let mut cfg = thread_tier();
        let def = resources(None, None, None).unwrap();
        let down = FakeProbe::new(90_000, 50.0);
        down.fail.store(true, Ordering::SeqCst);
        assert!(adm(&cfg, &down, st(0, 0), def)
            .unwrap_err()
            .contains("cannot read host MemAvailable"));
        cfg.vmm_overhead_mib = 256;
        assert!(adm(&cfg, &FakeProbe::new(12_288 + 2048 + 255, 50.0), st(0, 0), def).is_err());
        assert!(adm(&cfg, &FakeProbe::new(12_288 + 2048 + 256, 50.0), st(0, 0), def).is_ok());
    }

    #[test]
    fn thread_tier_disk_holds_140_sleeping_threads() {
        // A production-sized host: a 3.47 TiB pool (65 % tier 2 = 2309.7 GiB), ~7.7 GiB of bases, a 50 GiB OCI reserve.
        let cfg = thread_tier();
        let total: u64 = 2_480_071_100_416 * 100 / 65;
        let p = FakeProbe::new(90_000, 99.0);
        p.total.store(total, Ordering::SeqCst);
        let r = Readings {
            mem_available_mib: Ok(90_000),
            disk: p.disk(Path::new("/")),
            bases_bytes: 7_700 * (1 << 20),
        };
        let def = resources(None, None, None).unwrap();
        let mut h = st(0, 0);
        h.active_disk_bytes = 139 * 16 * GIB;
        h.committed_disk_bytes = 139 * 16 * GIB;
        // 2309.7 - 7.5 - 50 = 2252.2 GiB of uppers: 140 x 16 GiB fit, a 141st does not.
        assert!(
            admit(&cfg, &r, h, def).is_ok(),
            "the 140th 16 GiB thread fits tier 2"
        );
        h.active_disk_bytes = 140 * 16 * GIB;
        assert!(admit(&cfg, &r, h, def).unwrap_err().contains("active budget"));
        // The old 200 GiB reserve held only 131 (2102.2 GiB of uppers).
        let old = Config {
            oci_cache_reserve_gib: 200,
            ..cfg.clone()
        };
        h.active_disk_bytes = 131 * 16 * GIB;
        assert!(admit(&old, &r, h, def).unwrap_err().contains("active budget"));
    }

    #[test]
    fn vcpu_budget() {
        let cfg = Config::default(); // 32 vCPUs
        let ok = FakeProbe::new(90_000, 50.0);
        let r = resources(Some(16), Some(1024), Some(4)).unwrap();
        let mut h = st(1, 1024);
        h.allocated_vcpu = 16;
        assert!(adm(&cfg, &ok, h, r).is_ok());
        h.allocated_vcpu = 17;
        assert!(adm(&cfg, &ok, h, r).unwrap_err().contains("vCPU budget"));
    }

    #[test]
    fn disk_commitments_count_existing_uppers() {
        let cfg = Config::default(); // 10% floor
                                     // 1 TiB pool, 20% free = 204.8 GiB free, floor 102.4 GiB: 102.4 GiB of headroom.
        let p = FakeProbe::new(90_000, 20.0);
        p.total.store(TIB, Ordering::SeqCst);
        let r64 = resources(Some(1), Some(1024), Some(64)).unwrap();
        let mut h = st(0, 0);
        assert!(adm(&cfg, &p, h, r64).is_ok(), "64 GiB fits in 102.4 GiB");
        // Stopped/running uppers that may still grow by 40 GiB: 64 + 40 > 102.4.
        h.committed_disk_bytes = 40 * GIB;
        let e = adm(&cfg, &p, h, r64).unwrap_err();
        assert!(e.contains("disk commitments"), "{e}");
        // Still well above the plain 10% floor: only the commitment check refuses it.
        assert!(p.disk(Path::new("/")).unwrap().free_pct() > cfg.disk_floor_pct);
        h.committed_disk_bytes = 38 * GIB;
        assert!(adm(&cfg, &p, h, r64).is_ok(), "64 + 38 <= 102.4");
    }

    /// The largest upper (256 GiB) is charged at its whole cap by both disk gates, as every other size: a sparse file
    /// that allocates nothing yet is no way past the floor or tier 2.
    #[test]
    fn the_largest_upper_is_charged_its_whole_cap() {
        let cfg = Config {
            oci_cache_reserve_gib: 0,
            ..Config::default()
        };
        let big = resources(Some(16), Some(32768), Some(256)).unwrap();
        // 1 TiB, 30 % free: 204.8 GiB above the floor. 128 GiB fits, 256 GiB does not, on an otherwise empty host.
        let p = FakeProbe::new(90_000, 30.0);
        p.total.store(TIB, Ordering::SeqCst);
        let half = resources(Some(16), Some(32768), Some(128)).unwrap();
        assert!(adm(&cfg, &p, st(0, 0), half).is_ok());
        let f = admit_gated(&cfg, &read_probes(&cfg, &p), st(0, 0), big).unwrap_err();
        assert_eq!(f.gate, Gate::DiskCommitments, "{f:?}");
        // 1 TiB, all free: tier 2 is 665.6 GiB, so two 256 GiB uppers fit, however little they allocate, and a third does
        // not; the commitments (921.6 GiB above the floor) would still have let it in.
        let p = FakeProbe::new(90_000, 100.0);
        p.total.store(TIB, Ordering::SeqCst);
        let mut h = st(1, 1024);
        h.active_disk_bytes = 256 * GIB;
        h.committed_disk_bytes = 256 * GIB;
        assert!(adm(&cfg, &p, h, big).is_ok());
        h.active_disk_bytes = 512 * GIB;
        h.committed_disk_bytes = 512 * GIB;
        let f = admit_gated(&cfg, &read_probes(&cfg, &p), h, big).unwrap_err();
        assert_eq!(f.gate, Gate::ActiveBudget, "{f:?}");
        assert_eq!(f.short_bytes, 768 * GIB - active_budget_bytes(&cfg, TIB));
        // A resume of a dormant one is charged the rest of its cap.
        assert_eq!(
            Resources::for_resume(16, 32768, 256, 100 * GIB).disk_bytes,
            156 * GIB
        );
    }

    #[test]
    fn active_budget_is_tier_two() {
        let mut cfg = Config {
            oci_cache_reserve_gib: 200,
            ..Config::default()
        };
        let p = FakeProbe::new(90_000, 80.0);
        p.total.store(TIB, Ordering::SeqCst); // 65% = 665.6 GiB; minus the 200 GiB OCI reserve: 465.6 GiB
        let r = resources(Some(1), Some(1024), Some(64)).unwrap();
        let mut h = st(0, 0);
        h.active_disk_bytes = 400 * GIB;
        assert!(adm(&cfg, &p, h, r).is_ok(), "400 + 64 + 200 <= 665.6");
        h.active_disk_bytes = 402 * GIB;
        assert!(adm(&cfg, &p, h, r).unwrap_err().contains("active budget"));
        cfg.oci_cache_reserve_gib = 0;
        assert!(adm(&cfg, &p, h, r).is_ok());
        assert_eq!(snap_budget_bytes(&cfg, 1000), 250);
        assert_eq!(active_budget_bytes(&cfg, 1000), 650);
    }

    #[test]
    fn only_tier_two_is_evictable() {
        let cfg = Config::default();
        let r = resources(Some(1), Some(1024), Some(64)).unwrap();
        let gate = |p: &FakeProbe, h: HostState| admit_gated(&cfg, &read_probes(&cfg, p), h, r).unwrap_err();
        let ok = FakeProbe::new(90_000, 50.0);
        assert_eq!(gate(&ok, st(16, 0)).gate, Gate::MaxVms);
        assert_eq!(gate(&ok, st(10, 80 * 1024)).gate, Gate::RamBudget);
        let mut h = st(1, 1024);
        h.allocated_vcpu = 32;
        assert_eq!(gate(&ok, h).gate, Gate::VcpuBudget);
        assert_eq!(
            gate(&FakeProbe::new(1000, 50.0), st(0, 0)).gate,
            Gate::HostMemoryPressure
        );
        let down = FakeProbe::new(90_000, 50.0);
        down.fail.store(true, Ordering::SeqCst);
        assert_eq!(gate(&down, st(0, 0)).gate, Gate::HostMemoryPressure);
        assert_eq!(gate(&FakeProbe::new(90_000, 9.0), st(0, 0)).gate, Gate::DiskFloor);
        // 1 TiB, 20% free: 102.4 GiB of headroom; 64 + 40 GiB is 1.6 GiB short.
        let p = FakeProbe::new(90_000, 20.0);
        p.total.store(TIB, Ordering::SeqCst);
        let mut h = st(0, 0);
        h.committed_disk_bytes = 40 * GIB;
        let f = gate(&p, h);
        assert_eq!(f.gate, Gate::DiskCommitments);
        let headroom = TIB / 5 - TIB / 10 - 1; // free - ceil(floor)
        assert!(f.short_bytes.abs_diff(104 * GIB - headroom) <= 1, "{f:?}");
        // 1 TiB, 80% free: tier 2 is 665.6 GiB; 402 + 64 + 200 GiB is just over.
        let p = FakeProbe::new(90_000, 80.0);
        p.total.store(TIB, Ordering::SeqCst);
        let mut h = st(0, 0);
        h.active_disk_bytes = 402 * GIB;
        let f = gate(&p, h);
        assert_eq!(f.gate, Gate::ActiveBudget);
        assert_eq!(f.short_bytes, 666 * GIB - active_budget_bytes(&cfg, TIB));
        for g in [
            Gate::MaxVms,
            Gate::RamBudget,
            Gate::VcpuBudget,
            Gate::HostMemoryPressure,
            Gate::DiskProbe,
            Gate::DiskFloor,
        ] {
            assert!(!g.evictable(), "{g:?}");
        }
        // Phase 5e: dormant uppers commit nothing, so evicting one never cures `DiskCommitments` at once.
        assert!(Gate::ActiveBudget.evictable() && !Gate::DiskCommitments.evictable());
        // `admit` keeps answering with the bare message.
        assert_eq!(admit(&cfg, &read_probes(&cfg, &p), h, r).unwrap_err(), f.msg);
    }

    #[test]
    fn check_config_warns_about_an_impossible_tier_two_and_a_drifted_reserve() {
        let cfg = Config {
            oci_cache_reserve_gib: 200,
            ..Config::default()
        }; // 65 % active budget, 200 GiB reserve
        let tib = 1u64 << 40;
        assert!(config_warnings(&cfg, 4 * tib, 10 * GIB, Some(200 * GIB)).is_empty());
        assert!(config_warnings(&thread_tier(), 4 * tib, 10 * GIB, Some(50 * GIB)).is_empty());
        assert!(config_warnings(&Config::default(), 4 * tib, 10 * GIB, Some(200 * GIB)).is_empty());
        // 65 % of 300 GiB = 195 GiB < 200 GiB reserve alone.
        let w = config_warnings(&cfg, 300 * GIB, 0, Some(200 * GIB));
        assert!(
            w.len() == 1 && w[0].contains("every create will be refused"),
            "{w:?}"
        );
        let w = config_warnings(&cfg, 4 * tib, 10 * GIB, Some(100 * GIB));
        assert!(
            w.len() == 1 && w[0].contains("qgroup limit is 100.0 GiB"),
            "{w:?}"
        );
        let w = config_warnings(&cfg, 4 * tib, 10 * GIB, None);
        assert!(w.len() == 1 && w[0].contains("unverified"), "{w:?}");
    }

    #[test]
    fn phase5g_rebalanced_thread_tier_is_valid_and_warning_free() {
        // The same production-sized 3.47 TiB pool, rebalanced to 5 % snapshots / 85 % active / 10 % floor (Phase 5g, #570).
        let mut cfg = thread_tier();
        cfg.apply_env(
            "SBX_SNAP_BUDGET_PCT=5\nSBX_ACTIVE_BUDGET_PCT=85\nSBX_TIER2_EVICT_HIGH_PCT=90\nSBX_TIER2_EVICT_LOW_PCT=85\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        let total: u64 = 2_480_071_100_416 * 100 / 65;
        let gib10 = |b: u64| (b as f64 / GIB as f64 * 10.0).round() / 10.0;
        assert_eq!(gib10(active_budget_bytes(&cfg, total)), 3020.4);
        assert_eq!(gib10(snap_budget_bytes(&cfg, total)), 177.7);
        assert!(
            config_warnings(&cfg, total, 7_700 * (1 << 20), Some(50 * GIB)).is_empty(),
            "{:?}",
            config_warnings(&cfg, total, 7_700 * (1 << 20), Some(50 * GIB))
        );
    }

    #[test]
    fn real_probe_reads_this_host() {
        assert!(RealProbe.mem_available_mib().unwrap() > 0);
        let d = RealProbe.disk(Path::new("/")).unwrap();
        assert!(d.total_bytes > 0 && d.free_bytes <= d.total_bytes);
        assert!((0.0..=100.0).contains(&d.free_pct()));
        assert_eq!(
            parse_mem_available("MemTotal: 1 kB\nMemAvailable:   2097152 kB\n"),
            Some(2048)
        );
        assert_eq!(parse_mem_available("nope"), None);
    }

    /// M4: the `507` message says where the ceiling comes from: an explicit `SBX_PERSISTENT_CAP_PCT=0`, an unset one
    /// derived to 0 from a small `SBX_ACTIVE_BUDGET_PCT`, or a positive ceiling with its knobs.
    #[test]
    fn persistent_quota_message_names_explicit_or_derived_ceilings() {
        let explicit = Config {
            persistent_cap_pct: Some(0.0),
            ..Config::default()
        };
        assert_eq!(persistent_cap_bytes(&explicit, TIB), 0);
        let m = persistent_quota_message(&explicit, 0, 16 * GIB, 0);
        assert!(
            m.contains("disabled")
                && m.contains("SBX_PERSISTENT_CAP_PCT=0 (explicit)")
                && !m.contains("derived"),
            "{m}"
        );
        let derived = Config {
            active_budget_pct: 15.0,
            snap_budget_pct: 5.0,
            ..Config::default()
        };
        assert_eq!(persistent_cap_bytes(&derived, TIB), 0);
        let m = persistent_quota_message(&derived, 0, 16 * GIB, 0);
        assert!(
            m.contains("disabled")
                && m.contains("SBX_PERSISTENT_CAP_PCT unset, derived")
                && m.contains("SBX_ACTIVE_BUDGET_PCT 15"),
            "{m}"
        );
        let gib_cap = Config {
            persistent_cap_gib: Some(10),
            ..Config::default()
        };
        let m = persistent_quota_message(&gib_cap, 8 * GIB, 4 * GIB, 10 * GIB);
        assert_eq!(
            m,
            "persistent ceiling: 8.0 GiB held + 4.0 GiB requested > 10.0 GiB (SBX_PERSISTENT_CAP_PCT unset, derived \
             as min(40, SBX_ACTIVE_BUDGET_PCT 65 - 20) = 40%, capped at SBX_PERSISTENT_CAP_GIB=10)"
        );
    }
}
