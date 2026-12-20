//! Hardware auto-sizing (`home-sandboxd --autosize`): a starting `daemon.env` for a new host, derived from its CPU
//! count, RAM, pool size and filesystem by one of three profiles.
//!
//! [`compute`] is pure and deterministic (same hardware in, same plan out), so every profile is tested against a
//! range of hardware fixtures and every plan it can emit is known to pass [`Config::validate`]. [`probe`] is the only
//! part that reads the host.
//!
//! Profiles:
//! - `balanced` (default): 2 vCPU / 2 GiB sandboxes, vCPUs 2:1 over the cores, guest RAM within what the host can
//!   spare, no balloon reclaim.
//! - `thread-tier`: many small, mostly idle agent sandboxes: vCPUs 3:1, guest RAM 130 % of what the host can spare
//!   (the live `MemAvailable` guard and the balloon page-cache reclaim keep that safe), a larger resume reserve.
//! - `workstation`: few big interactive sandboxes (4 vCPU / 4 GiB / 20 GiB), a larger persistent share.

use crate::admission::{Probe, RealProbe};
use crate::config::{Config, DISK_GIB, GIB};
use crate::storage::{self, FsType};
use serde_json::{json, Map, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// A sizing profile (`--profile`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    Balanced,
    ThreadTier,
    Workstation,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Balanced, Profile::ThreadTier, Profile::Workstation];

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Balanced => "balanced",
            Profile::ThreadTier => "thread-tier",
            Profile::Workstation => "workstation",
        }
    }
}

impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Profile::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| format!("unknown profile {s:?} (balanced, thread-tier or workstation)"))
    }
}

/// How sandboxes reach the network (`--egress`): it decides the guests' resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EgressMode {
    /// NAT straight out of the host's uplink: a public resolver.
    DirectNat,
    /// Through a WireGuard tunnel: the resolver on the sandbox bridge gateway, so lookups never leave outside it.
    WireguardVpn,
    /// No egress at all (the resolver is still set, for images that expect one).
    None,
}

impl EgressMode {
    pub const ALL: [EgressMode; 3] = [EgressMode::DirectNat, EgressMode::WireguardVpn, EgressMode::None];

    pub fn as_str(self) -> &'static str {
        match self {
            EgressMode::DirectNat => "direct-nat",
            EgressMode::WireguardVpn => "wireguard-vpn",
            EgressMode::None => "none",
        }
    }

    /// The guests' resolver (`SBX_DNS`).
    pub fn dns(self) -> Ipv4Addr {
        match self {
            EgressMode::DirectNat | EgressMode::None => Ipv4Addr::new(1, 1, 1, 1),
            EgressMode::WireguardVpn => Ipv4Addr::new(10, 200, 0, 1),
        }
    }
}

impl FromStr for EgressMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        // `wireguard-killswitch` is the host egress profile's name for the same mode (`SBX_EGRESS_PROFILE` of
        // egress.env, OSS Phase 3): both spellings are accepted everywhere.
        if s == "wireguard-killswitch" {
            return Ok(EgressMode::WireguardVpn);
        }
        EgressMode::ALL
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or_else(|| {
                format!(
                    "unknown egress mode {s:?} (direct-nat, wireguard-vpn (alias wireguard-killswitch) or none)"
                )
            })
    }
}

/// What the sizing depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostHardware {
    /// CPUs this process may run on (`available_parallelism`: affinity and cgroup quota included).
    pub cpu_cores: u32,
    /// `MemTotal`.
    pub ram_mib: u64,
    /// Size of the filesystem holding the pool (`statvfs`).
    pub pool_total_bytes: u64,
    /// `/dev/kvm` is there and read-write for us.
    pub kvm_available: bool,
}

/// `MemTotal` of a `/proc/meminfo` body, in MiB.
pub fn parse_mem_total_mib(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb / 1024)
}

/// The deepest existing ancestor of `p` (itself included): a pool root that is not created yet is measured on the
/// filesystem it will be created on.
fn existing_ancestor(p: &Path) -> PathBuf {
    p.ancestors()
        .find(|a| !a.as_os_str().is_empty() && a.exists())
        .unwrap_or(Path::new("/"))
        .to_path_buf()
}

/// Read this host's hardware for a pool at `pool_root` (`/proc/meminfo`, `available_parallelism`, `statvfs`,
/// `access("/dev/kvm", R_OK | W_OK)`).
pub fn probe(pool_root: &Path) -> Result<HostHardware, String> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").map_err(|e| format!("/proc/meminfo: {e}"))?;
    let ram_mib = parse_mem_total_mib(&meminfo).ok_or("no MemTotal in /proc/meminfo")?;
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
        .unwrap_or(1);
    let at = existing_ancestor(pool_root);
    let pool_total_bytes = RealProbe
        .disk(&at)
        .map_err(|e| format!("statvfs {}: {e}", at.display()))?
        .total_bytes;
    let kvm = c"/dev/kvm";
    // SAFETY: access(2) on a NUL-terminated literal.
    let kvm_available = unsafe { libc::access(kvm.as_ptr(), libc::R_OK | libc::W_OK) } == 0;
    Ok(HostHardware {
        cpu_cores,
        ram_mib,
        pool_total_bytes,
        kvm_available,
    })
}

/// The pool's filesystem, measured on the deepest existing ancestor of `pool_root`.
pub fn probe_fs_type(pool_root: &Path) -> FsType {
    storage::detect_fs_type(&existing_ancestor(pool_root))
}

/// A sizing: the `daemon.env` settings plus the per-sandbox defaults they were derived from.
#[derive(Clone, Debug, PartialEq)]
pub struct AutosizePlan {
    pub profile: Profile,
    pub egress: EgressMode,
    pub hardware: HostHardware,
    pub pool_root: PathBuf,
    pub fs_type: FsType,
    pub bind: SocketAddr,
    /// RAM admission keeps free for the host (`HOST_RESERVE_MIB`).
    pub host_reserve_mib: u64,
    /// `ram_mib - host_reserve_mib`.
    pub usable_ram_mib: u64,
    pub max_vms: u32,
    pub vcpu_budget: u32,
    /// `MAX_ALLOCATABLE_RAM_MIB`.
    pub ram_budget_mib: u64,
    /// The sandbox size the profile is built around: what `max_vms` and the resume reserve are counted in, and (P2-11)
    /// what a create without sizes gets (`SBX_DEFAULT_VCPU` / `SBX_DEFAULT_MEM_MIB` / `SBX_DEFAULT_DISK_GIB`).
    pub default_vcpu: u32,
    pub default_mem_mib: u32,
    pub default_disk_gib: u32,
    pub resume_reserve_vms: u32,
    pub resume_reserve_vcpu: u32,
    pub resume_reserve_ram_mib: u64,
    pub disk_floor_pct: f64,
    pub snap_budget_pct: f64,
    pub active_budget_pct: f64,
    pub persistent_cap_pct: f64,
    pub oci_cache_reserve_gib: u64,
    pub balloon_reclaim: bool,
    pub balloon_reclaim_low_mib: Option<u64>,
    pub balloon_reclaim_high_mib: Option<u64>,
    pub dns: Ipv4Addr,
    /// Things the operator should know before using this host (no KVM, a tiny pool, no reflink...).
    pub warnings: Vec<String>,
}

/// Size a host. Pure: no I/O, the same inputs always give the same plan.
pub fn compute(
    hw: &HostHardware,
    profile: Profile,
    pool_root: &Path,
    fs_type: FsType,
    bind: SocketAddr,
    egress: EgressMode,
) -> AutosizePlan {
    use Profile::*;
    let ram = hw.ram_mib;
    let cores = hw.cpu_cores.max(1);
    let pool_gib = hw.pool_total_bytes / GIB;
    // Small hosts keep a quarter (at least 2 GiB), bigger ones a fifth (at least 4 GiB).
    let host_reserve_mib = if ram < 12_288 {
        (ram / 4).max(2048)
    } else {
        (ram * 20 / 100).max(4096)
    };
    let usable_ram_mib = ram.saturating_sub(host_reserve_mib);
    let vcpu_budget = match profile {
        Balanced | Workstation => cores.saturating_mul(2),
        ThreadTier => cores.saturating_mul(3),
    }
    .clamp(1, 1024);
    let (default_mem_mib, default_vcpu) = match profile {
        Balanced | ThreadTier => (2048u32, 2u32),
        Workstation => (4096, 4),
    };
    let default_vcpu = default_vcpu.min(cores);
    let default_disk_gib = match profile {
        Balanced if pool_gib >= 500 => 20u64,
        Balanced | ThreadTier => 10,
        Workstation => 20,
    }
    .min((pool_gib / 5).max(4))
    .clamp(u64::from(DISK_GIB.0), u64::from(DISK_GIB.1)) as u32;
    let ram_budget_mib = match profile {
        Balanced | Workstation => usable_ram_mib,
        ThreadTier => usable_ram_mib * 130 / 100,
    };
    let max_vms = (ram_budget_mib / u64::from(default_mem_mib)).clamp(1, 256) as u32;
    let resume_reserve_vms = match profile {
        Balanced => (max_vms / 5).min(12),
        ThreadTier => (max_vms / 5).clamp(1, 16),
        Workstation => (max_vms / 4).min(8),
    };
    // A reserved slot must be usable by a default-sized sandbox, or it is refused on vCPUs or RAM first.
    let resume_reserve_vcpu = resume_reserve_vms * default_vcpu;
    let resume_reserve_ram_mib = u64::from(resume_reserve_vms) * u64::from(default_mem_mib);
    // The three tiers always add up to exactly 100; a small pool gives cold snapshots a bigger share of little.
    let disk_floor_pct = 10.0;
    let (snap_budget_pct, active_budget_pct) = if pool_gib < 100 { (10.0, 80.0) } else { (5.0, 85.0) };
    let persistent_cap_pct: f64 = match profile {
        Balanced => 40.0,
        ThreadTier => 20.0,
        Workstation => 60.0,
    };
    let persistent_cap_pct = persistent_cap_pct.min(active_budget_pct - 20.0);
    // The built-in 200 GiB reserve would take all of tier 2 on a small pool and refuse every create.
    let oci_cache_reserve_gib = (pool_gib / 20).min(50);
    let balloon_reclaim = profile == ThreadTier;
    // Reclaim starts well above the admission floor (2x the reserve) and runs until 8/3x: 24 / 32 GiB over a 12 GiB
    // reserve, the thread tier's production values.
    let (balloon_reclaim_low_mib, balloon_reclaim_high_mib) = if balloon_reclaim {
        (Some(host_reserve_mib * 2), Some(host_reserve_mib * 8 / 3))
    } else {
        (None, None)
    };
    let mut warnings = vec![];
    if !hw.kvm_available {
        warnings.push(
            "/dev/kvm is missing or not read-write for this user: sandboxes cannot boot here (enable virtualization, \
             load kvm_intel/kvm_amd, and run the daemon as root)"
                .to_string(),
        );
    }
    if usable_ram_mib < u64::from(default_mem_mib) {
        warnings.push(format!(
            "{ram} MiB of RAM leaves {usable_ram_mib} MiB for guests after the {host_reserve_mib} MiB host reserve: \
             not even one {default_mem_mib} MiB {} sandbox fits",
            profile.as_str()
        ));
    }
    if pool_gib < 20 {
        warnings.push(format!(
            "the pool filesystem is only {pool_gib} GiB: a few sandboxes will fill it"
        ));
    }
    // P2-11: a default-sized create must fit tier 2 next to the OCI cache's reserve on an empty pool, or every create
    // without sizes is refused with 503 from the start.
    let tier2_gib = pool_gib as f64 * active_budget_pct / 100.0;
    if (u64::from(default_disk_gib) + oci_cache_reserve_gib) as f64 > tier2_gib {
        warnings.push(format!(
            "a default {default_disk_gib} GiB sandbox plus the {oci_cache_reserve_gib} GiB OCI cache reserve do not fit \
             the {tier2_gib:.1} GiB active budget of this {pool_gib} GiB pool: every create will be refused"
        ));
    }
    if !fs_type.supports_reflink() {
        warnings.push(format!(
            "the pool filesystem is {}: no FICLONE reflinks, so warm-base clones are sparse copies and a running \
             sandbox whose upper allocates more than 512 MiB must be stopped before it is saved",
            fs_type.as_str()
        ));
    }
    AutosizePlan {
        profile,
        egress,
        hardware: *hw,
        pool_root: pool_root.to_path_buf(),
        fs_type,
        bind,
        host_reserve_mib,
        usable_ram_mib,
        max_vms,
        vcpu_budget,
        ram_budget_mib,
        default_vcpu,
        default_mem_mib,
        default_disk_gib,
        resume_reserve_vms,
        resume_reserve_vcpu,
        resume_reserve_ram_mib,
        disk_floor_pct,
        snap_budget_pct,
        active_budget_pct,
        persistent_cap_pct,
        oci_cache_reserve_gib,
        balloon_reclaim,
        balloon_reclaim_low_mib,
        balloon_reclaim_high_mib,
        dns: egress.dns(),
        warnings,
    }
}

impl AutosizePlan {
    /// The `daemon.env` settings, in file order. Pool subdirectories are left to the layout auto-detection.
    pub fn env_settings(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![
            ("SBX_BIND", self.bind.to_string()),
            ("SBX_POOL_ROOT", self.pool_root.display().to_string()),
            ("SBX_DNS", self.dns.to_string()),
            ("MAX_VMS", self.max_vms.to_string()),
            ("SBX_VCPU_BUDGET", self.vcpu_budget.to_string()),
            ("MAX_ALLOCATABLE_RAM_MIB", self.ram_budget_mib.to_string()),
            ("HOST_RESERVE_MIB", self.host_reserve_mib.to_string()),
            ("SBX_RESUME_RESERVE_VMS", self.resume_reserve_vms.to_string()),
            ("SBX_RESUME_RESERVE_VCPU", self.resume_reserve_vcpu.to_string()),
            (
                "SBX_RESUME_RESERVE_RAM_MIB",
                self.resume_reserve_ram_mib.to_string(),
            ),
            ("DISK_FLOOR_PCT", self.disk_floor_pct.to_string()),
            ("SBX_SNAP_BUDGET_PCT", self.snap_budget_pct.to_string()),
            ("SBX_ACTIVE_BUDGET_PCT", self.active_budget_pct.to_string()),
            ("SBX_PERSISTENT_CAP_PCT", self.persistent_cap_pct.to_string()),
            (
                "SBX_OCI_CACHE_RESERVE_GIB",
                self.oci_cache_reserve_gib.to_string(),
            ),
            ("SBX_BALLOON_RECLAIM", u8::from(self.balloon_reclaim).to_string()),
            // P2-11: the size the plan is counted in is what a create without sizes gets.
            ("SBX_DEFAULT_VCPU", self.default_vcpu.to_string()),
            ("SBX_DEFAULT_MEM_MIB", self.default_mem_mib.to_string()),
            ("SBX_DEFAULT_DISK_GIB", self.default_disk_gib.to_string()),
        ];
        if let (Some(low), Some(high)) = (self.balloon_reclaim_low_mib, self.balloon_reclaim_high_mib) {
            v.push(("SBX_BALLOON_RECLAIM_LOW_MIB", low.to_string()));
            v.push(("SBX_BALLOON_RECLAIM_HIGH_MIB", high.to_string()));
        }
        v
    }

    /// A `daemon.env` body: a commented header (hardware, per-sandbox sizes, warnings) and the settings.
    pub fn to_env(&self) -> String {
        let hw = &self.hardware;
        let mut s = format!(
            "# home-sandboxd daemon.env generated by `home-sandboxd --autosize --profile {} --egress {}`\n\
             # host: {} CPUs, {} MiB RAM, pool {} ({}, {} GiB), /dev/kvm {}\n\
             # default sandbox (SBX_DEFAULT_VCPU / _MEM_MIB / _DISK_GIB): {} vCPU / {} MiB / {} GiB\n",
            self.profile.as_str(),
            self.egress.as_str(),
            hw.cpu_cores,
            hw.ram_mib,
            self.pool_root.display(),
            self.fs_type.as_str(),
            hw.pool_total_bytes / GIB,
            if hw.kvm_available { "ok" } else { "unavailable" },
            self.default_vcpu,
            self.default_mem_mib,
            self.default_disk_gib,
        );
        for w in &self.warnings {
            s.push_str(&format!("# warning: {w}\n"));
        }
        for (k, v) in self.env_settings() {
            s.push_str(&format!("{k}={v}\n"));
        }
        s
    }

    /// The plan as JSON: the inputs, every derived value, the `env` settings and the warnings.
    pub fn to_json(&self) -> Value {
        let env: Map<String, Value> = self
            .env_settings()
            .into_iter()
            .map(|(k, v)| (k.to_string(), Value::String(v)))
            .collect();
        json!({
            "profile": self.profile.as_str(),
            "egress": self.egress.as_str(),
            "pool_root": self.pool_root.display().to_string(),
            "fs_type": self.fs_type.as_str(),
            "bind": self.bind.to_string(),
            "hardware": {
                "cpu_cores": self.hardware.cpu_cores,
                "ram_mib": self.hardware.ram_mib,
                "pool_total_bytes": self.hardware.pool_total_bytes,
                "kvm_available": self.hardware.kvm_available,
            },
            "host_reserve_mib": self.host_reserve_mib,
            "usable_ram_mib": self.usable_ram_mib,
            "max_vms": self.max_vms,
            "vcpu_budget": self.vcpu_budget,
            "ram_budget_mib": self.ram_budget_mib,
            "defaults": {
                "vcpu": self.default_vcpu,
                "mem_mib": self.default_mem_mib,
                "disk_gib": self.default_disk_gib,
            },
            "resume_reserve": {
                "vms": self.resume_reserve_vms,
                "vcpu": self.resume_reserve_vcpu,
                "ram_mib": self.resume_reserve_ram_mib,
            },
            "disk_floor_pct": self.disk_floor_pct,
            "snap_budget_pct": self.snap_budget_pct,
            "active_budget_pct": self.active_budget_pct,
            "persistent_cap_pct": self.persistent_cap_pct,
            "oci_cache_reserve_gib": self.oci_cache_reserve_gib,
            "balloon_reclaim": self.balloon_reclaim,
            "balloon_reclaim_low_mib": self.balloon_reclaim_low_mib,
            "balloon_reclaim_high_mib": self.balloon_reclaim_high_mib,
            "dns": self.dns.to_string(),
            "env": env,
            "warnings": self.warnings,
        })
    }

    /// The built-in defaults with this plan's `daemon.env` applied, validated: what the daemon would run with.
    pub fn to_config(&self) -> Result<Config, String> {
        let mut c = Config::default();
        c.apply_env(&self.to_env())?;
        c.validate()?;
        Ok(c)
    }
}

/// `--format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Env,
    Json,
}

/// The parsed `--autosize` command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliArgs {
    pub profile: Profile,
    pub pool: PathBuf,
    pub bind: SocketAddr,
    pub egress: EgressMode,
    pub format: Format,
}

/// Why `--autosize` failed: a bad command line (exit 2, with usage) or a host it could not size (exit 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    Usage(String),
    Failed(String),
}

pub const USAGE: &str = "home-sandboxd --autosize [--profile balanced|thread-tier|workstation] [--pool DIR] \
                         [--bind ADDR] [--egress direct-nat|wireguard-vpn|wireguard-killswitch|none] [--format env|json]";

/// Parse `--autosize` and its options (the `--autosize` flag itself may appear anywhere).
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<CliArgs, CliError> {
    let def = Config::default();
    let mut a = CliArgs {
        profile: Profile::Balanced,
        pool: def.pool_root,
        bind: def.bind,
        egress: EgressMode::DirectNat,
        format: Format::Env,
    };
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        if flag == "--autosize" {
            continue;
        }
        let mut value = || {
            it.next()
                .ok_or_else(|| CliError::Usage(format!("{flag} needs a value")))
        };
        match flag.as_str() {
            "--profile" => a.profile = value()?.parse().map_err(CliError::Usage)?,
            "--egress" => a.egress = value()?.parse().map_err(CliError::Usage)?,
            "--bind" => {
                let v = value()?;
                a.bind = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("--bind {v:?} is not an ADDR:PORT")))?;
            }
            "--pool" => {
                let v = value()?;
                // The path goes into a KEY=VALUE line whose `#` starts a comment and whose quotes are stripped.
                if !v.starts_with('/')
                    || v.chars()
                        .any(|c| c == '#' || c == '"' || c.is_whitespace() || c.is_control())
                {
                    return Err(CliError::Usage(format!(
                        "--pool {v:?} must be an absolute path without spaces, quotes or `#`"
                    )));
                }
                a.pool = v.into();
            }
            "--format" => {
                a.format = match value()?.as_str() {
                    "env" => Format::Env,
                    "json" => Format::Json,
                    f => return Err(CliError::Usage(format!("unknown format {f:?} (env or json)"))),
                }
            }
            _ => return Err(CliError::Usage(format!("unknown --autosize option {flag:?}"))),
        }
    }
    Ok(a)
}

/// Size `hw` as `args` asks and render it; refused when the plan would not pass [`Config::validate`] (a `--bind`
/// outside loopback / 100.64.0.0/10, say).
pub fn render(args: &CliArgs, hw: &HostHardware, fs_type: FsType) -> Result<String, CliError> {
    let plan = compute(hw, args.profile, &args.pool, fs_type, args.bind, args.egress);
    plan.to_config().map_err(CliError::Failed)?;
    Ok(match args.format {
        Format::Env => plan.to_env(),
        Format::Json => {
            let mut s =
                serde_json::to_string_pretty(&plan.to_json()).map_err(|e| CliError::Failed(e.to_string()))?;
            s.push('\n');
            s
        }
    })
}

/// `home-sandboxd --autosize ...`: parse, probe this host, size it, render it.
pub fn run_cli(args: impl IntoIterator<Item = String>) -> Result<String, CliError> {
    let a = parse_args(args)?;
    let hw = probe(&a.pool).map_err(CliError::Failed)?;
    render(&a, &hw, probe_fs_type(&a.pool))
}
