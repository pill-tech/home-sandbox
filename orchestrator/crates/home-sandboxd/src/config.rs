//! Daemon configuration: defaults, `/etc/home-sandbox/daemon.env` (KEY=VALUE, known keys only) and flags.

use crate::storage::{self, FsType};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_ENV_FILE: &str = "/etc/home-sandbox/daemon.env";

/// Phase 1's egress run dir (`host/netns/sandbox-egress.sh`): `0700 root`, it stages the private WireGuard
/// config and is re-clamped to `0700` on every egress bring-up. No VM uid can traverse it, so per-VM run dirs
/// (Firecracker API and vsock sockets) must never live under it (or under its `/var/run` alias).
pub const PHASE1_EGRESS_RUN_DIR: &str = "/run/home-sandbox";
const PHASE1_EGRESS_RUN_DIR_ALIAS: &str = "/var/run/home-sandbox";
/// Directories `SBX_RUN_DIR` may never be: `/`, `/run` (and its `/var/run` alias) and `/run/home-sandboxd`
/// itself, the `0755` `RuntimeDirectory=` root the per-VM uids traverse to reach `vms/`.
const FORBIDDEN_RUN_DIRS: [&str; 5] = [
    "/",
    "/run",
    "/var/run",
    "/run/home-sandboxd",
    "/var/run/home-sandboxd",
];

/// `SBX_RUN_DIR` must be absolute, free of `..` (so the check below is not bypassed lexically) and outside
/// Phase 1's `0700` egress dir. `Path::starts_with` is component-wise: `/run/home-sandboxd/vms` is fine.
pub fn validate_run_dir(p: &Path) -> Result<(), String> {
    if !p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
        return Err(format!(
            "SBX_RUN_DIR={} must be an absolute path without `..`",
            p.display()
        ));
    }
    // Never a system root or the daemon's own RuntimeDirectory= root (0755): `ensure_run_root` would chmod it
    // 0711. Compared on normalized components, so `/run/home-sandboxd/` and `/run//home-sandboxd` match too.
    let norm: PathBuf = p.components().collect();
    if FORBIDDEN_RUN_DIRS.iter().any(|f| norm == Path::new(f)) {
        return Err(format!(
            "SBX_RUN_DIR={} is a system or run root that must keep its own mode (home-sandboxd forces \
             SBX_RUN_DIR to 0711). Use /run/home-sandboxd/vms",
            p.display()
        ));
    }
    if p.starts_with(PHASE1_EGRESS_RUN_DIR) || p.starts_with(PHASE1_EGRESS_RUN_DIR_ALIAS) {
        return Err(format!(
            "SBX_RUN_DIR={} is under {PHASE1_EGRESS_RUN_DIR}, Phase 1's 0700 root-only egress dir (WireGuard \
             secrets; re-clamped to 0700 by sandbox-egress.sh): per-VM Firecracker uids cannot traverse it. \
             Use /run/home-sandboxd/vms",
            p.display()
        ));
    }
    Ok(())
}

/// Per-VM request clamps (inclusive) and built-in defaults: `(min, max, default)`. Phase 5: the default is the
/// lightweight thread sandbox (2 vCPU / 2048 MiB / 16 GiB sparse upper) that a create without sizes gets, `create
/// --from <warm>` included (a warm base fixes only the disk). Bigger sizes stay explicit requests within the same
/// bounds. OSS Phase 2 (P2-11): a host may move the defaults (`SBX_DEFAULT_VCPU` / `_MEM_MIB` / `_DISK_GIB`, what
/// `--autosize` writes) inside these same bounds; the third element stays the built-in value an unset key keeps.
///
/// The disk ceiling bounds one sandbox, not the host: an upper is a sparse file, and admission counts a live one at its
/// whole cap against the disk commitments (above `DISK_FLOOR_PCT`) and tier 2, so bigger uppers mean fewer at once.
pub const VCPU: (u32, u32, u32) = (1, 16, DEFAULT_VCPU);
pub const MEM_MIB: (u32, u32, u32) = (512, 32768, DEFAULT_MEM_MIB);
pub const DISK_GIB: (u32, u32, u32) = (4, 256, DEFAULT_DISK_GIB);
pub const DEFAULT_VCPU: u32 = 2;
pub const DEFAULT_MEM_MIB: u32 = 2048;
pub const DEFAULT_DISK_GIB: u32 = 16;
pub const GIB: u64 = 1 << 30;
pub const MIB: u64 = 1 << 20;
/// Phase 5e: the smallest guest RAM a VM can ask for (`MEM_MIB.0`): a resume reserve of `n` VMs must carry at least
/// `n * MIN_MEM_MIB` of RAM, or its VM slots would be refused on `RamBudget` before they could ever be used.
pub const MIN_MEM_MIB: u64 = MEM_MIB.0 as u64;
/// M3: from this `SBX_SHUTDOWN_GRACE_S` on, `--check-config` warns that the shipped unit's `TimeoutStopSec=45` is too
/// close (the daemon also needs a few seconds after the grace to stop the rest and exit).
pub const SHUTDOWN_GRACE_WARN_S: u64 = 40;

/// `SBX_VMM_LANDLOCK` / `SBX_VMM_CGROUP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfineMode {
    /// The daemon does not start without it.
    Enforce,
    /// Used wherever the host supports it; one warning where it does not.
    BestEffort,
    Off,
}

impl ConfineMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfineMode::Enforce => "enforce",
            ConfineMode::BestEffort => "best-effort",
            ConfineMode::Off => "off",
        }
    }
}

impl std::str::FromStr for ConfineMode {
    type Err = ();
    fn from_str(s: &str) -> Result<ConfineMode, ()> {
        match s {
            "enforce" => Ok(ConfineMode::Enforce),
            "best-effort" => Ok(ConfineMode::BestEffort),
            "off" => Ok(ConfineMode::Off),
            _ => Err(()),
        }
    }
}

fn parse_mode(k: &str, v: &str) -> Result<ConfineMode, String> {
    v.parse()
        .map_err(|()| format!("{k}={v:?} must be enforce, best-effort or off"))
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub db_path: PathBuf,
    pub token_path: PathBuf,
    /// Filesystem whose free space is the disk floor (`statvfs`).
    pub pool_root: PathBuf,
    pub bases_dir: PathBuf,
    pub vms_dir: PathBuf,
    pub run_dir: PathBuf,
    /// Where `sync` spools a tar before answering (it needs its size for `X-Sync-Bytes`).
    pub spool_dir: PathBuf,
    pub kernel_path: PathBuf,
    pub firecracker_bin: PathBuf,
    /// Named account install-firecracker.sh creates (kvm member); must never be root. VMMs do not run as
    /// it: each VM gets its own uid = gid = `vm_uid_base + cid` (P2-1), with `kvm` as supplementary group.
    pub vm_user: String,
    pub vm_uid_base: u32,
    pub bridge: String,
    pub gateway: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub mtu: u32,
    pub ip_first: Ipv4Addr,
    pub ip_last: Ipv4Addr,
    pub cid_first: u32,
    pub cid_last: u32,
    pub max_vms: u32,
    /// Phase 5e resume burst reserve (`SBX_RESUME_RESERVE_VMS` / `_VCPU` / `_RAM_MIB`): VM slots, vCPUs and nominal RAM
    /// only `resume` may use on top of `max_vms` / `vcpu_budget` / `ram_budget_mib` (thread tier: 60 create / 72 resume),
    /// so a host full of fresh creates still wakes sleeping threads. All three are 0 (no reserve) or all three > 0. The
    /// live `MemAvailable` guard, the disk gates and the pause sentinel bind a resume into the reserve exactly as before.
    pub resume_reserve_vms: u32,
    pub resume_reserve_vcpu: u32,
    pub resume_reserve_ram_mib: u64,
    /// Nominal guest RAM over active VMs (`MAX_ALLOCATABLE_RAM_MIB`); may exceed physical RAM (Phase 5: 120 GiB on a
    /// ~92 GiB host), so the live `MemAvailable` guard in admission.rs is what keeps the host out of OOM.
    pub ram_budget_mib: u64,
    /// RAM kept free for the host: admission refuses whatever would take `MemAvailable` below it.
    pub host_reserve_mib: u64,
    /// Host memory one VM costs beyond its guest RAM (`SBX_VMM_OVERHEAD_MIB`): the Firecracker VMM's own RSS (< 5 MiB
    /// upstream), KVM's per-vCPU state, virtio queues, the TAP, and the EPT + host page tables, which grow at about
    /// 0.4 % of resident guest RAM (~8 MiB at 2 GiB, ~130 MiB for a fully resident 32 GiB xlarge). A flat 64 MiB (m2)
    /// covers the 2 GiB thread default and anything up to ~16 GiB with margin; a fully resident xlarge is under-charged
    /// by up to ~70 MiB, accepted because the big sizes are rare explicit overrides and the 12 GiB reserve absorbs it.
    /// Counted by the `MemAvailable` guard only.
    pub vmm_overhead_mib: u64,
    /// `free_page_reporting` on every VM's virtio-balloon (`SBX_BALLOON_FREE_PAGE_REPORTING`, Firecracker >= v1.14,
    /// guest `CONFIG_PAGE_REPORTING`): pages the guest frees back to its buddy allocator (e.g. a finished process's
    /// memory), in blocks of at least 2 MiB, are reported and the VMM `MADV_DONTNEED`s them. It does NOT reclaim
    /// guest page cache: files a build or clone read stay cached and resident on the host until the guest itself
    /// evicts them, so a busy thread still sits near its high-water mark. Host OOM safety for that growth is the
    /// containment (`OOMPolicy=continue`, VMMs at `+500`), not the balloon. Pre-boot only.
    pub balloon_free_page_reporting: bool,
    /// Phase 5f: the host-side page-cache reclaim controller ([`crate::balloon`], `SBX_BALLOON_RECLAIM`). While host
    /// `MemAvailable` is below `balloon_reclaim_low_mib` (and until it is back at `balloon_reclaim_high_mib`), running
    /// guests with the most clean page cache get a short balloon pulse (inflate, hold, always deflate to 0), which
    /// makes the guest evict that cache and hands its pages back to the host. Off in the built-in defaults; on in the
    /// thread-tier daemon.env. Admission (`HOST_RESERVE_MIB`) never waits on it.
    pub balloon_reclaim_enabled: bool,
    pub balloon_reclaim_low_mib: u64,
    pub balloon_reclaim_high_mib: u64,
    /// Guest cushion left above the pulse target: `max(this, guest RAM / 5)`.
    pub balloon_reclaim_headroom_mib: u64,
    /// Guests with less `disk_caches` than this are never pulsed.
    pub balloon_reclaim_min_cache_mib: u64,
    /// A pulse must be expected to evict at least this much cache (`target - free`), else it is skipped.
    pub balloon_reclaim_min_reclaim_mib: u64,
    pub balloon_reclaim_interval_s: u64,
    /// Per-VM: no second pulse within this long of the last one.
    pub balloon_reclaim_cooldown_s: u64,
    /// Per-VM: no pulse within this long of its last boot or resume.
    pub balloon_reclaim_min_age_s: u64,
    /// Longest a pulse holds the balloon inflated before it deflates.
    pub balloon_reclaim_hold_ms: u64,
    /// Most VMs pulsed per tick (at most 4 at once).
    pub balloon_reclaim_max_per_tick: usize,
    pub disk_floor_pct: f64,
    pub boot_timeout_s: u64,
    /// Total vCPUs over active VMs (M12).
    pub vcpu_budget: u32,
    /// `console=ttyS0` instead of `8250.nr_uarts=0 quiet` (debug only; the host side is bounded anyway).
    pub debug_console: bool,
    /// Largest `/workspace` sync spool; the effective cap is also <= the VM's `disk_gib`.
    pub sync_max_bytes: u64,
    pub max_concurrent_syncs: u32,
    /// Per-frame idle timeout and total timeout of a sync.
    pub sync_idle_timeout_s: u64,
    pub sync_timeout_s: u64,
    /// Re-check the pool floor every this many spooled bytes.
    pub sync_check_every_bytes: u64,
    /// Pool watchdog period, and how long `stopped`/`failed` rows (and their disks) are kept.
    pub watchdog_s: u64,
    pub stopped_ttl_s: u64,
    /// How long `failed` rows (and their uppers, which count against tier 2) are kept (`SBX_FAILED_TTL_S`).
    pub failed_ttl_s: u64,
    /// WebSocket exec: ping period and idle limit (nothing from the client for this long closes it).
    pub ws_ping_s: u64,
    pub ws_idle_s: u64,
    /// After a timed-out exec's SIGKILL, how long to wait for the agent's exit frame before closing vsock.
    pub kill_grace_s: u64,
    /// A client that does not take a streamed exec/sync/WebSocket frame for this long is cut off (#36 m7): its
    /// vsock connection closes and the guest kills the process group.
    pub client_send_timeout_s: u64,
    /// How often a live file watch or process output stream checks that its token still holds and still sees the
    /// sandbox. Not a setting: the API promises 5 seconds, and only tests shorten it.
    pub live_recheck: std::time::Duration,
    /// The table of sign-in places an isolated sandbox's bases must have been looked through with
    /// ([`sbx_proto::cred_env::CRED_TABLE_VERSION`]). Not a setting: only tests raise it, to be a later release.
    pub cred_table_version: u32,
    /// Phase 3 cold snapshot store (`@snapshots-cold`, a Phase 1 subvolume).
    pub snapshots_dir: PathBuf,
    /// zstd level of stored chunks (clamped to 1..=19).
    pub snap_zstd_level: i32,
    /// Compression threads per save (0: one per CPU, at most 8).
    pub snap_threads: usize,
    /// Tier 1: compressed snapshots may use at most this share of the pool (LRU eviction beyond it; one snapshot
    /// larger than all of it is refused with 507).
    pub snap_budget_pct: f64,
    /// Tier 2: active uppers (their full caps) + bases + the OCI cache reserve may use at most this share.
    pub active_budget_pct: f64,
    /// The OCI cache's share of tier 2 (its qgroup cap, `OCI_CACHE_MAX_GB`).
    pub oci_cache_reserve_gib: u64,
    /// Phase 5g: proactive tier-2 eviction. Once tier 2 (as admission counts it) is above this share of its own budget
    /// (`SBX_ACTIVE_BUDGET_PCT` of the pool, not the whole pool), the watchdog evicts the least recently used `stopped`
    /// sandboxes down toward [`Config::tier2_evict_low_pct`], so a resume burst finds headroom. `0` (with low `0`) turns
    /// it off; the reactive eviction of `create` / `resume` stays either way.
    pub tier2_evict_high_pct: f64,
    /// Phase 5g: the share of the tier-2 budget proactive eviction brings tier 2 back down to (`0` when off).
    pub tier2_evict_low_pct: f64,
    /// `e2fsck` run (`-p -f`) on every private upper clone before it is chunked; empty: skipped (tests only).
    /// The live root daemon runs it as [`Config::fsck_uid`] with no capabilities (P1-2).
    pub e2fsck_bin: PathBuf,
    /// How long one `e2fsck` may run before its process group is killed and the save fails.
    pub fsck_timeout_s: u64,
    /// `e2fsck` runs of stopped sandboxes' own uppers (a resume, an `in_place` rebase) at once; more wait their turn.
    pub max_concurrent_fsck: u32,
    /// How long the guest's hygiene + trim pass may take before the save gives up.
    pub snap_prepare_timeout_s: u64,
    /// Saves running at once (more get 503).
    pub max_concurrent_snapshots: u32,
    /// `POST /v1/bases/build` ([`crate::base_build`]): the installed base its builder VMs boot (`SBX_BASE_BUILDER_IMAGE`;
    /// unset: `base`, `dev`, `docker` or the only one installed). It needs `curl`, `mkfs.erofs` and a current guest agent.
    pub base_builder_image: Option<String>,
    /// Builds at once (more get 503).
    pub max_concurrent_base_builds: u32,
    /// The longest a build may take, and what one without `timeout_s` gets.
    pub base_build_timeout_s: u64,
    /// The largest base (`.erofs`) a build may produce.
    pub base_build_max_bytes: u64,
    /// The most an image may unpack to, inside the builder VM.
    pub base_build_max_unpacked_bytes: u64,
    /// Let builders speak plain HTTP to a registry on a loopback or private address (never any other). Off.
    pub base_build_allow_insecure_http: bool,
    /// The agent's path in every base (not a setting: tests put a stand-in there).
    pub guest_agent_path: PathBuf,
    /// Guest `init_on_free=1`: zero freed pages (for opt-in RAM snapshots). Off by default: the kernel then zeroes
    /// all guest RAM during boot (measured on a 16-core build host: 4.6 / 23.8 / 43.3 s to the agent for 1 / 4 / 8 GiB, against
    /// 0.8 / 1.5 / 1.8 s without) and the host commits all of it at once.
    pub guest_init_on_free: bool,
    /// Phase 4: DNS name in endpoint URLs (`SBX_ENDPOINT_HOST`). Unset: no HTTPS endpoint listener, and
    /// `POST /v1/sandboxes/{id}/endpoints` answers `503 endpoint_unconfigured`.
    pub endpoint_host: Option<String>,
    /// Where private endpoints listen (`SBX_ENDPOINT_BIND`): loopback or a Tailscale 100.64.0.0/10 address only.
    pub endpoint_bind: SocketAddr,
    /// PEM certificate chain and private key of the endpoint listener (reloaded on mtime change and SIGHUP).
    pub endpoint_cert: PathBuf,
    pub endpoint_key: PathBuf,
    /// `--public` endpoints each get one port of this range, on the IP of `endpoint_bind`.
    pub endpoint_public_port_start: u16,
    pub endpoint_public_port_end: u16,
    /// Operator pause sentinel (`SBX_PAUSE_FILE`): while it exists, `create` and `resume` are refused with
    /// `503 provider_paused` and `/v1/health` says `"paused": true, "ok": false`; everything else keeps working.
    pub pause_file: PathBuf,
    /// The guest root an `isolated` sandbox's credential files are removed under (`/`; tests point it at a scratch dir
    /// because the mock guest runs its commands on the test host). Not settable from `daemon.env`.
    pub isolate_root: PathBuf,
    /// Persistent sandbox disk ceiling as a percent of the pool (`SBX_PERSISTENT_CAP_PCT`), carved inside the tier-2
    /// active budget. `None` (unset): `min(40, SBX_ACTIVE_BUDGET_PCT - 20)` clamped at 0, so an existing `daemon.env`
    /// with a small active budget keeps starting. An explicit value must be `0` (persistent sandboxes off) or
    /// `0 < pct <= SBX_ACTIVE_BUDGET_PCT - 20`. See [`Config::persistent_cap_pct_effective`].
    pub persistent_cap_pct: Option<f64>,
    /// Absolute persistent ceiling in GiB (`SBX_PERSISTENT_CAP_GIB`); the effective cap is the smaller of the two.
    pub persistent_cap_gib: Option<u64>,
    /// Whether an already-persistent stopped sandbox may resume while persistent usage is over the ceiling
    /// (`SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP`, default on). The disk floor still applies.
    pub persistent_allow_resume_over_cap: bool,
    /// How long `SIGTERM` waits for running persistent sandboxes to shut down cleanly (`SBX_SHUTDOWN_GRACE_S`,
    /// 5..=300, default 35; `home-sandboxd.service` keeps `TimeoutStopSec` above it).
    pub shutdown_grace_s: u64,
    /// Hard-require the `@bases`/`@vms`/`@snapshots-cold`/`@tmp` Btrfs subvolume layout (`SBX_REQUIRE_BTRFS_SUBVOLS`).
    pub require_btrfs_subvols: bool,
    /// Which pool paths were set explicitly (`daemon.env` or a flag): [`Config::resolve_pool_layout`] never moves them.
    pub explicit_paths: ExplicitPaths,
    /// OSS Phase 2 (P2-11): the size a create that leaves `vcpu` / `mem_mib` / `disk_gib` out gets
    /// (`SBX_DEFAULT_VCPU` / `SBX_DEFAULT_MEM_MIB` / `SBX_DEFAULT_DISK_GIB`), each inside the per-request bounds
    /// ([`VCPU`], [`MEM_MIB`], [`DISK_GIB`]). Unset: the built-in 2 / 2048 / 16. A warm base still fixes the disk.
    pub default_vcpu: u32,
    pub default_mem_mib: u32,
    pub default_disk_gib: u32,
    /// OSS Phase 2 (P1-3): the isolation lists an `isolated: true` create gets when it sends neither
    /// `isolate_scrub_extra` nor `isolate_preserve` (`SBX_ISOLATE_SCRUB_EXTRA` / `SBX_ISOLATE_PRESERVE`, comma-separated
    /// home-relative paths, default empty). This lets an operator keep a client-specific credential dir out of isolated
    /// sandboxes for clients that predate the per-request lists, without naming any client in the daemon. Validated
    /// like the request lists ([`storage::validate_isolate_lists`]); a request that sends either list uses its own.
    pub isolate_scrub_extra: Vec<String>,
    pub isolate_preserve: Vec<String>,
    /// Per-VM Landlock file system confinement of the VMM ([`crate::confinement`], `SBX_VMM_LANDLOCK`).
    pub vmm_landlock: ConfineMode,
    /// Per-VM cgroup v2 limits in the unit's delegated subtree ([`crate::cgroup`], `SBX_VMM_CGROUP`).
    pub vmm_cgroup: ConfineMode,
    /// `cpu.max`: a VMM may use this percent of its VM's vCPUs per period (`SBX_CGROUP_CPU_QUOTA_PCT`, 0: no quota;
    /// `SBX_CGROUP_CPU_PERIOD_US`).
    pub cgroup_cpu_quota_pct: u32,
    pub cgroup_cpu_period_us: u64,
    /// With a quota: this percent of one CPU on top, for Firecracker's own threads (`SBX_CGROUP_CPU_OVERHEAD_PCT`).
    pub cgroup_cpu_overhead_pct: u32,
    /// `memory.high`: the VM's RAM plus 1/64 of it plus this (`SBX_CGROUP_MEM_OVERHEAD_MIB`), with room for the VMM, its
    /// page tables and page cache; `memory.max` is 1 GiB above. Admission charges the expected cost, `vmm_overhead_mib`.
    pub cgroup_mem_overhead_mib: u64,
    /// `pids.max` (`SBX_CGROUP_PIDS_MAX`): Firecracker runs one thread per vCPU and a few more.
    pub cgroup_pids_max: u32,
    /// `io.max` on the disks behind `vms_dir`, e.g. `rbps=524288000 wiops=50000` (`SBX_CGROUP_IO_MAX`). Unset: no limit.
    pub cgroup_io_max: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: "127.0.0.1:7420".parse().expect("literal"),
            db_path: "/var/lib/home-sandbox/state.db".into(),
            token_path: "/etc/home-sandbox/api-token".into(),
            pool_root: "/srv/sandbox".into(),
            bases_dir: "/srv/sandbox/@bases".into(),
            vms_dir: "/srv/sandbox/@vms".into(),
            run_dir: "/run/home-sandboxd/vms".into(),
            spool_dir: "/srv/sandbox/@tmp".into(),
            kernel_path: "/srv/sandbox/@bases/kernel/vmlinux".into(),
            firecracker_bin: "/usr/local/bin/firecracker".into(),
            vm_user: "home-sandbox-vm".into(),
            vm_uid_base: 2_000_000,
            bridge: "br-sbx".into(),
            gateway: Ipv4Addr::new(10, 200, 0, 1),
            netmask: Ipv4Addr::new(255, 255, 0, 0),
            // Kept at the egress tunnel's in-tunnel resolver (not a public default such as 1.1.1.1) because existing
            // daemon.env files never set SBX_DNS: a new default would silently move every running host's guests off
            // their resolver. `home-sandboxd --autosize` / `hsbx init` write SBX_DNS explicitly for new hosts.
            dns: Ipv4Addr::new(10, 64, 0, 1),
            mtu: 1380,
            ip_first: Ipv4Addr::new(10, 200, 0, 10),
            ip_last: Ipv4Addr::new(10, 200, 254, 254),
            cid_first: 3,
            cid_last: 65535,
            max_vms: 16,
            resume_reserve_vms: 0,
            resume_reserve_vcpu: 0,
            resume_reserve_ram_mib: 0,
            ram_budget_mib: 81920,
            host_reserve_mib: 12288,
            vmm_overhead_mib: 64,
            balloon_free_page_reporting: false,
            balloon_reclaim_enabled: false,
            balloon_reclaim_low_mib: 24_576,
            balloon_reclaim_high_mib: 32_768,
            balloon_reclaim_headroom_mib: 384,
            balloon_reclaim_min_cache_mib: 256,
            balloon_reclaim_min_reclaim_mib: 192,
            balloon_reclaim_interval_s: 10,
            balloon_reclaim_cooldown_s: 120,
            balloon_reclaim_min_age_s: 60,
            balloon_reclaim_hold_ms: 5_500,
            balloon_reclaim_max_per_tick: 8,
            disk_floor_pct: 10.0,
            boot_timeout_s: 15,
            vcpu_budget: 32,
            debug_console: false,
            sync_max_bytes: 8 * GIB,
            max_concurrent_syncs: 2,
            sync_idle_timeout_s: 30,
            sync_timeout_s: 900,
            sync_check_every_bytes: 32 * MIB,
            watchdog_s: 30,
            // Built-in defaults stay the 8-VM / Phase 4 baseline (24 h, 200 GiB): the thread tier's 14 days and 50 GiB
            // come from daemon.env (the host's installed daemon.env), so a deploy alone never moves them.
            stopped_ttl_s: 86_400,
            failed_ttl_s: 86_400,
            ws_ping_s: 30,
            ws_idle_s: 90,
            kill_grace_s: 5,
            client_send_timeout_s: 120,
            live_recheck: std::time::Duration::from_secs(5),
            cred_table_version: sbx_proto::cred_env::CRED_TABLE_VERSION,
            snapshots_dir: "/srv/sandbox/@snapshots-cold".into(),
            snap_zstd_level: 15,
            snap_threads: 0,
            snap_budget_pct: 25.0,
            active_budget_pct: 65.0,
            oci_cache_reserve_gib: 200,
            tier2_evict_high_pct: 90.0,
            tier2_evict_low_pct: 85.0,
            e2fsck_bin: "/usr/sbin/e2fsck".into(),
            fsck_timeout_s: 300,
            max_concurrent_fsck: 4,
            snap_prepare_timeout_s: 300,
            max_concurrent_snapshots: 2,
            base_builder_image: None,
            max_concurrent_base_builds: 1,
            base_build_timeout_s: 600,
            base_build_max_bytes: 4 * GIB,
            base_build_max_unpacked_bytes: 8 * GIB,
            base_build_allow_insecure_http: false,
            guest_agent_path: "/usr/local/bin/sbx-guest-agent".into(),
            guest_init_on_free: false,
            endpoint_host: None,
            endpoint_bind: "127.0.0.1:7443".parse().expect("literal"),
            endpoint_cert: "/var/lib/home-sandbox/tls/cert.pem".into(),
            endpoint_key: "/var/lib/home-sandbox/tls/key.pem".into(),
            endpoint_public_port_start: 18443,
            endpoint_public_port_end: 18499,
            pause_file: "/var/lib/home-sandbox/paused".into(),
            isolate_root: "/".into(),
            persistent_cap_pct: None,
            persistent_cap_gib: None,
            persistent_allow_resume_over_cap: true,
            shutdown_grace_s: 35,
            require_btrfs_subvols: false,
            explicit_paths: ExplicitPaths::default(),
            default_vcpu: DEFAULT_VCPU,
            default_mem_mib: DEFAULT_MEM_MIB,
            default_disk_gib: DEFAULT_DISK_GIB,
            isolate_scrub_extra: vec![],
            isolate_preserve: vec![],
            vmm_landlock: ConfineMode::Enforce,
            vmm_cgroup: ConfineMode::BestEffort,
            cgroup_cpu_quota_pct: 100,
            cgroup_cpu_period_us: 100_000,
            cgroup_cpu_overhead_pct: 100,
            cgroup_mem_overhead_mib: 256,
            cgroup_pids_max: 128,
            cgroup_io_max: None,
        }
    }
}

/// A DNS name for endpoint URLs: 1..=253 bytes of `[a-z0-9.-]` (case-insensitive), labels of 1..=63 bytes that
/// neither start nor end with `-`. Nothing that could smuggle a port, a path or a user into the URL.
pub fn valid_endpoint_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The API may listen on loopback (dev/CI) or a Tailscale address (100.64.0.0/10) only: never on all
/// interfaces, never on the sandbox bridge (10.200.0.0/16), never on the LAN.
pub fn validate_bind(addr: &SocketAddr) -> Result<(), String> {
    if addr.port() == 0 {
        return Err("bind port must not be 0".into());
    }
    let ok = match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "refusing to bind {addr}: only loopback or a Tailscale 100.64.0.0/10 address is allowed \
             (never 0.0.0.0, the br-sbx 10.200.0.0/16 bridge, or the LAN)"
        ))
    }
}

fn parse<T: std::str::FromStr>(k: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{k}={v:?} is not valid"))
}

/// A comma-separated list (`SBX_ISOLATE_*`): entries trimmed, empty ones (`""`, a trailing comma) dropped. Whether
/// each entry is a valid path is [`Config::validate`]'s job, so `--check-config` names the key.
fn parse_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `0`/`false`/`no` and an empty value are off, `1`/`true`/`yes` on. An empty value meaning off is the historic
/// behaviour of every boolean key whose default is off; the one key whose default is on
/// (`SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP`) treats empty as unset instead (see [`Config::set`]).
fn parse_bool(k: &str, v: &str) -> Result<bool, String> {
    match v {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        _ => Err(format!("{k}={v:?} must be 0 or 1")),
    }
}

impl Config {
    /// The uid = gid `e2fsck` runs as under the root daemon: just below every VM uid (validated >= 1000).
    pub fn fsck_uid(&self) -> u32 {
        self.vm_uid_base - 1
    }

    /// Phase 5e: the VM ceiling a `resume` is admitted under (`MAX_VMS + SBX_RESUME_RESERVE_VMS`); `None` on overflow.
    pub fn resume_max_vms(&self) -> Option<u32> {
        self.max_vms.checked_add(self.resume_reserve_vms)
    }

    /// Phase 5e: the vCPU budget a `resume` is admitted under; `None` on overflow.
    pub fn resume_max_vcpu(&self) -> Option<u32> {
        self.vcpu_budget.checked_add(self.resume_reserve_vcpu)
    }

    /// Phase 5e: the nominal RAM budget a `resume` is admitted under; `None` on overflow.
    pub fn resume_ram_budget_mib(&self) -> Option<u64> {
        self.ram_budget_mib.checked_add(self.resume_reserve_ram_mib)
    }

    /// Phase 5e: the resume reserve is all off or all on, big enough in vCPUs and RAM for every reserved VM slot (else
    /// those slots would always be refused on `VcpuBudget` / `RamBudget`), and the IPv4 (`first..=last`) and vsock CID
    /// pools can lease every VM that may run at once (`MAX_VMS + SBX_RESUME_RESERVE_VMS`).
    fn validate_resume_reserve(&self, ip_first: u32, ip_last: u32) -> Result<(), String> {
        let (n, vcpu, ram) = (
            self.resume_reserve_vms,
            self.resume_reserve_vcpu,
            self.resume_reserve_ram_mib,
        );
        let all_off = n == 0 && vcpu == 0 && ram == 0;
        let all_on = n > 0 && vcpu > 0 && ram > 0;
        if !all_off && !all_on {
            return Err(format!(
                "SBX_RESUME_RESERVE_VMS ({n}), SBX_RESUME_RESERVE_VCPU ({vcpu}) and SBX_RESUME_RESERVE_RAM_MIB ({ram}) \
                 must all be 0 or all be > 0"
            ));
        }
        if all_on {
            if vcpu < n {
                return Err(format!(
                    "SBX_RESUME_RESERVE_VCPU ({vcpu}) must be >= SBX_RESUME_RESERVE_VMS ({n}): one vCPU per reserved VM"
                ));
            }
            let min_ram = u64::from(n) * MIN_MEM_MIB;
            if ram < min_ram {
                return Err(format!(
                    "SBX_RESUME_RESERVE_RAM_MIB ({ram}) must be >= SBX_RESUME_RESERVE_VMS x {MIN_MEM_MIB} MiB ({min_ram})"
                ));
            }
        }
        let total = self
            .resume_max_vms()
            .ok_or("MAX_VMS + SBX_RESUME_RESERVE_VMS must not overflow")?;
        if total > 1024 {
            return Err(format!(
                "MAX_VMS + SBX_RESUME_RESERVE_VMS ({total}) must be <= 1024"
            ));
        }
        let ips = u64::from(ip_last) - u64::from(ip_first) + 1;
        let cids = u64::from(self.cid_last) - u64::from(self.cid_first) + 1;
        if ips < u64::from(total) || cids < u64::from(total) {
            return Err(format!(
                "the IPv4 pool ({ips} addresses) and the vsock CID pool ({cids} CIDs) must each hold MAX_VMS + \
                 SBX_RESUME_RESERVE_VMS ({total}) VMs"
            ));
        }
        Ok(())
    }

    /// Apply one KEY=VALUE setting.
    pub fn set(&mut self, k: &str, v: &str) -> Result<(), String> {
        self.explicit_paths.note(k);
        match k {
            "SBX_BIND" => self.bind = parse(k, v)?,
            "SBX_DB" => self.db_path = v.into(),
            "SBX_TOKEN_FILE" => self.token_path = v.into(),
            "SBX_POOL_ROOT" => self.pool_root = v.into(),
            "SBX_BASES_DIR" => self.bases_dir = v.into(),
            "SBX_VMS_DIR" => self.vms_dir = v.into(),
            "SBX_RUN_DIR" => self.run_dir = v.into(),
            "SBX_SPOOL_DIR" => self.spool_dir = v.into(),
            "SBX_KERNEL" => self.kernel_path = v.into(),
            "SBX_FIRECRACKER" => self.firecracker_bin = v.into(),
            "SBX_VM_USER" => self.vm_user = v.into(),
            "SBX_VM_UID_BASE" => self.vm_uid_base = parse(k, v)?,
            "SBX_BRIDGE" => self.bridge = v.into(),
            "SBX_GATEWAY" => self.gateway = parse(k, v)?,
            "SBX_NETMASK" => self.netmask = parse(k, v)?,
            "SBX_DNS" => self.dns = parse(k, v)?,
            "SBX_MTU" => self.mtu = parse(k, v)?,
            "SBX_IP_FIRST" => self.ip_first = parse(k, v)?,
            "SBX_IP_LAST" => self.ip_last = parse(k, v)?,
            "MAX_VMS" => self.max_vms = parse(k, v)?,
            "SBX_RESUME_RESERVE_VMS" => self.resume_reserve_vms = parse(k, v)?,
            "SBX_RESUME_RESERVE_VCPU" => self.resume_reserve_vcpu = parse(k, v)?,
            "SBX_RESUME_RESERVE_RAM_MIB" => self.resume_reserve_ram_mib = parse(k, v)?,
            "MAX_ALLOCATABLE_RAM_MIB" => self.ram_budget_mib = parse(k, v)?,
            "HOST_RESERVE_MIB" => self.host_reserve_mib = parse(k, v)?,
            "SBX_VMM_OVERHEAD_MIB" => self.vmm_overhead_mib = parse(k, v)?,
            "SBX_BALLOON_FREE_PAGE_REPORTING" => self.balloon_free_page_reporting = parse_bool(k, v)?,
            "SBX_BALLOON_RECLAIM" => self.balloon_reclaim_enabled = parse_bool(k, v)?,
            "SBX_BALLOON_RECLAIM_LOW_MIB" => self.balloon_reclaim_low_mib = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_HIGH_MIB" => self.balloon_reclaim_high_mib = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_HEADROOM_MIB" => self.balloon_reclaim_headroom_mib = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_MIN_CACHE_MIB" => self.balloon_reclaim_min_cache_mib = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_MIN_RECLAIM_MIB" => self.balloon_reclaim_min_reclaim_mib = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_INTERVAL_S" => self.balloon_reclaim_interval_s = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_COOLDOWN_S" => self.balloon_reclaim_cooldown_s = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_MIN_AGE_S" => self.balloon_reclaim_min_age_s = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_HOLD_MS" => self.balloon_reclaim_hold_ms = parse(k, v)?,
            "SBX_BALLOON_RECLAIM_MAX_PER_TICK" => self.balloon_reclaim_max_per_tick = parse(k, v)?,
            "DISK_FLOOR_PCT" | "SBX_DISK_FLOOR_PCT" => self.disk_floor_pct = parse(k, v)?,
            "SBX_CLIENT_SEND_TIMEOUT_S" => self.client_send_timeout_s = parse(k, v)?,
            "SBX_SNAPSHOTS_DIR" => self.snapshots_dir = v.into(),
            "SBX_SNAP_ZSTD_LEVEL" => self.snap_zstd_level = sbx_snapstore::clamp_level(parse(k, v)?),
            "SBX_SNAP_THREADS" => self.snap_threads = parse(k, v)?,
            "SBX_SNAP_BUDGET_PCT" => self.snap_budget_pct = parse(k, v)?,
            "SBX_ACTIVE_BUDGET_PCT" => self.active_budget_pct = parse(k, v)?,
            "SBX_OCI_CACHE_RESERVE_GIB" => self.oci_cache_reserve_gib = parse(k, v)?,
            "SBX_TIER2_EVICT_HIGH_PCT" => self.tier2_evict_high_pct = parse(k, v)?,
            "SBX_TIER2_EVICT_LOW_PCT" => self.tier2_evict_low_pct = parse(k, v)?,
            "SBX_E2FSCK" => self.e2fsck_bin = v.into(),
            "SBX_FSCK_TIMEOUT_S" => self.fsck_timeout_s = parse(k, v)?,
            "SBX_MAX_CONCURRENT_FSCK" => self.max_concurrent_fsck = parse(k, v)?,
            "SBX_VMM_LANDLOCK" => self.vmm_landlock = parse_mode(k, v)?,
            "SBX_VMM_CGROUP" => self.vmm_cgroup = parse_mode(k, v)?,
            "SBX_CGROUP_CPU_QUOTA_PCT" => self.cgroup_cpu_quota_pct = parse(k, v)?,
            "SBX_CGROUP_CPU_PERIOD_US" => self.cgroup_cpu_period_us = parse(k, v)?,
            "SBX_CGROUP_CPU_OVERHEAD_PCT" => self.cgroup_cpu_overhead_pct = parse(k, v)?,
            "SBX_CGROUP_MEM_OVERHEAD_MIB" => self.cgroup_mem_overhead_mib = parse(k, v)?,
            "SBX_CGROUP_PIDS_MAX" => self.cgroup_pids_max = parse(k, v)?,
            "SBX_CGROUP_IO_MAX" => {
                self.cgroup_io_max = crate::cgroup::parse_io_max(v).map_err(|e| format!("{k}: {e}"))?
            }
            "SBX_SNAP_PREPARE_TIMEOUT_S" => self.snap_prepare_timeout_s = parse(k, v)?,
            "SBX_MAX_CONCURRENT_SNAPSHOTS" => self.max_concurrent_snapshots = parse(k, v)?,
            "SBX_BASE_BUILDER_IMAGE" => self.base_builder_image = (!v.is_empty()).then(|| v.to_string()),
            "SBX_MAX_CONCURRENT_BASE_BUILDS" => self.max_concurrent_base_builds = parse(k, v)?,
            "SBX_BASE_BUILD_TIMEOUT_S" => self.base_build_timeout_s = parse(k, v)?,
            "SBX_BASE_BUILD_MAX_BYTES" => self.base_build_max_bytes = parse(k, v)?,
            "SBX_BASE_BUILD_MAX_UNPACKED_BYTES" => self.base_build_max_unpacked_bytes = parse(k, v)?,
            "SBX_BASE_BUILD_ALLOW_INSECURE_HTTP" => self.base_build_allow_insecure_http = parse_bool(k, v)?,
            "SBX_GUEST_INIT_ON_FREE" => self.guest_init_on_free = parse_bool(k, v)?,
            "BOOT_TIMEOUT_S" => self.boot_timeout_s = parse(k, v)?,
            "SBX_VCPU_BUDGET" => self.vcpu_budget = parse(k, v)?,
            "SBX_DEBUG_CONSOLE" => self.debug_console = parse_bool(k, v)?,
            "SBX_SYNC_MAX_BYTES" => self.sync_max_bytes = parse(k, v)?,
            "SBX_MAX_CONCURRENT_SYNCS" => self.max_concurrent_syncs = parse(k, v)?,
            "SBX_SYNC_IDLE_TIMEOUT_S" => self.sync_idle_timeout_s = parse(k, v)?,
            "SBX_SYNC_TIMEOUT_S" => self.sync_timeout_s = parse(k, v)?,
            "SBX_WATCHDOG_S" => self.watchdog_s = parse(k, v)?,
            "SBX_STOPPED_TTL_S" => self.stopped_ttl_s = parse(k, v)?,
            "SBX_FAILED_TTL_S" => self.failed_ttl_s = parse(k, v)?,
            "SBX_ENDPOINT_HOST" => self.endpoint_host = (!v.is_empty()).then(|| v.to_ascii_lowercase()),
            "SBX_ENDPOINT_BIND" => self.endpoint_bind = parse(k, v)?,
            "SBX_ENDPOINT_CERT" => self.endpoint_cert = v.into(),
            "SBX_ENDPOINT_KEY" => self.endpoint_key = v.into(),
            "SBX_ENDPOINT_PUBLIC_PORT_START" => self.endpoint_public_port_start = parse(k, v)?,
            "SBX_ENDPOINT_PUBLIC_PORT_END" => self.endpoint_public_port_end = parse(k, v)?,
            "SBX_PAUSE_FILE" => self.pause_file = v.into(),
            // Empty is unset (the derived default), as for SBX_PERSISTENT_CAP_GIB (M4).
            "SBX_PERSISTENT_CAP_PCT" => {
                self.persistent_cap_pct = (!v.is_empty()).then(|| parse(k, v)).transpose()?
            }
            "SBX_PERSISTENT_CAP_GIB" => {
                self.persistent_cap_gib = (!v.is_empty()).then(|| parse(k, v)).transpose()?
            }
            // M4: empty keeps the default (on). `parse_bool` reads empty as off, which for this one default-on key
            // would silently turn a placeholder line (`SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP=`) into a policy change.
            "SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP" => {
                self.persistent_allow_resume_over_cap = v.is_empty() || parse_bool(k, v)?
            }
            "SBX_SHUTDOWN_GRACE_S" => self.shutdown_grace_s = parse(k, v)?,
            "SBX_REQUIRE_BTRFS_SUBVOLS" => self.require_btrfs_subvols = parse_bool(k, v)?,
            "SBX_DEFAULT_VCPU" => self.default_vcpu = parse(k, v)?,
            "SBX_DEFAULT_MEM_MIB" => self.default_mem_mib = parse(k, v)?,
            "SBX_DEFAULT_DISK_GIB" => self.default_disk_gib = parse(k, v)?,
            "SBX_ISOLATE_SCRUB_EXTRA" => self.isolate_scrub_extra = parse_list(v),
            "SBX_ISOLATE_PRESERVE" => self.isolate_preserve = parse_list(v),
            _ => return Err(format!("unknown setting {k}")),
        }
        Ok(())
    }

    /// Parse an env file body (comments and blank lines allowed, optional double quotes).
    pub fn apply_env(&mut self, body: &str) -> Result<(), String> {
        for (n, raw) in body.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: not KEY=VALUE", n + 1))?;
            self.set(k.trim(), v.trim().trim_matches('"'))
                .map_err(|e| format!("line {}: {e}", n + 1))?;
        }
        Ok(())
    }

    /// Phase 5f bounds (always) and, when the controller is on, its thresholds against the admission floor.
    fn validate_balloon_reclaim(&self) -> Result<(), String> {
        if self.balloon_reclaim_headroom_mib < 128 {
            return Err("SBX_BALLOON_RECLAIM_HEADROOM_MIB must be >= 128".into());
        }
        if !(1..=3600).contains(&self.balloon_reclaim_interval_s) {
            return Err("SBX_BALLOON_RECLAIM_INTERVAL_S must be 1..=3600".into());
        }
        if !(250..=30_000).contains(&self.balloon_reclaim_hold_ms) {
            return Err("SBX_BALLOON_RECLAIM_HOLD_MS must be 250..=30000".into());
        }
        if !(1..=64).contains(&self.balloon_reclaim_max_per_tick) {
            return Err("SBX_BALLOON_RECLAIM_MAX_PER_TICK must be 1..=64".into());
        }
        // #554 M3: bounded, so `Instant + cooldown` never overflows and the age never wraps negative.
        if self.balloon_reclaim_cooldown_s > 86_400 {
            return Err("SBX_BALLOON_RECLAIM_COOLDOWN_S must be 0..=86400".into());
        }
        if self.balloon_reclaim_min_age_s > 86_400 {
            return Err("SBX_BALLOON_RECLAIM_MIN_AGE_S must be 0..=86400".into());
        }
        if self.balloon_reclaim_enabled {
            if self.balloon_reclaim_low_mib <= self.host_reserve_mib {
                return Err(format!(
                    "SBX_BALLOON_RECLAIM_LOW_MIB ({}) must be above HOST_RESERVE_MIB ({}): reclaim starts while \
                     MemAvailable is below it, which has to leave room above the admission floor (admission refuses \
                     a VM once MemAvailable is under the reserve plus that VM's RAM and overhead, plus what is still \
                     starting)",
                    self.balloon_reclaim_low_mib, self.host_reserve_mib
                ));
            }
            if self.balloon_reclaim_high_mib < self.balloon_reclaim_low_mib {
                return Err("SBX_BALLOON_RECLAIM_HIGH_MIB must be >= SBX_BALLOON_RECLAIM_LOW_MIB".into());
            }
        }
        Ok(())
    }

    /// Phase 5g: proactive tier-2 eviction is off (`0` / `0`) or `0 < low < high <= 100` (finite).
    fn validate_tier2_evict(&self) -> Result<(), String> {
        let (high, low) = (self.tier2_evict_high_pct, self.tier2_evict_low_pct);
        if !high.is_finite() || !low.is_finite() {
            return Err("SBX_TIER2_EVICT_HIGH_PCT and SBX_TIER2_EVICT_LOW_PCT must be finite".into());
        }
        if high == 0.0 && low == 0.0 {
            return Ok(());
        }
        if !(low > 0.0 && low < high && high <= 100.0) {
            return Err(format!(
                "SBX_TIER2_EVICT_HIGH_PCT ({high}) and SBX_TIER2_EVICT_LOW_PCT ({low}) must be 0 and 0 (off) or \
                 0 < low < high <= 100 (percent of the tier-2 budget)"
            ));
        }
        Ok(())
    }

    /// The persistent ceiling percent in force: the explicit `SBX_PERSISTENT_CAP_PCT`, else
    /// `min(40, SBX_ACTIVE_BUDGET_PCT - 20)` (never negative). `0` means persistent sandboxes are disabled.
    pub fn persistent_cap_pct_effective(&self) -> f64 {
        match self.persistent_cap_pct {
            Some(p) => p,
            None => (self.active_budget_pct - 20.0).clamp(0.0, 40.0),
        }
    }

    /// Persistent ceiling: `0` or `0 < pct <= SBX_ACTIVE_BUDGET_PCT - 20` (at least 20% of the pool always stays
    /// for ephemeral sandboxes inside tier 2); the grace window is bounded.
    fn validate_persistent(&self) -> Result<(), String> {
        if let Some(p) = self.persistent_cap_pct {
            if !p.is_finite() || p < 0.0 {
                return Err("SBX_PERSISTENT_CAP_PCT must be a finite percent >= 0".into());
            }
            if p != 0.0 && p > self.active_budget_pct - 20.0 + 1e-9 {
                return Err(format!(
                    "SBX_PERSISTENT_CAP_PCT ({p}) must be 0 (off) or 0 < pct <= SBX_ACTIVE_BUDGET_PCT - 20 ({})",
                    self.active_budget_pct - 20.0
                ));
            }
        }
        if !(5..=300).contains(&self.shutdown_grace_s) {
            return Err("SBX_SHUTDOWN_GRACE_S must be 5..=300".into());
        }
        Ok(())
    }

    /// The kernel's own bounds on `cpu.max` (period 1 ms..=1 s, quota >= 1 ms, here for the smallest VM), and floors
    /// under which a healthy VMM would be killed or could not start its threads.
    fn validate_cgroup(&self) -> Result<(), String> {
        if !(1_000..=1_000_000).contains(&self.cgroup_cpu_period_us) {
            return Err("SBX_CGROUP_CPU_PERIOD_US must be 1000..=1000000".into());
        }
        let overhead = u64::from(self.cgroup_cpu_overhead_pct);
        if overhead > 400 {
            return Err("SBX_CGROUP_CPU_OVERHEAD_PCT must be 0..=400".into());
        }
        let pct = u64::from(self.cgroup_cpu_quota_pct);
        if pct > 1000 || (pct > 0 && self.cgroup_cpu_period_us * (pct + overhead) / 100 < 1_000) {
            return Err(
                "SBX_CGROUP_CPU_QUOTA_PCT must be 0 (no quota) or up to 1000, and with SBX_CGROUP_CPU_OVERHEAD_PCT at \
                 least 1000 us of SBX_CGROUP_CPU_PERIOD_US"
                    .into(),
            );
        }
        if !(256..=16_384).contains(&self.cgroup_mem_overhead_mib) {
            return Err("SBX_CGROUP_MEM_OVERHEAD_MIB must be 256..=16384".into());
        }
        if !(32..=4096).contains(&self.cgroup_pids_max) {
            return Err("SBX_CGROUP_PIDS_MAX must be 32..=4096".into());
        }
        Ok(())
    }

    /// P2-11: the default sandbox size lies inside the per-request bounds, so a create without sizes is never
    /// refused as out of range (the same `(min, max)` as `vcpu` / `mem_mib` / `disk_gib` in a request).
    fn validate_create_defaults(&self) -> Result<(), String> {
        for (key, v, (lo, hi, _)) in [
            ("SBX_DEFAULT_VCPU", self.default_vcpu, VCPU),
            ("SBX_DEFAULT_MEM_MIB", self.default_mem_mib, MEM_MIB),
            ("SBX_DEFAULT_DISK_GIB", self.default_disk_gib, DISK_GIB),
        ] {
            if !(lo..=hi).contains(&v) {
                return Err(format!("{key}={v} must be {lo}..={hi} (the per-request range)"));
            }
        }
        Ok(())
    }

    /// P1-3: the default isolation lists obey the request lists' rules (paths, caps, preserve inside a scrubbed dir).
    fn validate_isolate_defaults(&self) -> Result<(), String> {
        // The shared validator names the request fields; name the env keys instead (indices count the non-empty
        // comma-separated entries).
        storage::validate_isolate_lists(&self.isolate_scrub_extra, &self.isolate_preserve).map_err(|e| {
            e.replace("isolate_scrub_extra", "SBX_ISOLATE_SCRUB_EXTRA")
                .replace("isolate_preserve", "SBX_ISOLATE_PRESERVE")
        })
    }

    /// A human-readable account of where the persistent ceiling comes from (M4): explicit `SBX_PERSISTENT_CAP_PCT`,
    /// or derived from `SBX_ACTIVE_BUDGET_PCT` when unset, plus `SBX_PERSISTENT_CAP_GIB` when set. Used by the `507`
    /// message and the config warning, so an operator sees which knob to turn.
    pub fn persistent_cap_source(&self) -> String {
        let pct = match self.persistent_cap_pct {
            Some(p) => format!("SBX_PERSISTENT_CAP_PCT={p} (explicit)"),
            None => format!(
                "SBX_PERSISTENT_CAP_PCT unset, derived as min(40, SBX_ACTIVE_BUDGET_PCT {} - 20) = {}%",
                self.active_budget_pct,
                self.persistent_cap_pct_effective()
            ),
        };
        match self.persistent_cap_gib {
            Some(g) => format!("{pct}, capped at SBX_PERSISTENT_CAP_GIB={g}"),
            None => pct,
        }
    }

    /// Non-fatal warnings about the settings themselves (no host probe), printed by `--check-config` and at startup
    /// with the storage warnings ([`Config::probe_fs_warnings`]).
    ///
    /// * M3: `SBX_SHUTDOWN_GRACE_S` close to the shipped unit's `TimeoutStopSec=45`: systemd would SIGKILL the daemon
    ///   (and with it the persistent VMMs) before their clean shutdown finished.
    /// * M4: an unset persistent ceiling that derives to 0 (`SBX_ACTIVE_BUDGET_PCT <= 20`): persistent sandboxes are
    ///   silently off, every persistent create a `507`.
    pub fn settings_warnings(&self) -> Vec<String> {
        let mut w = vec![];
        if self.shutdown_grace_s >= SHUTDOWN_GRACE_WARN_S {
            w.push(format!(
                "SBX_SHUTDOWN_GRACE_S={} leaves little or no room under home-sandboxd.service's TimeoutStopSec=45: \
                 raise TimeoutStopSec (a systemd drop-in) to at least SBX_SHUTDOWN_GRACE_S + 10, or systemd kills \
                 the daemon before persistent sandboxes finish shutting down",
                self.shutdown_grace_s
            ));
        }
        if self.persistent_cap_pct.is_none() && self.persistent_cap_pct_effective() <= 0.0 {
            w.push(format!(
                "persistent sandboxes are disabled: {}; every persistent create is refused with 507 (set \
                 SBX_PERSISTENT_CAP_PCT explicitly, or raise SBX_ACTIVE_BUDGET_PCT above 20)",
                self.persistent_cap_source()
            ));
        }
        w
    }

    /// Phase 5g: proactive tier-2 eviction is on.
    pub fn tier2_evict_enabled(&self) -> bool {
        self.tier2_evict_high_pct > 0.0
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_bind(&self.bind)?;
        validate_run_dir(&self.run_dir)?;
        if !(1..=1024).contains(&self.max_vms) {
            return Err("MAX_VMS must be 1..=1024".into());
        }
        if !(0.0..100.0).contains(&self.disk_floor_pct) {
            return Err("DISK_FLOOR_PCT must be 0..100".into());
        }
        if !(1280..=1500).contains(&self.mtu) {
            return Err("SBX_MTU must be 1280..=1500".into());
        }
        if !(1..=300).contains(&self.boot_timeout_s) {
            return Err("BOOT_TIMEOUT_S must be 1..=300".into());
        }
        let (first, last, gw) = (
            u32::from(self.ip_first),
            u32::from(self.ip_last),
            u32::from(self.gateway),
        );
        let mask = u32::from(self.netmask);
        if first > last
            || first & mask != gw & mask
            || last & mask != gw & mask
            || (first..=last).contains(&gw)
        {
            return Err(
                "SBX_IP_FIRST..SBX_IP_LAST must lie in the gateway's subnet and exclude the gateway".into(),
            );
        }
        if self.cid_first < 3 || self.cid_first > self.cid_last {
            return Err("guest CIDs must be >= 3".into());
        }
        self.validate_resume_reserve(first, last)?;
        // P1-2: `SBX_VM_UID_BASE - 1` is the e2fsck uid; it must itself be an unprivileged (>= 1000) uid, and it
        // can never equal a VM uid (`base + cid`, cid >= 3).
        if self.vm_uid_base < 1001 {
            return Err(
                "SBX_VM_UID_BASE must be >= 1001 (per-VM uids and the e2fsck uid SBX_VM_UID_BASE-1 never overlap \
                 root or system users)"
                    .into(),
            );
        }
        if u64::from(self.vm_uid_base) + u64::from(self.cid_last) >= u64::from(i32::MAX as u32) {
            return Err("SBX_VM_UID_BASE + the last CID must stay below 2^31-1".into());
        }
        if self.vm_user.is_empty() || self.vm_user == "root" {
            return Err("SBX_VM_USER must be an unprivileged account, never root".into());
        }
        if self.vmm_overhead_mib > 4096 {
            return Err("SBX_VMM_OVERHEAD_MIB must be 0..=4096".into());
        }
        if !(1..=1024).contains(&self.vcpu_budget) {
            return Err("SBX_VCPU_BUDGET must be 1..=1024".into());
        }
        if self.resume_max_vcpu().is_none() || self.resume_ram_budget_mib().is_none() {
            return Err(
                "SBX_VCPU_BUDGET + SBX_RESUME_RESERVE_VCPU and MAX_ALLOCATABLE_RAM_MIB + SBX_RESUME_RESERVE_RAM_MIB \
                 must not overflow"
                    .into(),
            );
        }
        if self.sync_max_bytes < MIB {
            return Err("SBX_SYNC_MAX_BYTES must be >= 1 MiB".into());
        }
        if !(1..=64).contains(&self.max_concurrent_syncs) {
            return Err("SBX_MAX_CONCURRENT_SYNCS must be 1..=64".into());
        }
        if self.sync_idle_timeout_s == 0 || self.sync_timeout_s < self.sync_idle_timeout_s {
            return Err("SBX_SYNC_IDLE_TIMEOUT_S must be >= 1 and <= SBX_SYNC_TIMEOUT_S".into());
        }
        let pct_ok = |p: f64| p.is_finite() && p > 0.0 && p <= 100.0;
        if !pct_ok(self.snap_budget_pct) || !pct_ok(self.active_budget_pct) {
            return Err("SBX_SNAP_BUDGET_PCT and SBX_ACTIVE_BUDGET_PCT must be in (0, 100]".into());
        }
        // The three tiers share one pool: snapshots + active + the floor may not promise more than all of it.
        if self.snap_budget_pct + self.active_budget_pct + self.disk_floor_pct > 100.0 + 1e-9 {
            return Err(format!(
                "SBX_SNAP_BUDGET_PCT ({}) + SBX_ACTIVE_BUDGET_PCT ({}) + DISK_FLOOR_PCT ({}) exceed 100",
                self.snap_budget_pct, self.active_budget_pct, self.disk_floor_pct
            ));
        }
        self.validate_tier2_evict()?;
        self.validate_persistent()?;
        self.validate_create_defaults()?;
        self.validate_isolate_defaults()?;
        self.validate_cgroup()?;
        if !(1..=3600).contains(&self.client_send_timeout_s) {
            return Err("SBX_CLIENT_SEND_TIMEOUT_S must be 1..=3600".into());
        }
        if !(1..=3600).contains(&self.fsck_timeout_s) {
            return Err("SBX_FSCK_TIMEOUT_S must be 1..=3600".into());
        }
        if !(1..=64).contains(&self.max_concurrent_fsck) {
            return Err("SBX_MAX_CONCURRENT_FSCK must be 1..=64".into());
        }
        if !(1..=3600).contains(&self.snap_prepare_timeout_s) {
            return Err("SBX_SNAP_PREPARE_TIMEOUT_S must be 1..=3600".into());
        }
        if !(1..=16).contains(&self.max_concurrent_snapshots) || self.snap_threads > 64 {
            return Err("SBX_MAX_CONCURRENT_SNAPSHOTS must be 1..=16 and SBX_SNAP_THREADS <= 64".into());
        }
        if self
            .base_builder_image
            .as_deref()
            .is_some_and(|b| !storage::valid_image(b))
        {
            return Err("SBX_BASE_BUILDER_IMAGE must be a base name ([a-z0-9][a-z0-9._-]{0,63})".into());
        }
        if !(1..=4).contains(&self.max_concurrent_base_builds) {
            return Err("SBX_MAX_CONCURRENT_BASE_BUILDS must be 1..=4".into());
        }
        if !(crate::base_build::MIN_TIMEOUT_S..=3600).contains(&self.base_build_timeout_s) {
            return Err("SBX_BASE_BUILD_TIMEOUT_S must be 30..=3600".into());
        }
        if !(64 * MIB..=16 * GIB).contains(&self.base_build_max_bytes) {
            return Err("SBX_BASE_BUILD_MAX_BYTES must be 64 MiB..=16 GiB".into());
        }
        if !(256 * MIB..=64 * GIB).contains(&self.base_build_max_unpacked_bytes) {
            return Err("SBX_BASE_BUILD_MAX_UNPACKED_BYTES must be 256 MiB..=64 GiB".into());
        }
        if self.snapshots_dir.as_os_str().is_empty() || !self.snapshots_dir.is_absolute() {
            return Err("SBX_SNAPSHOTS_DIR must be an absolute path".into());
        }
        self.validate_balloon_reclaim()?;
        if !(1..=3600).contains(&self.watchdog_s) {
            return Err("SBX_WATCHDOG_S must be 1..=3600".into());
        }
        if self.stopped_ttl_s < 60 || self.failed_ttl_s < 60 {
            return Err("SBX_STOPPED_TTL_S and SBX_FAILED_TTL_S must be >= 60".into());
        }
        let ifname_ok = |s: &str| {
            !s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !ifname_ok(&self.bridge) {
            return Err("SBX_BRIDGE is not a valid interface name".into());
        }
        if !self.pause_file.is_absolute() {
            return Err("SBX_PAUSE_FILE must be an absolute path".into());
        }
        if let Some(h) = &self.endpoint_host {
            if !valid_endpoint_host(h) {
                return Err(format!("SBX_ENDPOINT_HOST={h:?} is not a DNS name"));
            }
            validate_bind(&self.endpoint_bind).map_err(|e| format!("SBX_ENDPOINT_BIND: {e}"))?;
            if !self.endpoint_bind.is_ipv4() {
                return Err(
                    "SBX_ENDPOINT_BIND must be an IPv4 address (127.0.0.0/8 or 100.64.0.0/10)".into(),
                );
            }
            if self.endpoint_bind == self.bind {
                return Err("SBX_ENDPOINT_BIND must differ from SBX_BIND".into());
            }
            let (a, b) = (self.endpoint_public_port_start, self.endpoint_public_port_end);
            if a == 0 || a > b || b - a > 1024 {
                return Err("SBX_ENDPOINT_PUBLIC_PORT_START..=END must be 1..=65535, start <= end, at most 1025 ports".into());
            }
            let on_ip = |p: u16| self.endpoint_bind.ip() == self.bind.ip() && p == self.bind.port();
            if (a..=b).contains(&self.endpoint_bind.port()) || (a..=b).any(on_ip) {
                return Err("SBX_ENDPOINT_PUBLIC_PORT range overlaps SBX_ENDPOINT_BIND or SBX_BIND".into());
            }
            if !self.endpoint_cert.is_absolute() || !self.endpoint_key.is_absolute() {
                return Err("SBX_ENDPOINT_CERT and SBX_ENDPOINT_KEY must be absolute paths".into());
            }
        }
        Ok(())
    }
}

/// Pool paths `daemon.env` (or a flag) set explicitly. Those are always honored verbatim; the unset ones follow the
/// layout [`Config::resolve_pool_layout`] detects under `SBX_POOL_ROOT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExplicitPaths {
    pub bases: bool,
    pub vms: bool,
    pub snapshots: bool,
    pub spool: bool,
    pub kernel: bool,
}

impl ExplicitPaths {
    fn note(&mut self, key: &str) {
        match key {
            "SBX_BASES_DIR" => self.bases = true,
            "SBX_VMS_DIR" => self.vms = true,
            "SBX_SNAPSHOTS_DIR" => self.snapshots = true,
            "SBX_SPOOL_DIR" => self.spool = true,
            "SBX_KERNEL" => self.kernel = true,
            _ => {}
        }
    }
}

/// How the pool's directories are named under `SBX_POOL_ROOT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLayout {
    /// `@bases`, `@vms`, `@snapshots-cold`, `@tmp`: the Btrfs subvolumes of the original host provisioning.
    Subvolumes,
    /// `bases`, `vms`, `snapshots-cold`, `tmp`: plain directories on any filesystem (ext4, XFS, Btrfs).
    Plain,
}

impl PoolLayout {
    /// `[bases, vms, snapshots, spool]` directory names under the pool root.
    pub fn dir_names(self) -> [&'static str; 4] {
        match self {
            PoolLayout::Subvolumes => ["@bases", "@vms", "@snapshots-cold", "@tmp"],
            PoolLayout::Plain => ["bases", "vms", "snapshots-cold", "tmp"],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PoolLayout::Subvolumes => "subvolumes",
            PoolLayout::Plain => "plain",
        }
    }
}

/// `BTRFS_FIRST_FREE_OBJECTID`: the inode number of every Btrfs subvolume's root directory.
const BTRFS_SUBVOL_ROOT_INO: u64 = 256;

/// The non-fatal storage warnings of `--check-config` and startup (kept out of `admission::config_warnings`, which
/// is about tier budgets): `fs` is the pool's filesystem, `can_reflink` the real `FICLONE` probe from `SBX_VMS_DIR`
/// into `SBX_SPOOL_DIR`, `same_dev` whether those two share an `st_dev` (`None`: not measurable yet).
pub fn fs_warnings(fs: FsType, can_reflink: bool, same_dev: Option<bool>) -> Vec<String> {
    let mut w = vec![];
    if !can_reflink {
        w.push(format!(
            "the pool filesystem is {}: FICLONE reflinks are unavailable, so warm-base clones use a sparse copy and \
             saving a running sandbox whose upper allocates more than 512 MiB requires stopping it first (or \
             \"allow_slow_freeze\": true, which keeps the guest frozen for the whole copy)",
            fs.as_str()
        ));
    }
    // Distinct `st_dev`s alone are normal (every Btrfs subvolume has its own): only a failed reflink makes them matter.
    if same_dev == Some(false) && !can_reflink {
        w.push(
            "SBX_VMS_DIR and SBX_SPOOL_DIR are on different filesystems: warm-save clones of an upper are full \
             copies across them (put both on the pool filesystem)"
                .into(),
        );
    }
    w
}

impl Config {
    /// Point every pool directory that was not set explicitly at the layout found under `SBX_POOL_ROOT`: `@bases`
    /// & co. when `<pool>/@bases` exists (so `/srv/sandbox/@*` hosts keep exactly the built-in defaults) or when the
    /// pool is Btrfs and `SBX_REQUIRE_BTRFS_SUBVOLS=1`; plain `bases` & co. otherwise. The kernel follows the bases dir
    /// only when neither `SBX_BASES_DIR` nor `SBX_KERNEL` was set (an explicit bases dir never moved it before).
    pub fn resolve_pool_layout(&mut self) -> PoolLayout {
        self.resolve_pool_layout_with(storage::detect_fs_type)
    }

    /// [`Config::resolve_pool_layout`] with the filesystem detection injected (tests).
    pub fn resolve_pool_layout_with(&mut self, fs_of: impl Fn(&Path) -> FsType) -> PoolLayout {
        let layout = if self.pool_root.join("@bases").is_dir()
            || (self.require_btrfs_subvols && fs_of(&self.pool_root) == FsType::Btrfs)
        {
            PoolLayout::Subvolumes
        } else {
            PoolLayout::Plain
        };
        let e = self.explicit_paths;
        let [bases, vms, snaps, spool] = layout.dir_names();
        if !e.bases {
            self.bases_dir = self.pool_root.join(bases);
        }
        if !e.vms {
            self.vms_dir = self.pool_root.join(vms);
        }
        if !e.snapshots {
            self.snapshots_dir = self.pool_root.join(snaps);
        }
        if !e.spool {
            self.spool_dir = self.pool_root.join(spool);
        }
        if !e.bases && !e.kernel {
            self.kernel_path = self.bases_dir.join("kernel/vmlinux");
        }
        layout
    }

    /// `SBX_REQUIRE_BTRFS_SUBVOLS=1`: refuse to start unless the pool is Btrfs and the bases, vms, snapshots and spool
    /// dirs are each a subvolume root (a no-op when the knob is off).
    pub fn enforce_btrfs_subvols(&self) -> Result<(), String> {
        self.enforce_btrfs_subvols_with(storage::detect_fs_type, |p| {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(p)?;
            if !m.is_dir() {
                return Err(std::io::Error::other("not a directory"));
            }
            Ok(m.ino())
        })
    }

    /// [`Config::enforce_btrfs_subvols`] with the filesystem and inode lookups injected (tests).
    pub fn enforce_btrfs_subvols_with(
        &self,
        fs_of: impl Fn(&Path) -> FsType,
        ino_of: impl Fn(&Path) -> std::io::Result<u64>,
    ) -> Result<(), String> {
        if !self.require_btrfs_subvols {
            return Ok(());
        }
        let fs = fs_of(&self.pool_root);
        if fs != FsType::Btrfs {
            return Err(format!(
                "SBX_REQUIRE_BTRFS_SUBVOLS=1 but SBX_POOL_ROOT={} is {}, not Btrfs",
                self.pool_root.display(),
                fs.as_str()
            ));
        }
        for (key, p) in [
            ("SBX_BASES_DIR", &self.bases_dir),
            ("SBX_VMS_DIR", &self.vms_dir),
            ("SBX_SNAPSHOTS_DIR", &self.snapshots_dir),
            ("SBX_SPOOL_DIR", &self.spool_dir),
        ] {
            let fs = fs_of(p);
            if fs != FsType::Btrfs {
                return Err(format!(
                    "SBX_REQUIRE_BTRFS_SUBVOLS=1 but {key}={} is {}, not Btrfs",
                    p.display(),
                    fs.as_str()
                ));
            }
            match ino_of(p) {
                Ok(BTRFS_SUBVOL_ROOT_INO) => {}
                Ok(ino) => {
                    return Err(format!(
                        "SBX_REQUIRE_BTRFS_SUBVOLS=1 but {key}={} is not a Btrfs subvolume root (inode {ino}; create it \
                         with `btrfs subvolume create`)",
                        p.display()
                    ))
                }
                Err(e) => {
                    return Err(format!(
                        "SBX_REQUIRE_BTRFS_SUBVOLS=1 but {key}={}: {e} (create it with `btrfs subvolume create`)",
                        p.display()
                    ))
                }
            }
        }
        Ok(())
    }

    /// [`fs_warnings`] for this pool, measured now (`statfs`, `stat`, the cached `FICLONE` probe), followed by the
    /// [`Config::settings_warnings`] (this is the one warning list both `--check-config` and startup print). Before
    /// the daemon first created the vms and spool dirs (`--check-config` on a new host) there is nothing to probe, and
    /// the filesystem type stands in for the probe.
    pub fn probe_fs_warnings(&self) -> Vec<String> {
        let fs = storage::detect_fs_type(&self.pool_root);
        let can_reflink = if self.vms_dir.is_dir() && self.spool_dir.is_dir() {
            storage::pool_can_reflink(self)
        } else {
            fs.supports_reflink()
        };
        let mut w = fs_warnings(
            fs,
            can_reflink,
            storage::check_same_fs(&self.vms_dir, &self.spool_dir).ok(),
        );
        w.extend(self.settings_warnings());
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_cap_knobs() {
        let mut c = Config::default();
        assert_eq!(c.persistent_cap_pct_effective(), 40.0);
        assert!(c.persistent_allow_resume_over_cap);
        assert_eq!(c.shutdown_grace_s, 35);
        assert!(c.validate().is_ok());
        // Unset cap follows a small active budget down instead of refusing to start.
        c.active_budget_pct = 30.0;
        assert_eq!(c.persistent_cap_pct_effective(), 10.0);
        c.active_budget_pct = 13.0;
        assert_eq!(c.persistent_cap_pct_effective(), 0.0);
        assert!(c.validate().is_ok());
        let mut c = Config::default();
        c.apply_env(
            "SBX_PERSISTENT_CAP_PCT=0\nSBX_PERSISTENT_CAP_GIB=50\nSBX_PERSISTENT_ALLOW_RESUME_OVER_CAP=0\n",
        )
        .unwrap();
        assert_eq!(c.persistent_cap_pct_effective(), 0.0);
        assert_eq!(c.persistent_cap_gib, Some(50));
        assert!(!c.persistent_allow_resume_over_cap);
        assert!(c.validate().is_ok());
        c.set("SBX_PERSISTENT_CAP_PCT", "45").unwrap();
        assert!(c.validate().is_ok(), "65 - 20 = 45 is the edge");
        c.set("SBX_PERSISTENT_CAP_PCT", "45.5").unwrap();
        assert!(c.validate().is_err());
        c.set("SBX_PERSISTENT_CAP_PCT", "-1").unwrap();
        assert!(c.validate().is_err());
        c.set("SBX_PERSISTENT_CAP_PCT", "NaN").unwrap();
        assert!(c.validate().is_err());
        let mut c = Config {
            active_budget_pct: 15.0,
            snap_budget_pct: 5.0,
            ..Config::default()
        };
        c.set("SBX_PERSISTENT_CAP_PCT", "1").unwrap();
        assert!(c.validate().is_err(), "active < 20 with a positive explicit cap");
        let mut c = Config::default();
        for bad in ["4", "301"] {
            c.set("SBX_SHUTDOWN_GRACE_S", bad).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
        c.set("SBX_SHUTDOWN_GRACE_S", "5").unwrap();
        c.set("SBX_REQUIRE_BTRFS_SUBVOLS", "1").unwrap();
        assert!(c.require_btrfs_subvols);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn bind_validator() {
        for good in [
            "127.0.0.1:7420",
            "100.64.0.10:7420",
            "[::1]:7420",
            "100.127.255.254:1",
        ] {
            assert!(validate_bind(&good.parse().unwrap()).is_ok(), "{good}");
        }
        for bad in [
            "0.0.0.0:7420",
            "10.200.0.1:7420",
            "192.168.1.10:7420",
            "[::]:7420",
            "100.128.0.1:7420",
            "127.0.0.1:0",
            "10.64.0.1:7420",
        ] {
            assert!(validate_bind(&bad.parse().unwrap()).is_err(), "{bad}");
        }
    }

    #[test]
    fn env_file() {
        let mut c = Config::default();
        c.apply_env("# c\nSBX_BIND=\"100.64.0.10:7420\"\nMAX_VMS=4 # four\n\n")
            .unwrap();
        assert_eq!(c.bind.to_string(), "100.64.0.10:7420");
        assert_eq!(c.max_vms, 4);
        c.validate().unwrap();
        assert!(Config::default().apply_env("NOPE=1").is_err());
        assert!(Config::default().apply_env("SBX_BIND=0.0.0.0:7420").is_ok());
        let mut c = Config::default();
        c.set("SBX_BIND", "0.0.0.0:7420").unwrap();
        assert!(c.validate().is_err());
        let mut c = Config::default();
        c.set("SBX_IP_FIRST", "10.200.0.1").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn defaults_use_phase1_subvolumes() {
        let c = Config::default();
        assert_eq!(c.bases_dir.to_str(), Some("/srv/sandbox/@bases"));
        assert_eq!(c.vms_dir.to_str(), Some("/srv/sandbox/@vms"));
        assert_eq!(c.spool_dir.to_str(), Some("/srv/sandbox/@tmp"));
        assert_eq!(c.kernel_path.to_str(), Some("/srv/sandbox/@bases/kernel/vmlinux"));
        assert_eq!(c.run_dir.to_str(), Some("/run/home-sandboxd/vms"));
        assert_eq!(c.snapshots_dir.to_str(), Some("/srv/sandbox/@snapshots-cold"));
        assert_eq!(
            (
                c.snap_budget_pct,
                c.active_budget_pct,
                c.disk_floor_pct,
                c.snap_zstd_level
            ),
            (25.0, 65.0, 10.0, 15)
        );
        assert_eq!(
            (
                c.sync_max_bytes,
                c.max_concurrent_syncs,
                c.vcpu_budget,
                c.stopped_ttl_s
            ),
            (8 * GIB, 2, 32, 86_400)
        );
        assert_eq!(
            (
                c.oci_cache_reserve_gib,
                c.vmm_overhead_mib,
                c.balloon_free_page_reporting
            ),
            (200, 64, false)
        );
        assert_eq!(c.failed_ttl_s, 86_400, "failed rows keep the 24 h TTL");
        assert!(!c.debug_console);
        c.validate().unwrap();
    }

    #[test]
    fn snapshot_budgets_and_level() {
        let mut c = Config::default();
        c.apply_env("SBX_SNAP_ZSTD_LEVEL=25\nSBX_SNAP_BUDGET_PCT=0.5\nSBX_DISK_FLOOR_PCT=12\n")
            .unwrap();
        assert_eq!((c.snap_zstd_level, c.disk_floor_pct), (19, 12.0));
        c.validate().unwrap();
        c.set("SBX_SNAP_ZSTD_LEVEL", "0").unwrap();
        assert_eq!(c.snap_zstd_level, 1);
        for (k, v) in [
            ("SBX_SNAP_BUDGET_PCT", "0"),
            ("SBX_SNAP_BUDGET_PCT", "30"), // 30 + 65 + 10 > 100
            ("SBX_ACTIVE_BUDGET_PCT", "101"),
            ("SBX_SNAP_BUDGET_PCT", "NaN"),
            ("SBX_SNAPSHOTS_DIR", "relative/dir"),
            ("SBX_CLIENT_SEND_TIMEOUT_S", "0"),
        ] {
            let mut c = Config::default();
            c.set(k, v).unwrap();
            assert!(c.validate().is_err(), "{k}={v}");
        }
    }

    #[test]
    fn refuses_root_and_low_vm_uids() {
        for (k, v) in [
            ("SBX_VM_UID_BASE", "0"),
            ("SBX_VM_UID_BASE", "999"),
            ("SBX_VM_UID_BASE", "1000"), // its e2fsck uid would be 999
            ("SBX_FSCK_TIMEOUT_S", "0"),
            ("SBX_MAX_CONCURRENT_FSCK", "0"),
            ("SBX_MAX_CONCURRENT_FSCK", "65"),
            ("SBX_CGROUP_CPU_PERIOD_US", "999"),
            ("SBX_CGROUP_CPU_PERIOD_US", "1000001"),
            ("SBX_CGROUP_CPU_QUOTA_PCT", "1001"),
            ("SBX_CGROUP_CPU_OVERHEAD_PCT", "401"),
            ("SBX_CGROUP_MEM_OVERHEAD_MIB", "64"),
            ("SBX_CGROUP_MEM_OVERHEAD_MIB", "255"),
            ("SBX_CGROUP_MEM_OVERHEAD_MIB", "16385"),
            ("SBX_CGROUP_PIDS_MAX", "31"),
            ("SBX_BASE_BUILDER_IMAGE", "../x"),
            ("SBX_MAX_CONCURRENT_BASE_BUILDS", "0"),
            ("SBX_MAX_CONCURRENT_BASE_BUILDS", "5"),
            ("SBX_BASE_BUILD_TIMEOUT_S", "29"),
            ("SBX_BASE_BUILD_TIMEOUT_S", "3601"),
            ("SBX_BASE_BUILD_MAX_BYTES", "1048576"),
            ("SBX_BASE_BUILD_MAX_BYTES", "17179869185"),
            ("SBX_BASE_BUILD_MAX_UNPACKED_BYTES", "1048576"),
            ("SBX_BASE_BUILD_MAX_UNPACKED_BYTES", "68719476737"),
            ("SBX_VM_UID_BASE", "2147480000"),
            ("SBX_VM_USER", "root"),
            ("SBX_VCPU_BUDGET", "0"),
            ("SBX_SYNC_MAX_BYTES", "1"),
            ("SBX_STOPPED_TTL_S", "1"),
            ("SBX_FAILED_TTL_S", "59"),
        ] {
            let mut c = Config::default();
            c.set(k, v).unwrap();
            assert!(c.validate().is_err(), "{k}={v}");
        }
        let mut c = Config::default();
        c.apply_env("SBX_VM_UID_BASE=1001\nSBX_DEBUG_CONSOLE=1\nSBX_VCPU_BUDGET=64\nSBX_FSCK_TIMEOUT_S=60\nSBX_MAX_CONCURRENT_FSCK=2\n")
            .unwrap();
        c.validate().unwrap();
        // The e2fsck uid is disjoint from every VM uid (base + cid, cid >= 3) and never a system uid.
        assert_eq!(c.fsck_uid(), 1000);
        assert!(c.fsck_uid() < c.vm_uid_base + c.cid_first);
        assert_eq!(c.fsck_timeout_s, 60);
        assert_eq!(Config::default().fsck_timeout_s, 300);
        assert_eq!(
            (c.max_concurrent_fsck, Config::default().max_concurrent_fsck),
            (2, 4)
        );
        assert!(c.debug_console);
        assert!(Config::default().apply_env("SBX_DEBUG_CONSOLE=maybe").is_err());
    }

    #[test]
    fn phase5_thread_tier_settings() {
        assert_eq!((VCPU.2, MEM_MIB.2, DISK_GIB.2), (2, 2048, 16));
        assert_eq!(
            (VCPU.0, VCPU.1, MEM_MIB.0, MEM_MIB.1, DISK_GIB.0, DISK_GIB.1),
            (1, 16, 512, 32768, 4, 256)
        );
        // A daemon.env for the 60-VM thread tier validates as one file.
        let mut c = Config::default();
        c.apply_env(
            "MAX_VMS=60\nSBX_VCPU_BUDGET=120\nMAX_ALLOCATABLE_RAM_MIB=122880\nHOST_RESERVE_MIB=12288\n\
             SBX_OCI_CACHE_RESERVE_GIB=50\nSBX_STOPPED_TTL_S=1209600\nSBX_VMM_OVERHEAD_MIB=64\n\
             SBX_BALLOON_FREE_PAGE_REPORTING=1\nSBX_BALLOON_RECLAIM=1\n\
             SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=24576\n",
        )
        .unwrap();
        c.validate().unwrap();
        assert!(c.balloon_reclaim_enabled);
        assert_eq!(
            (c.max_vms, c.vcpu_budget, c.ram_budget_mib, c.host_reserve_mib),
            (60, 120, 122_880, 12_288)
        );
        assert_eq!(
            (c.oci_cache_reserve_gib, c.stopped_ttl_s, c.vmm_overhead_mib),
            (50, 1_209_600, 64)
        );
        assert!(c.balloon_free_page_reporting);
        assert_eq!(
            (
                c.resume_reserve_vms,
                c.resume_reserve_vcpu,
                c.resume_reserve_ram_mib
            ),
            (12, 24, 24_576)
        );
        c.set("SBX_BALLOON_FREE_PAGE_REPORTING", "0").unwrap();
        assert!(!c.balloon_free_page_reporting);
        assert!(Config::default()
            .apply_env("SBX_BALLOON_FREE_PAGE_REPORTING=on")
            .is_err());
        let mut c = Config::default();
        c.set("SBX_VMM_OVERHEAD_MIB", "4097").unwrap();
        assert!(c.validate().unwrap_err().contains("SBX_VMM_OVERHEAD_MIB"));
        c.set("SBX_VMM_OVERHEAD_MIB", "0").unwrap();
        c.validate().unwrap();
    }

    #[test]
    fn phase5e_resume_reserve_settings() {
        let c = Config::default();
        assert_eq!(
            (
                c.resume_reserve_vms,
                c.resume_reserve_vcpu,
                c.resume_reserve_ram_mib
            ),
            (0, 0, 0),
            "no reserve unless daemon.env sets one"
        );
        assert_eq!(
            (c.resume_max_vms(), c.resume_max_vcpu(), c.resume_ram_budget_mib()),
            (Some(16), Some(32), Some(81_920))
        );
        let tier = "MAX_VMS=60\nSBX_VCPU_BUDGET=120\nMAX_ALLOCATABLE_RAM_MIB=122880\n";
        let mut c = Config::default();
        c.apply_env(&format!(
            "{tier}SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=24576\n"
        ))
        .unwrap();
        c.validate().unwrap();
        assert_eq!(
            (c.resume_max_vms(), c.resume_max_vcpu(), c.resume_ram_budget_mib()),
            (Some(72), Some(144), Some(147_456))
        );
        let bad = |extra: &str| {
            let mut c = Config::default();
            c.apply_env(&format!("{tier}{extra}")).unwrap();
            c.validate().unwrap_err()
        };
        // Partial: all three or none.
        for extra in [
            "SBX_RESUME_RESERVE_VMS=12\n",
            "SBX_RESUME_RESERVE_VCPU=24\n",
            "SBX_RESUME_RESERVE_RAM_MIB=24576\n",
            "SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=24\n",
            "SBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=24576\n",
            "SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=0\n",
        ] {
            assert!(bad(extra).contains("all be 0 or all be > 0"), "{extra}");
        }
        // Inconsistent: fewer vCPUs than VMs, or less RAM than 512 MiB per VM.
        let e =
            bad("SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=11\nSBX_RESUME_RESERVE_RAM_MIB=24576\n");
        assert!(e.contains("SBX_RESUME_RESERVE_VCPU (11)"), "{e}");
        let e =
            bad("SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=12\nSBX_RESUME_RESERVE_RAM_MIB=6143\n");
        assert!(e.contains("(6144)"), "{e}");
        let mut c = Config::default();
        c.apply_env(&format!(
            "{tier}SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=12\nSBX_RESUME_RESERVE_RAM_MIB=6144\n"
        ))
        .unwrap();
        c.validate().unwrap();
        // Overflowing.
        let e = bad("SBX_RESUME_RESERVE_VMS=4294967295\nSBX_RESUME_RESERVE_VCPU=4294967295\nSBX_RESUME_RESERVE_RAM_MIB=18446744073709551615\n");
        assert!(e.contains("overflow"), "{e}");
        let e = bad(
            "SBX_RESUME_RESERVE_VMS=1\nSBX_RESUME_RESERVE_VCPU=4294967295\nSBX_RESUME_RESERVE_RAM_MIB=512\n",
        );
        assert!(e.contains("overflow"), "{e}");
        let e = bad("SBX_RESUME_RESERVE_VMS=1\nSBX_RESUME_RESERVE_VCPU=1\nSBX_RESUME_RESERVE_RAM_MIB=18446744073709551615\n");
        assert!(e.contains("overflow"), "{e}");
        let e = bad(
            "SBX_RESUME_RESERVE_VMS=965\nSBX_RESUME_RESERVE_VCPU=965\nSBX_RESUME_RESERVE_RAM_MIB=494080\n",
        );
        assert!(e.contains("<= 1024"), "{e}");
        // Pool capacity: the IPv4 and CID pools must lease MAX_VMS + the reserve at once.
        let reserve =
            "SBX_RESUME_RESERVE_VMS=12\nSBX_RESUME_RESERVE_VCPU=24\nSBX_RESUME_RESERVE_RAM_MIB=24576\n";
        let e = bad(&format!(
            "{reserve}SBX_IP_FIRST=10.200.0.10\nSBX_IP_LAST=10.200.0.80\n"
        ));
        assert!(e.contains("71 addresses") && e.contains("(72)"), "{e}");
        let mut c = Config::default();
        c.apply_env(&format!(
            "{tier}{reserve}SBX_IP_FIRST=10.200.0.10\nSBX_IP_LAST=10.200.0.81\n"
        ))
        .unwrap();
        c.validate().unwrap();
        let mut c = Config::default();
        c.apply_env(&format!("{tier}{reserve}")).unwrap();
        c.cid_last = c.cid_first + 70;
        let e = c.validate().unwrap_err();
        assert!(e.contains("71 CIDs"), "{e}");
        c.cid_last += 1;
        c.validate().unwrap();
        // Without a reserve the pools must still hold MAX_VMS.
        let mut c = Config::default();
        c.apply_env("MAX_VMS=60\nSBX_IP_FIRST=10.200.0.10\nSBX_IP_LAST=10.200.0.68\n")
            .unwrap();
        assert!(c.validate().unwrap_err().contains("(60)"));
        assert!(Config::default().apply_env("SBX_RESUME_RESERVE_VMS=-1").is_err());
    }

    #[test]
    fn phase5f_balloon_reclaim_settings() {
        // Built-in defaults: off, conservative, valid.
        let d = Config::default();
        assert!(!d.balloon_reclaim_enabled);
        assert_eq!(
            (
                d.balloon_reclaim_low_mib,
                d.balloon_reclaim_high_mib,
                d.balloon_reclaim_headroom_mib,
                d.balloon_reclaim_min_cache_mib,
                d.balloon_reclaim_min_reclaim_mib
            ),
            (24_576, 32_768, 384, 256, 192)
        );
        assert_eq!(
            (
                d.balloon_reclaim_interval_s,
                d.balloon_reclaim_cooldown_s,
                d.balloon_reclaim_min_age_s,
                d.balloon_reclaim_hold_ms,
                d.balloon_reclaim_max_per_tick
            ),
            (10, 120, 60, 5_500, 8)
        );
        d.validate().unwrap();
        let mut on = Config::default();
        on.apply_env(
            "SBX_BALLOON_RECLAIM=1\nSBX_BALLOON_RECLAIM_LOW_MIB=20000\nSBX_BALLOON_RECLAIM_HIGH_MIB=30000\n\
             SBX_BALLOON_RECLAIM_HEADROOM_MIB=512\nSBX_BALLOON_RECLAIM_MIN_CACHE_MIB=300\n\
             SBX_BALLOON_RECLAIM_MIN_RECLAIM_MIB=200\nSBX_BALLOON_RECLAIM_INTERVAL_S=5\n\
             SBX_BALLOON_RECLAIM_COOLDOWN_S=90\nSBX_BALLOON_RECLAIM_MIN_AGE_S=30\nSBX_BALLOON_RECLAIM_HOLD_MS=4000\n\
             SBX_BALLOON_RECLAIM_MAX_PER_TICK=6\n",
        )
        .unwrap();
        on.validate().unwrap();
        assert!(on.balloon_reclaim_enabled);
        assert_eq!(
            (
                on.balloon_reclaim_low_mib,
                on.balloon_reclaim_high_mib,
                on.balloon_reclaim_headroom_mib
            ),
            (20_000, 30_000, 512)
        );
        assert_eq!(
            (
                on.balloon_reclaim_min_cache_mib,
                on.balloon_reclaim_min_reclaim_mib,
                on.balloon_reclaim_interval_s
            ),
            (300, 200, 5)
        );
        assert_eq!(
            (
                on.balloon_reclaim_cooldown_s,
                on.balloon_reclaim_min_age_s,
                on.balloon_reclaim_hold_ms,
                on.balloon_reclaim_max_per_tick
            ),
            (90, 30, 4_000, 6)
        );
        assert!(Config::default().apply_env("SBX_BALLOON_RECLAIM=on").is_err());
        let bad = |k: &str, v: &str, enabled: bool| {
            let mut c = Config {
                balloon_reclaim_enabled: enabled,
                ..Config::default()
            };
            c.set(k, v).unwrap();
            c.validate().unwrap_err()
        };
        // Must engage above the admission floor (12288), and the stop target can never be below the start.
        assert!(bad("SBX_BALLOON_RECLAIM_LOW_MIB", "12288", true).contains("HOST_RESERVE_MIB"));
        assert!(bad("SBX_BALLOON_RECLAIM_LOW_MIB", "8000", true).contains("HOST_RESERVE_MIB"));
        assert!(bad("HOST_RESERVE_MIB", "24576", true).contains("HOST_RESERVE_MIB"));
        assert!(bad("SBX_BALLOON_RECLAIM_HIGH_MIB", "24575", true).contains("HIGH_MIB"));
        // Disabled: the thresholds are not compared (an operator's large reserve stays valid without reclaim).
        let mut off = Config::default();
        off.set("HOST_RESERVE_MIB", "30000").unwrap();
        off.validate().unwrap();
        // Bounds hold whether or not it is enabled.
        for enabled in [false, true] {
            assert!(bad("SBX_BALLOON_RECLAIM_HEADROOM_MIB", "127", enabled).contains("HEADROOM"));
            assert!(bad("SBX_BALLOON_RECLAIM_INTERVAL_S", "0", enabled).contains("INTERVAL"));
            assert!(bad("SBX_BALLOON_RECLAIM_INTERVAL_S", "3601", enabled).contains("INTERVAL"));
            assert!(bad("SBX_BALLOON_RECLAIM_HOLD_MS", "249", enabled).contains("HOLD_MS"));
            assert!(bad("SBX_BALLOON_RECLAIM_HOLD_MS", "30001", enabled).contains("HOLD_MS"));
            assert!(bad("SBX_BALLOON_RECLAIM_MAX_PER_TICK", "0", enabled).contains("MAX_PER_TICK"));
            assert!(bad("SBX_BALLOON_RECLAIM_MAX_PER_TICK", "65", enabled).contains("MAX_PER_TICK"));
            assert!(bad("SBX_BALLOON_RECLAIM_COOLDOWN_S", "86401", enabled).contains("COOLDOWN_S"));
            assert!(bad("SBX_BALLOON_RECLAIM_MIN_AGE_S", "86401", enabled).contains("MIN_AGE_S"));
            assert!(
                bad("SBX_BALLOON_RECLAIM_COOLDOWN_S", &u64::MAX.to_string(), enabled).contains("COOLDOWN_S")
            );
        }
        let mut edge = Config::default();
        edge.apply_env(
            "SBX_BALLOON_RECLAIM=1\nSBX_BALLOON_RECLAIM_LOW_MIB=12289\nSBX_BALLOON_RECLAIM_HIGH_MIB=12289\n\
             SBX_BALLOON_RECLAIM_HEADROOM_MIB=128\nSBX_BALLOON_RECLAIM_HOLD_MS=250\nSBX_BALLOON_RECLAIM_MAX_PER_TICK=64\n",
        )
        .unwrap();
        edge.validate().unwrap();
    }

    #[test]
    fn endpoint_and_pause_settings() {
        let c = Config::default();
        assert_eq!(c.endpoint_host, None, "no endpoint listener unless configured");
        assert_eq!(c.endpoint_bind.to_string(), "127.0.0.1:7443");
        assert_eq!(
            (c.endpoint_public_port_start, c.endpoint_public_port_end),
            (18443, 18499)
        );
        assert_eq!(c.pause_file.to_str(), Some("/var/lib/home-sandbox/paused"));
        assert_eq!(
            c.endpoint_cert.to_str(),
            Some("/var/lib/home-sandbox/tls/cert.pem")
        );
        let mut c = Config::default();
        c.apply_env(
            "SBX_ENDPOINT_HOST=Sandbox.Example.Test\nSBX_ENDPOINT_BIND=127.0.0.1:7443\n\
             SBX_ENDPOINT_PUBLIC_PORT_START=18443\nSBX_ENDPOINT_PUBLIC_PORT_END=18450\nSBX_PAUSE_FILE=/tmp/p\n",
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.endpoint_host.as_deref(), Some("sandbox.example.test"));
        for (k, v) in [
            ("SBX_ENDPOINT_BIND", "0.0.0.0:7443"),
            ("SBX_ENDPOINT_BIND", "10.200.0.1:7443"),
            ("SBX_ENDPOINT_BIND", "[::1]:7443"),
            ("SBX_ENDPOINT_BIND", "127.0.0.1:7420"),
            ("SBX_ENDPOINT_BIND", "127.0.0.1:18445"),
            ("SBX_ENDPOINT_HOST", "a/b"),
            ("SBX_ENDPOINT_HOST", "host:443"),
            ("SBX_ENDPOINT_HOST", "-x.ts.net"),
            ("SBX_ENDPOINT_PUBLIC_PORT_START", "0"),
            ("SBX_ENDPOINT_PUBLIC_PORT_END", "18000"),
            ("SBX_ENDPOINT_CERT", "relative.pem"),
            ("SBX_PAUSE_FILE", "paused"),
        ] {
            let mut c = Config::default();
            c.apply_env(
                "SBX_ENDPOINT_HOST=h.ts.net\nSBX_ENDPOINT_BIND=127.0.0.1:7443\nSBX_BIND=127.0.0.1:7420\n",
            )
            .unwrap();
            c.set(k, v).unwrap();
            assert!(c.validate().is_err(), "{k}={v}");
        }
        // Without SBX_ENDPOINT_HOST the endpoint settings are not used, so a Phase 3 env file keeps validating.
        let mut c = Config::default();
        c.set("SBX_ENDPOINT_BIND", "0.0.0.0:1").unwrap();
        c.validate().unwrap();
    }

    #[test]
    fn run_dir_never_under_phase1_egress_dir() {
        for bad in [
            "/run/home-sandbox",
            "/run/home-sandbox/",
            "/run/home-sandbox/vms",
            "/run//home-sandbox/./vms",
            "/var/run/home-sandbox/vms",
            "/run/home-sandboxd/../home-sandbox/vms",
            "run/home-sandboxd/vms",
            "",
            "/",
            "/run",
            "/run/",
            "/var/run",
            "/run/home-sandboxd",
            "/run/home-sandboxd/",
            "/run//home-sandboxd/.",
            "/var/run/home-sandboxd",
        ] {
            let mut c = Config::default();
            c.set("SBX_RUN_DIR", bad).unwrap();
            let e = c.validate().unwrap_err();
            assert!(e.contains("SBX_RUN_DIR"), "{bad:?}: {e}");
        }
        let mut c = Config::default();
        c.set("SBX_RUN_DIR", "/run/home-sandbox/vms").unwrap();
        assert!(c.validate().unwrap_err().contains("0700"));
        for root in ["/", "/run", "/run/home-sandboxd", "/run/home-sandboxd/"] {
            let e = validate_run_dir(Path::new(root)).unwrap_err();
            assert!(e.contains("system or run root"), "{root:?}: {e}");
        }
        for good in [
            "/run/home-sandboxd/vms",
            "/run/home-sandboxd/vms/",
            "/run/home-sandbox-vms",
            "/tmp/x/run",
        ] {
            let mut c = Config::default();
            c.set("SBX_RUN_DIR", good).unwrap();
            c.validate().unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        Config::default().validate().unwrap();
    }

    #[test]
    fn phase5g_tier2_evict_settings() {
        let d = Config::default();
        assert_eq!((d.tier2_evict_high_pct, d.tier2_evict_low_pct), (90.0, 85.0));
        assert!(d.tier2_evict_enabled());
        d.validate().unwrap();
        let with = |high: f64, low: f64| Config {
            tier2_evict_high_pct: high,
            tier2_evict_low_pct: low,
            ..Config::default()
        };
        for (high, low) in [(0.0, 0.0), (90.0, 85.0), (100.0, 1.0), (50.5, 50.4)] {
            with(high, low)
                .validate()
                .unwrap_or_else(|e| panic!("({high}, {low}): {e}"));
        }
        assert!(!with(0.0, 0.0).tier2_evict_enabled());
        for (high, low) in [
            (90.0, 0.0),
            (85.0, 90.0),
            (85.0, 85.0),
            (105.0, 80.0),
            (-1.0, 50.0),
            (50.0, -1.0),
            (0.0, 50.0),
            (f64::NAN, 50.0),
            (90.0, f64::NAN),
            (f64::INFINITY, 50.0),
        ] {
            let e = with(high, low).validate().unwrap_err();
            assert!(e.contains("SBX_TIER2_EVICT"), "({high}, {low}): {e}");
        }
        let mut c = Config::default();
        c.apply_env("SBX_TIER2_EVICT_HIGH_PCT=95\nSBX_TIER2_EVICT_LOW_PCT=80.5\n")
            .unwrap();
        assert_eq!((c.tier2_evict_high_pct, c.tier2_evict_low_pct), (95.0, 80.5));
        c.validate().unwrap();
        c.apply_env("SBX_TIER2_EVICT_HIGH_PCT=0\nSBX_TIER2_EVICT_LOW_PCT=0\n")
            .unwrap();
        c.validate().unwrap();
        assert!(!c.tier2_evict_enabled());
        // The thread tier's 85 % active / 5 % snapshots / 10 % floor is exactly the whole pool.
        let mut t = Config::default();
        t.apply_env("SBX_SNAP_BUDGET_PCT=5\nSBX_ACTIVE_BUDGET_PCT=85\nDISK_FLOOR_PCT=10\n")
            .unwrap();
        t.validate().unwrap();
    }

    /// A config over the temp pool `p` as `daemon.env` gives it: `SBX_POOL_ROOT` (+ `extra` lines).
    fn pool_cfg(p: &Path, extra: &str) -> Config {
        let mut c = Config::default();
        c.apply_env(&format!("SBX_POOL_ROOT={}\n{extra}", p.display()))
            .unwrap();
        c
    }

    #[test]
    fn pool_layout_follows_the_pool_unless_set_explicitly() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let never_btrfs = |_: &Path| FsType::Ext4;
        // A fresh ext4/XFS pool: plain directories, kernel under the bases dir.
        let mut c = pool_cfg(p, "");
        assert_eq!(c.resolve_pool_layout_with(never_btrfs), PoolLayout::Plain);
        assert_eq!(c.bases_dir, p.join("bases"));
        assert_eq!(c.vms_dir, p.join("vms"));
        assert_eq!(c.snapshots_dir, p.join("snapshots-cold"));
        assert_eq!(c.spool_dir, p.join("tmp"));
        assert_eq!(c.kernel_path, p.join("bases/kernel/vmlinux"));
        // SBX_REQUIRE_BTRFS_SUBVOLS on a Btrfs pool picks the subvolumes even before `@bases` exists.
        let mut c = pool_cfg(p, "SBX_REQUIRE_BTRFS_SUBVOLS=1\n");
        assert_eq!(
            c.resolve_pool_layout_with(|_| FsType::Btrfs),
            PoolLayout::Subvolumes
        );
        assert_eq!(c.vms_dir, p.join("@vms"));
        let mut c = pool_cfg(p, "SBX_REQUIRE_BTRFS_SUBVOLS=1\n");
        assert_eq!(c.resolve_pool_layout_with(never_btrfs), PoolLayout::Plain);
        // An existing `@bases`: exactly the built-in `/srv/sandbox/@*` defaults, rooted at the pool.
        std::fs::create_dir(p.join("@bases")).unwrap();
        let mut c = pool_cfg(p, "");
        assert_eq!(c.resolve_pool_layout_with(never_btrfs), PoolLayout::Subvolumes);
        let def = Config::default();
        let rebase = |q: &Path| p.join(q.strip_prefix(&def.pool_root).unwrap());
        assert_eq!(c.bases_dir, rebase(&def.bases_dir));
        assert_eq!(c.vms_dir, rebase(&def.vms_dir));
        assert_eq!(c.snapshots_dir, rebase(&def.snapshots_dir));
        assert_eq!(c.spool_dir, rebase(&def.spool_dir));
        assert_eq!(c.kernel_path, rebase(&def.kernel_path));
        // Explicit paths are honored verbatim, whatever the layout; an explicit bases dir never moves the kernel.
        let mut c = pool_cfg(
            p,
            "SBX_BASES_DIR=/data/b\nSBX_VMS_DIR=/data/v\nSBX_SNAPSHOTS_DIR=/data/s\nSBX_SPOOL_DIR=/data/t\n",
        );
        c.resolve_pool_layout_with(never_btrfs);
        assert_eq!(
            (&c.bases_dir, &c.vms_dir, &c.snapshots_dir, &c.spool_dir),
            (
                &PathBuf::from("/data/b"),
                &PathBuf::from("/data/v"),
                &PathBuf::from("/data/s"),
                &PathBuf::from("/data/t")
            )
        );
        assert_eq!(c.kernel_path, def.kernel_path);
        let mut c = pool_cfg(p, "SBX_KERNEL=/boot/vmlinux\nSBX_VMS_DIR=/data/v\n");
        c.resolve_pool_layout_with(never_btrfs);
        assert_eq!(c.kernel_path, PathBuf::from("/boot/vmlinux"));
        assert_eq!(c.vms_dir, PathBuf::from("/data/v"));
        assert_eq!(c.bases_dir, p.join("@bases"));
        assert_eq!(
            c.explicit_paths,
            ExplicitPaths {
                vms: true,
                kernel: true,
                ..ExplicitPaths::default()
            }
        );
        // The built-in defaults are untouched until the layout is resolved.
        assert_eq!(Config::default().vms_dir, PathBuf::from("/srv/sandbox/@vms"));
    }

    #[test]
    fn require_btrfs_subvols_is_enforced() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        for n in ["@bases", "@vms", "@snapshots-cold", "@tmp"] {
            std::fs::create_dir(p.join(n)).unwrap();
        }
        let mut c = pool_cfg(p, "");
        c.resolve_pool_layout();
        assert!(c.enforce_btrfs_subvols().is_ok(), "off: never checked");
        let mut c = pool_cfg(p, "SBX_REQUIRE_BTRFS_SUBVOLS=1\n");
        c.resolve_pool_layout();
        // Plain directories in a temp dir are never subvolume roots, whatever the filesystem.
        let e = c.enforce_btrfs_subvols().unwrap_err();
        assert!(e.contains("SBX_REQUIRE_BTRFS_SUBVOLS=1"), "{e}");
        let e = c
            .enforce_btrfs_subvols_with(|_| FsType::Ext4, |_| Ok(256))
            .unwrap_err();
        assert!(e.contains("is ext4, not Btrfs"), "{e}");
        assert!(c
            .enforce_btrfs_subvols_with(|_| FsType::Btrfs, |_| Ok(256))
            .is_ok());
        let vms = c.vms_dir.clone();
        let e = c
            .enforce_btrfs_subvols_with(|_| FsType::Btrfs, |q| Ok(if q == vms { 4242 } else { 256 }))
            .unwrap_err();
        assert!(
            e.contains("SBX_VMS_DIR") && e.contains("not a Btrfs subvolume root"),
            "{e}"
        );
        let spool = c.spool_dir.clone();
        let e = c
            .enforce_btrfs_subvols_with(
                |q| if q == spool { FsType::Xfs } else { FsType::Btrfs },
                |_| Ok(256),
            )
            .unwrap_err();
        assert!(e.contains("SBX_SPOOL_DIR") && e.contains("xfs"), "{e}");
        let e = c
            .enforce_btrfs_subvols_with(
                |_| FsType::Btrfs,
                |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
            )
            .unwrap_err();
        assert!(e.contains("SBX_BASES_DIR"), "{e}");
    }

    #[test]
    fn non_reflink_pools_warn() {
        assert!(
            fs_warnings(FsType::Btrfs, true, Some(false)).is_empty(),
            "subvolumes differ in st_dev"
        );
        assert!(fs_warnings(FsType::Xfs, true, Some(true)).is_empty());
        let w = fs_warnings(FsType::Ext4, false, Some(true));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("ext4") && w[0].contains("FICLONE") && w[0].contains("512 MiB"),
            "{w:?}"
        );
        let w = fs_warnings(FsType::Ext4, false, Some(false));
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[1].contains("different filesystems"), "{w:?}");
        assert_eq!(fs_warnings(FsType::Other, false, None).len(), 1);
        // The live probe over a temp pool: on a filesystem that cannot reflink, the warning is there.
        let d = tempfile::tempdir().unwrap();
        let mut c = pool_cfg(d.path(), "");
        c.resolve_pool_layout();
        std::fs::create_dir_all(&c.vms_dir).unwrap();
        std::fs::create_dir_all(&c.spool_dir).unwrap();
        let w = c.probe_fs_warnings();
        if !storage::pool_can_reflink(&c) {
            assert!(w.iter().any(|m| m.contains("FICLONE")), "{w:?}");
        } else {
            assert!(w.is_empty(), "{w:?}");
        }
    }

    /// P2-11: `SBX_DEFAULT_*` replace the built-in create sizes inside the per-request bounds; unset keeps 2 / 2048 /
    /// 16, out-of-range values are refused at load, and an explicit request size still wins.
    #[test]
    fn create_default_sizes_are_validated_and_applied() {
        use crate::admission::{resources, resources_for};
        let c = Config::default();
        assert_eq!(
            (c.default_vcpu, c.default_mem_mib, c.default_disk_gib),
            (2, 2048, 16)
        );
        let r = resources_for(&c, None, None, None).unwrap();
        assert_eq!(
            (r.vcpu, r.mem_mib, r.disk_gib, r.disk_bytes),
            (2, 2048, 16, 16 * GIB)
        );
        assert_eq!(r, resources(None, None, None).unwrap(), "unset: today's defaults");
        let mut c = Config::default();
        c.apply_env("SBX_DEFAULT_VCPU=4\nSBX_DEFAULT_MEM_MIB=4096\nSBX_DEFAULT_DISK_GIB=20\n")
            .unwrap();
        c.validate().unwrap();
        let r = resources_for(&c, None, None, None).unwrap();
        assert_eq!((r.vcpu, r.mem_mib, r.disk_gib), (4, 4096, 20));
        let r = resources_for(&c, Some(1), Some(512), Some(4)).unwrap();
        assert_eq!((r.vcpu, r.mem_mib, r.disk_gib), (1, 512, 4), "the request wins");
        assert!(
            resources_for(&c, Some(17), None, None).is_err(),
            "bounds unchanged"
        );
        for (k, v) in [
            ("SBX_DEFAULT_VCPU", "0"),
            ("SBX_DEFAULT_VCPU", "17"),
            ("SBX_DEFAULT_MEM_MIB", "511"),
            ("SBX_DEFAULT_MEM_MIB", "32769"),
            ("SBX_DEFAULT_DISK_GIB", "3"),
            ("SBX_DEFAULT_DISK_GIB", "257"),
        ] {
            let mut c = Config::default();
            c.set(k, v).unwrap();
            let e = c.validate().unwrap_err();
            assert!(e.contains(k), "{k}={v}: {e}");
        }
        for (k, v) in [
            ("SBX_DEFAULT_VCPU", "1"),
            ("SBX_DEFAULT_VCPU", "16"),
            ("SBX_DEFAULT_MEM_MIB", "512"),
            ("SBX_DEFAULT_MEM_MIB", "32768"),
            ("SBX_DEFAULT_DISK_GIB", "4"),
            ("SBX_DEFAULT_DISK_GIB", "256"),
        ] {
            let mut c = Config::default();
            c.set(k, v).unwrap();
            c.validate().unwrap_or_else(|e| panic!("{k}={v}: {e}"));
        }
        assert!(Config::default().set("SBX_DEFAULT_VCPU", "two").is_err());
    }

    /// P1-3: `SBX_ISOLATE_SCRUB_EXTRA` / `SBX_ISOLATE_PRESERVE` are comma-separated, empty by default, and held to the
    /// request lists' rules at load (naming the env key, not the request field).
    #[test]
    fn isolate_default_lists_parse_and_validate() {
        let c = Config::default();
        assert!(c.isolate_scrub_extra.is_empty() && c.isolate_preserve.is_empty());
        let mut c = Config::default();
        c.apply_env("SBX_ISOLATE_SCRUB_EXTRA=\" .tool , .config/app,\"\nSBX_ISOLATE_PRESERVE=.tool/bin\n")
            .unwrap();
        assert_eq!(c.isolate_scrub_extra, [".tool", ".config/app"]);
        assert_eq!(c.isolate_preserve, [".tool/bin"]);
        c.validate().unwrap();
        c.apply_env("SBX_ISOLATE_SCRUB_EXTRA=\nSBX_ISOLATE_PRESERVE=\n")
            .unwrap();
        assert!(c.isolate_scrub_extra.is_empty() && c.isolate_preserve.is_empty());
        c.validate().unwrap();
        let many: Vec<String> = (0..33).map(|i| format!(".d{i}")).collect();
        let many = many.join(",");
        for (extra, preserve, want) in [
            ("/etc", "", "SBX_ISOLATE_SCRUB_EXTRA[0]"),
            (".tool,../x", "", "SBX_ISOLATE_SCRUB_EXTRA[1]"),
            ("./x", "", "SBX_ISOLATE_SCRUB_EXTRA[0]"),
            (".to ol", "", "SBX_ISOLATE_SCRUB_EXTRA[0]"),
            ("$(id)", "", "SBX_ISOLATE_SCRUB_EXTRA[0]"),
            (many.as_str(), "", "SBX_ISOLATE_SCRUB_EXTRA holds 33"),
            (
                "",
                ".tool/bin",
                "SBX_ISOLATE_PRESERVE[0] must lie strictly inside one of SBX_ISOLATE_SCRUB_EXTRA",
            ),
            (".tool", ".other/bin", "SBX_ISOLATE_PRESERVE[0]"),
            (".tool", ".tool", "SBX_ISOLATE_PRESERVE[0]"),
            (".tool", ".tool/../x", "SBX_ISOLATE_PRESERVE[0]"),
        ] {
            let mut c = Config::default();
            c.set("SBX_ISOLATE_SCRUB_EXTRA", extra).unwrap();
            c.set("SBX_ISOLATE_PRESERVE", preserve).unwrap();
            let e = c.validate().unwrap_err();
            assert!(e.contains(want), "{extra:?} / {preserve:?}: {e}");
            assert!(
                !e.contains("isolate_scrub_extra") && !e.contains("isolate_preserve"),
                "{e}"
            );
        }
    }

    /// M3 / M4: the settings warnings, the persistent ceiling's source, and empty values of the persistent keys.
    #[test]
    fn settings_warnings_and_persistent_cap_source() {
        let c = Config::default();
        assert!(c.settings_warnings().is_empty(), "{:?}", c.settings_warnings());
        // M3: a grace close to the unit's TimeoutStopSec=45.
        let mut c = Config::default();
        c.set("SBX_SHUTDOWN_GRACE_S", "39").unwrap();
        assert!(c.settings_warnings().is_empty());
        for g in ["40", "300"] {
            c.set("SBX_SHUTDOWN_GRACE_S", g).unwrap();
            c.validate().unwrap();
            let w = c.settings_warnings();
            assert_eq!(w.len(), 1, "{w:?}");
            assert!(
                w[0].contains(&format!("SBX_SHUTDOWN_GRACE_S={g}")) && w[0].contains("TimeoutStopSec"),
                "{w:?}"
            );
        }
        // M4: an unset cap that derives to 0 warns and says why; an explicit 0 is a deliberate choice and does not.
        let mut c = Config {
            active_budget_pct: 20.0,
            ..Config::default()
        };
        c.validate().unwrap();
        assert_eq!(c.persistent_cap_pct_effective(), 0.0);
        let w = c.settings_warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("persistent sandboxes are disabled")
                && w[0].contains("unset, derived")
                && w[0].contains("SBX_ACTIVE_BUDGET_PCT 20"),
            "{w:?}"
        );
        c.active_budget_pct = 21.0;
        assert!(c.settings_warnings().is_empty(), "derived 1%");
        c.active_budget_pct = 20.0;
        c.set("SBX_PERSISTENT_CAP_PCT", "0").unwrap();
        assert!(c.settings_warnings().is_empty());
        assert_eq!(c.persistent_cap_source(), "SBX_PERSISTENT_CAP_PCT=0 (explicit)");
        // An empty SBX_PERSISTENT_CAP_PCT is unset again (the derived default), like SBX_PERSISTENT_CAP_GIB.
        c.set("SBX_PERSISTENT_CAP_PCT", "").unwrap();
        assert_eq!(c.persistent_cap_pct, None);
        let src = Config {
            persistent_cap_gib: Some(50),
            ..Config::default()
        }
        .persistent_cap_source();
        assert_eq!(
            src,
            "SBX_PERSISTENT_CAP_PCT unset, derived as min(40, SBX_ACTIVE_BUDGET_PCT 65 - 20) = 40%, capped at \
             SBX_PERSISTENT_CAP_GIB=50"
        );
        // An empty SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP keeps the default (on); explicit values still apply.
        let mut c = Config::default();
        c.apply_env("SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP=\"\"\n")
            .unwrap();
        assert!(c.persistent_allow_resume_over_cap);
        c.set("SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP", "0").unwrap();
        assert!(!c.persistent_allow_resume_over_cap);
        c.set("SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP", "").unwrap();
        assert!(c.persistent_allow_resume_over_cap);
        assert!(c.set("SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP", "maybe").is_err());
        // Other boolean keys keep their historic meaning of empty (off).
        c.set("SBX_DEBUG_CONSOLE", "").unwrap();
        assert!(!c.debug_console);
    }

    /// M3 / M4 reach the operator: `probe_fs_warnings` (what both `--check-config` and startup print) carries them.
    #[test]
    fn probe_fs_warnings_include_the_settings_warnings() {
        let d = tempfile::tempdir().unwrap();
        let mut c = pool_cfg(d.path(), "SBX_SHUTDOWN_GRACE_S=45\n");
        c.resolve_pool_layout();
        let w = c.probe_fs_warnings();
        assert!(w.iter().any(|m| m.contains("TimeoutStopSec")), "{w:?}");
    }

    #[test]
    fn vmm_confinement_settings() {
        let d = Config::default();
        assert_eq!(
            (d.vmm_landlock, d.vmm_cgroup),
            (ConfineMode::Enforce, ConfineMode::BestEffort)
        );
        let mut c = Config::default();
        c.apply_env(
            "SBX_VMM_LANDLOCK=best-effort\nSBX_VMM_CGROUP=enforce\nSBX_CGROUP_CPU_QUOTA_PCT=0\n\
             SBX_CGROUP_CPU_PERIOD_US=50000\nSBX_CGROUP_CPU_OVERHEAD_PCT=0\nSBX_CGROUP_MEM_OVERHEAD_MIB=512\nSBX_CGROUP_PIDS_MAX=64\n\
             SBX_CGROUP_IO_MAX=\"rbps=524288000 wiops=50000\"\n",
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(
            (c.vmm_landlock, c.vmm_cgroup),
            (ConfineMode::BestEffort, ConfineMode::Enforce)
        );
        assert_eq!(
            crate::cgroup::Limits::of(&c),
            crate::cgroup::Limits {
                cpu_period_us: 50_000,
                cpu_quota_pct: 0,
                cpu_overhead_pct: 0,
                mem_overhead_mib: 512,
                pids_max: 64,
                io_max: Some("rbps=524288000 wiops=50000".into()),
            }
        );
        for bad in [
            "SBX_VMM_LANDLOCK=1",
            "SBX_VMM_LANDLOCK=",
            "SBX_VMM_CGROUP=on",
            "SBX_CGROUP_IO_MAX=rbps=1M",
        ] {
            assert!(Config::default().apply_env(bad).is_err(), "{bad}");
        }
        // The kernel refuses a quota under 1 ms.
        c.apply_env("SBX_CGROUP_CPU_PERIOD_US=1000\nSBX_CGROUP_CPU_QUOTA_PCT=50\n")
            .unwrap();
        assert!(c.validate().unwrap_err().contains("SBX_CGROUP_CPU_QUOTA_PCT"));
        c.apply_env("SBX_CGROUP_CPU_OVERHEAD_PCT=50\n").unwrap();
        c.validate().unwrap();
        // The bounds themselves are fine, and the defaults are the documented ones.
        assert_eq!((d.cgroup_mem_overhead_mib, d.cgroup_cpu_overhead_pct), (256, 100));
        for ok in [
            "SBX_CGROUP_MEM_OVERHEAD_MIB=256\nSBX_CGROUP_CPU_OVERHEAD_PCT=0",
            "SBX_CGROUP_MEM_OVERHEAD_MIB=16384\nSBX_CGROUP_CPU_OVERHEAD_PCT=400",
        ] {
            let mut c = Config::default();
            c.apply_env(ok).unwrap();
            c.validate().unwrap();
        }
    }
}
