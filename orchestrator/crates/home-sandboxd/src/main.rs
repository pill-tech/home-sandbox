//! home-sandboxd [--config FILE] [--bind ADDR] [--check-config] [--print-boot-args IP] [--version]
//! home-sandboxd --autosize [--profile P] [--pool DIR] [--bind ADDR] [--egress E] [--format env|json]

use home_sandboxd::admission::RealProbe;
use home_sandboxd::api::{router, AppState};
use home_sandboxd::auth::Token;
use home_sandboxd::backend::{Confinement, FirecrackerBackend};
use home_sandboxd::cgroup::Cgroups;
use home_sandboxd::config::{Config, DEFAULT_ENV_FILE};
use home_sandboxd::confinement::{detect_landlock_abi, Landlock};
use home_sandboxd::db::Db;
use home_sandboxd::endpoint::Endpoints;
use home_sandboxd::manager::{Manager, VmUser};
use home_sandboxd::net::RealRunner;
use home_sandboxd::reconcile::reconcile;
use home_sandboxd::storage;
use std::ffi::CString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};

fn usage() -> ExitCode {
    eprintln!(
        "usage: home-sandboxd [--config FILE] [--bind ADDR] [--check-config] [--print-boot-args IP] [--version]\n       {}",
        home_sandboxd::autosize::USAGE
    );
    ExitCode::from(2)
}

/// The named VM account must exist and never be root (M8); VMMs themselves run as `vm_uid_base + cid`
/// with the `kvm` group (P2-1).
fn lookup_user(cfg: &Config) -> Result<VmUser, String> {
    let name = &cfg.vm_user;
    let c = CString::new(name.as_str()).map_err(|_| "bad user name".to_string())?;
    // SAFETY: getpwnam/getgrnam return pointers into static storage; read them before any other call.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            return Err(format!(
                "user {name} does not exist (run host/install-firecracker.sh)"
            ));
        }
        if (*pw).pw_uid == 0 || (*pw).pw_gid == 0 {
            return Err(format!("SBX_VM_USER {name} is root: refusing"));
        }
        let kvm = CString::new("kvm").expect("literal");
        let gr = libc::getgrnam(kvm.as_ptr());
        let kvm_gid = if gr.is_null() { None } else { Some((*gr).gr_gid) };
        Ok(VmUser {
            uid_base: cfg.vm_uid_base,
            kvm_gid,
        })
    }
}

fn die(m: impl std::fmt::Display) -> ExitCode {
    eprintln!("home-sandboxd: {m}");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    // #77 #1: a SIGHUP before run() installs its handler is ignored, never fatal. run() replaces this disposition with
    // tokio's handler before any VMM is spawned, so no child inherits SIG_IGN.
    // SAFETY: setting a signal disposition to SIG_IGN has no preconditions.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    let mut cfg = Config::default();
    let mut env_file: Option<PathBuf> = None;
    let mut bind: Option<String> = None;
    let mut check = false;
    let mut print_boot: Option<String> = None;
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // OSS Phase 2: `--autosize` only prints a daemon.env (or JSON) for this host; it reads no config and starts nothing.
    if argv.iter().any(|a| a == "--autosize") {
        use home_sandboxd::autosize::{run_cli, CliError};
        return match run_cli(argv) {
            Ok(out) => {
                print!("{out}");
                ExitCode::SUCCESS
            }
            Err(CliError::Usage(e)) => {
                eprintln!("home-sandboxd: {e}");
                usage()
            }
            Err(CliError::Failed(e)) => die(format!("--autosize: {e}")),
        };
    }
    let mut args = argv.into_iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => match args.next() {
                Some(p) => env_file = Some(p.into()),
                None => return usage(),
            },
            "--bind" => match args.next() {
                Some(b) => bind = Some(b),
                None => return usage(),
            },
            "--check-config" => check = true,
            "--print-boot-args" => match args.next() {
                Some(ip) => print_boot = Some(ip),
                None => return usage(),
            },
            "--version" => {
                println!("home-sandboxd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => return usage(),
        }
    }
    let path = env_file.clone().unwrap_or_else(|| DEFAULT_ENV_FILE.into());
    match std::fs::read_to_string(&path) {
        Ok(body) => {
            if let Err(e) = cfg.apply_env(&body) {
                return die(format!("{}: {e}", path.display()));
            }
        }
        Err(e) if env_file.is_some() || e.kind() != std::io::ErrorKind::NotFound => {
            return die(format!("{}: {e}", path.display()));
        }
        Err(_) => {}
    }
    if let Some(b) = bind {
        if let Err(e) = cfg.set("SBX_BIND", &b) {
            return die(e);
        }
    }
    // OSS Phase 2: pool dirs daemon.env does not set follow the pool (`@bases` & co. where they exist, else plain
    // `bases` & co.), and SBX_REQUIRE_BTRFS_SUBVOLS refuses anything but Btrfs subvolumes.
    let layout = cfg.resolve_pool_layout();
    if let Err(e) = cfg.validate() {
        return die(e);
    }
    if let Err(e) = cfg.enforce_btrfs_subvols() {
        return die(e);
    }
    if let Some(ip) = print_boot {
        // The exact guest command line (scripts/kvm-smoke.sh boots with it, so it never drifts).
        return match ip.parse() {
            Ok(ip) => {
                println!("{}", home_sandboxd::backend::boot_args(ip, &cfg));
                ExitCode::SUCCESS
            }
            Err(_) => die(format!("--print-boot-args: {ip:?} is not an IPv4 address")),
        };
    }
    let token = match Token::load(&cfg.token_path) {
        Ok(t) => t,
        Err(e) => return die(e),
    };
    let landlock = match Landlock::resolve(cfg.vmm_landlock, detect_landlock_abi()) {
        Ok(l) => l,
        Err(e) => return die(e),
    };
    if check {
        // Phase 5e: the resume ceilings too, so a rollout confirms 60 create / 72 resume from the binary itself.
        let (resume_max_vms, resume_ram, resume_vcpu) =
            home_sandboxd::admission::AdmitMode::Resume.ceilings(&cfg);
        println!(
            "config ok: bind {} max_vms {} ram_budget_mib {} vcpu_budget {} disk_floor_pct {} snap_budget_pct {} \
             active_budget_pct {} snapshots {} kernel {} resume_reserve_vms {} resume_max_vms {resume_max_vms} \
             resume_vcpu_budget {resume_vcpu} resume_ram_budget_mib {resume_ram} balloon_reclaim {} tier2_evict {}",
            cfg.bind,
            cfg.max_vms,
            cfg.ram_budget_mib,
            cfg.vcpu_budget,
            cfg.disk_floor_pct,
            cfg.snap_budget_pct,
            cfg.active_budget_pct,
            cfg.snapshots_dir.display(),
            cfg.kernel_path.display(),
            cfg.resume_reserve_vms,
            if cfg.balloon_reclaim_enabled {
                format!(
                    "on (MemAvailable < {} MiB until >= {} MiB, every {} s)",
                    cfg.balloon_reclaim_low_mib, cfg.balloon_reclaim_high_mib, cfg.balloon_reclaim_interval_s
                )
            } else {
                "off".to_string()
            },
            // Phase 5g: proactive tier-2 eviction, in percent of the tier-2 budget.
            if cfg.tier2_evict_enabled() {
                format!(
                    "on (high {}% -> low {}%)",
                    cfg.tier2_evict_high_pct, cfg.tier2_evict_low_pct
                )
            } else {
                "off".to_string()
            }
        );
        // m7: tier 2 must leave room for sandboxes, and its OCI cache share must be the cache's real cap.
        use home_sandboxd::admission::Probe;
        match RealProbe.disk(&cfg.pool_root) {
            Ok(d) => {
                let oci = storage::oci_cache_limit_bytes(&cfg.pool_root);
                for w in home_sandboxd::admission::config_warnings(
                    &cfg,
                    d.total_bytes,
                    storage::bases_bytes(&cfg),
                    oci,
                ) {
                    println!("warning: {w}");
                }
            }
            Err(e) => println!(
                "warning: statvfs {}: {e}: tier budgets unchecked",
                cfg.pool_root.display()
            ),
        }
        println!(
            "storage: pool {} ({}) layout {} vms {} spool {}",
            cfg.pool_root.display(),
            storage::pool_fs_type_str(&cfg),
            layout.as_str(),
            cfg.vms_dir.display(),
            cfg.spool_dir.display()
        );
        // The delegated cgroup subtree can only be checked by the running unit itself, at startup.
        println!(
            "confinement: SBX_VMM_LANDLOCK={} ({}) SBX_VMM_CGROUP={}",
            cfg.vmm_landlock.as_str(),
            landlock_str(&landlock),
            cfg.vmm_cgroup.as_str()
        );
        for w in cfg.probe_fs_warnings() {
            println!("warning: {w}");
        }
        return ExitCode::SUCCESS;
    }
    let user = match lookup_user(&cfg) {
        Ok(u) => u,
        Err(e) => return die(e),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return die(e),
    };
    let res = rt.block_on(run(cfg, token, user, landlock));
    // OSS Phase 2 (Step 4 P1-2): connections still open after the bounded shutdown, and the blocking work they feed,
    // never hold the exit (dropping the runtime would wait for every blocking task).
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => die(e),
    }
}

fn landlock_str(l: &Landlock) -> String {
    match l.abi() {
        Some(abi) => format!("{}, ABI {abi}", l.as_str()),
        None => l.as_str().to_string(),
    }
}

async fn run(cfg: Config, token: Token, user: VmUser, landlock: Landlock) -> Result<(), String> {
    // #77 #1: SIGHUP never terminates the daemon, from the very first moment of run() (before the cold-store GC, the
    // reconcile and the endpoint setup): with endpoints it reloads their certificate, without them it is logged and
    // ignored. The certificate renewal HUPs the daemon whatever its configuration.
    let hup_target: Arc<OnceLock<Arc<Endpoints>>> = Arc::new(OnceLock::new());
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP handler: {e}"))?;
    let target = hup_target.clone();
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            match target.get() {
                Some(eps) if eps.enabled() => eps.reload_tls(),
                Some(_) => eprintln!("home-sandboxd: SIGHUP: endpoints are not configured: ignored"),
                None => eprintln!("home-sandboxd: SIGHUP during startup: ignored"),
            }
        }
    });
    // #77 #14: a VM's vsock.sock must belong to a VM uid before the daemon (root) connects to it.
    home_sandboxd::vsock::set_owner_uid_floor(cfg.vm_uid_base);
    // The per-VM run root (0711, traversable by every VM uid) before reconcile reads it.
    storage::ensure_run_root(&cfg)?;
    for d in [&cfg.vms_dir, &cfg.spool_dir, &cfg.snapshots_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    // OSS Phase 2: the pool's filesystem and whether warm-save clones reflink (probed once here and cached for every
    // save), plus the same-filesystem check between the vms and spool dirs.
    eprintln!(
        "home-sandboxd: pool {} is {}, vms {} -> spool {}: {}",
        cfg.pool_root.display(),
        storage::pool_fs_type_str(&cfg),
        cfg.vms_dir.display(),
        cfg.spool_dir.display(),
        if storage::pool_can_reflink(&cfg) {
            "reflink"
        } else {
            "no reflink (sparse copies)"
        }
    );
    for w in cfg.probe_fs_warnings() {
        eprintln!("home-sandboxd: warning: {w}");
    }
    // Private snapshot clones a crash left in the spool dir are garbage: no save survives a restart.
    if let Ok(rd) = std::fs::read_dir(&cfg.spool_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("snap-") && n.ends_with(".ext4") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    // Fail fast (m5): an I/O error while reading the manifests stops the daemon (systemd retries) instead of running
    // with a half-read store; only then does the full sweep of orphaned chunks run.
    let store = sbx_snapstore::Store::open(&cfg.snapshots_dir).map_err(|e| e.to_string())?;
    let gc = store.gc().map_err(|e| e.to_string())?;
    eprintln!(
        "home-sandboxd: cold store {}: {} warm bases, {} bytes of chunks ({} orphaned chunks and {} temp files removed)",
        cfg.snapshots_dir.display(),
        store.count().map_err(|e| e.to_string())?,
        store.used_bytes(),
        gc.removed_chunks,
        gc.removed_temp
    );
    // The unit's delegated cgroup subtree, before anything below spawns a helper: the daemon moves into its own leaf.
    let cgroups = Cgroups::setup(&cfg)?;
    match landlock {
        Landlock::Enforced { .. } => {}
        Landlock::Off => eprintln!("home-sandboxd: warning: SBX_VMM_LANDLOCK=off: VMMs run without Landlock"),
        Landlock::Unavailable => eprintln!(
            "home-sandboxd: warning: this kernel has no Landlock: VMMs run without it (SBX_VMM_LANDLOCK=best-effort)"
        ),
    }
    let stale = cgroups.tree().map_or(0, |t| t.remove_stale());
    eprintln!(
        "home-sandboxd: VMM confinement: landlock {}, cgroup v2 {} ({stale} stale cgroups removed)",
        landlock_str(&landlock),
        cgroups.as_str()
    );
    let db = Db::open(&cfg.db_path)?;
    let runner = Arc::new(RealRunner);
    let rep = reconcile(&cfg, &db, runner.as_ref())?;
    eprintln!(
        "home-sandboxd: startup reconcile: {} rows destroyed, {} stopped sandboxes kept (preserved_stopped), {} VMMs \
         killed, {} TAPs removed, {} dirs removed, {} pinned neighbours removed, L2 table reset",
        rep.rows, rep.preserved_stopped, rep.pids, rep.taps, rep.dirs, rep.neighbours
    );
    let cut = home_sandboxd::base_build::sweep_temps(&cfg);
    if cut > 0 {
        eprintln!("home-sandboxd: {cut} temporary files of cut base builds removed");
    }
    let backend = Arc::new(FirecrackerBackend::new(
        cfg.firecracker_bin.clone(),
        Confinement { landlock, cgroups },
    ));
    let bind = cfg.bind;
    let mgr = Manager::new(cfg, db, Arc::new(RealProbe), runner, backend, user, store);
    let _ = hup_target.set(mgr.endpoints.clone());
    mgr.spawn_watchdog();
    // Phase 5g: the one serialized unlink worker of evicted uppers (`@vms/.trash`).
    mgr.spawn_trash_worker();
    // Phase 5f: the page-cache reclaim controller (SBX_BALLOON_RECLAIM=1).
    if mgr.cfg.balloon_reclaim_enabled {
        mgr.spawn_balloon_reclaim();
    }
    // Phase 4: the HTTPS endpoint listener (only with SBX_ENDPOINT_HOST); SIGHUP re-reads its certificate (above).
    if mgr.endpoints.enabled() {
        let eb = mgr.cfg.endpoint_bind;
        let l = tokio::net::TcpListener::bind(eb)
            .await
            .map_err(|e| format!("bind endpoint listener {eb}: {e}"))?;
        eprintln!(
            "home-sandboxd: endpoints on https://{}:{} (public ports {}..={})",
            mgr.cfg.endpoint_host.as_deref().unwrap_or("?"),
            eb.port(),
            mgr.cfg.endpoint_public_port_start,
            mgr.cfg.endpoint_public_port_end
        );
        mgr.endpoints.spawn_private(l);
    } else if mgr.cfg.endpoint_host.is_some() {
        return Err("SBX_ENDPOINT_HOST is set but the endpoint TLS setup failed (see above)".into());
    }
    let shutdown_mgr = mgr.clone();
    let app = router(AppState { mgr, token });
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    eprintln!("home-sandboxd: listening on {bind}");
    // OSS Phase 2 (Step 4 P1-2): on SIGTERM/SIGINT every ephemeral VMM is killed at once, running persistent guests
    // sync and power off (bounded by SBX_SHUTDOWN_GRACE_S), and the API drain is cut off shortly after that.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("SIGTERM handler: {e}"))?;
    let signal = async move {
        tokio::select! {
            _ = term.recv() => {},
            _ = tokio::signal::ctrl_c() => {},
        }
    };
    home_sandboxd::shutdown::serve(listener, app, shutdown_mgr, signal).await
}
