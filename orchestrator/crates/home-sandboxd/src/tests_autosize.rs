//! OSS Phase 2 (W4c): hardware auto-sizing across hardware fixtures and profiles, the `--autosize` command line, and
//! the non-reflink `save_warm` freeze guard (`409 snapshot_requires_stop`) through the API.

use crate::admission::{self, DiskStat, Gate, HostState, Readings};
use crate::autosize::{
    compute, parse_args, parse_mem_total_mib, render, run_cli, AutosizePlan, CliArgs, CliError, EgressMode,
    Format, HostHardware, Profile,
};
use crate::config::{Config, GIB};
use crate::storage::{self, FsType};
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::Path;

/// The spec's RAM fixtures (8..128 GiB), each with a plausible core count and pool, small pools included.
const FIXTURES: [(u64, u32, u64); 6] = [
    (8, 4, 64),
    (16, 8, 250),
    (32, 8, 99),
    (64, 16, 1000),
    (96, 32, 3550),
    (128, 64, 8000),
];

fn hw(ram_gib: u64, cores: u32, pool_gib: u64) -> HostHardware {
    HostHardware {
        cpu_cores: cores,
        ram_mib: ram_gib * 1024,
        pool_total_bytes: pool_gib * GIB,
        kvm_available: true,
    }
}

fn plan(h: &HostHardware, p: Profile, e: EgressMode) -> AutosizePlan {
    compute(
        h,
        p,
        Path::new("/srv/sandbox"),
        FsType::Btrfs,
        "127.0.0.1:7420".parse().unwrap(),
        e,
    )
}

#[test]
fn every_fixture_and_profile_yields_a_valid_daemon_env() {
    for (ram, cores, pool) in FIXTURES {
        for profile in Profile::ALL {
            for egress in EgressMode::ALL {
                let h = hw(ram, cores, pool);
                let p = plan(&h, profile, egress);
                let ctx = format!("{ram} GiB / {cores} cores / {pool} GiB pool / {profile:?} / {egress:?}");
                assert_eq!(p, plan(&h, profile, egress), "deterministic: {ctx}");
                // The generated daemon.env, applied to the built-in defaults, validates.
                let mut c = Config::default();
                c.apply_env(&p.to_env()).unwrap_or_else(|e| panic!("{ctx}: {e}"));
                c.validate()
                    .unwrap_or_else(|e| panic!("{ctx}: {e}\n{}", p.to_env()));
                assert_eq!(p.to_config().unwrap().max_vms, c.max_vms);
                // ... and carries exactly the plan.
                assert_eq!(c.max_vms, p.max_vms, "{ctx}");
                assert_eq!(c.vcpu_budget, p.vcpu_budget, "{ctx}");
                assert_eq!(c.ram_budget_mib, p.ram_budget_mib, "{ctx}");
                assert_eq!(c.host_reserve_mib, p.host_reserve_mib, "{ctx}");
                assert_eq!(
                    (
                        c.resume_reserve_vms,
                        c.resume_reserve_vcpu,
                        c.resume_reserve_ram_mib
                    ),
                    (
                        p.resume_reserve_vms,
                        p.resume_reserve_vcpu,
                        p.resume_reserve_ram_mib
                    ),
                    "{ctx}"
                );
                assert_eq!(c.persistent_cap_pct_effective(), p.persistent_cap_pct, "{ctx}");
                // P2-11: the per-sandbox size the plan is counted in is the daemon's create default.
                assert_eq!(
                    (c.default_vcpu, c.default_mem_mib, c.default_disk_gib),
                    (p.default_vcpu, p.default_mem_mib, p.default_disk_gib),
                    "{ctx}"
                );
                assert_eq!(c.oci_cache_reserve_gib, p.oci_cache_reserve_gib, "{ctx}");
                assert_eq!(c.balloon_reclaim_enabled, profile == Profile::ThreadTier, "{ctx}");
                assert_eq!(c.dns, egress.dns(), "{ctx}");
                assert_eq!(c.pool_root, Path::new("/srv/sandbox"));
                // Profile invariants.
                assert_eq!(
                    c.snap_budget_pct + c.active_budget_pct + c.disk_floor_pct,
                    100.0,
                    "{ctx}"
                );
                assert!(p.persistent_cap_pct > 0.0, "{ctx}");
                assert!(p.persistent_cap_pct <= p.active_budget_pct - 20.0, "{ctx}");
                assert!((1..=256).contains(&p.max_vms), "{ctx}");
                assert!(p.default_vcpu <= cores && p.default_vcpu >= 1, "{ctx}");
                assert!((4..=64).contains(&p.default_disk_gib), "{ctx}");
                assert!(u64::from(p.default_disk_gib) <= (pool / 5).max(4), "{ctx}");
                assert_eq!(p.usable_ram_mib, p.hardware.ram_mib - p.host_reserve_mib, "{ctx}");
                assert!(p.host_reserve_mib >= 2048, "{ctx}");
                assert!(p.oci_cache_reserve_gib <= 50, "{ctx}");
                // Every default-sized sandbox the plan counts on fits its budgets.
                assert!(
                    u64::from(p.max_vms) * u64::from(p.default_mem_mib) <= p.ram_budget_mib,
                    "{ctx}"
                );
                if profile == Profile::ThreadTier {
                    assert!(p.resume_reserve_vms >= 1, "{ctx}");
                    assert!(c.balloon_reclaim_low_mib > c.host_reserve_mib, "{ctx}");
                }
                let j = p.to_json();
                assert_eq!(j["max_vms"], p.max_vms, "{ctx}");
                for (k, v) in p.env_settings() {
                    assert_eq!(j["env"][k], json!(v), "{ctx}: {k}");
                }
            }
        }
    }
}

#[test]
fn profiles_follow_the_spec_formulas() {
    let p = plan(&hw(8, 4, 64), Profile::Balanced, EgressMode::DirectNat);
    // Small host: a quarter, at least 2 GiB.
    assert_eq!((p.host_reserve_mib, p.usable_ram_mib), (2048, 6144));
    assert_eq!((p.max_vms, p.resume_reserve_vms, p.vcpu_budget), (3, 0, 8));
    assert_eq!((p.resume_reserve_vcpu, p.resume_reserve_ram_mib), (0, 0));
    assert_eq!(
        (p.snap_budget_pct, p.active_budget_pct, p.disk_floor_pct),
        (10.0, 80.0, 10.0)
    );
    assert_eq!(
        (p.persistent_cap_pct, p.default_disk_gib, p.oci_cache_reserve_gib),
        (40.0, 10, 3)
    );
    assert_eq!(p.dns.to_string(), "1.1.1.1");
    assert!(!p.balloon_reclaim);

    let p = plan(&hw(16, 8, 250), Profile::Balanced, EgressMode::WireguardVpn);
    assert_eq!(
        (p.host_reserve_mib, p.usable_ram_mib, p.max_vms),
        (4096, 12_288, 6)
    );
    assert_eq!(
        (
            p.resume_reserve_vms,
            p.resume_reserve_vcpu,
            p.resume_reserve_ram_mib
        ),
        (1, 2, 2048)
    );
    assert_eq!((p.snap_budget_pct, p.active_budget_pct), (5.0, 85.0));
    assert_eq!(p.dns.to_string(), "10.200.0.1");

    // A 96 GiB / 32-core thread tier: guest RAM 130 % of what the host spares, reclaim at 2x / 8/3x the reserve.
    let p = plan(&hw(96, 32, 3550), Profile::ThreadTier, EgressMode::None);
    assert_eq!((p.host_reserve_mib, p.usable_ram_mib), (19_660, 78_644));
    assert_eq!((p.ram_budget_mib, p.max_vms, p.vcpu_budget), (102_237, 49, 96));
    assert_eq!(
        (
            p.resume_reserve_vms,
            p.resume_reserve_vcpu,
            p.resume_reserve_ram_mib
        ),
        (9, 18, 18_432)
    );
    assert_eq!(
        (p.balloon_reclaim_low_mib, p.balloon_reclaim_high_mib),
        (Some(39_320), Some(52_426))
    );
    assert_eq!(
        (p.persistent_cap_pct, p.default_disk_gib, p.oci_cache_reserve_gib),
        (20.0, 10, 50)
    );
    assert_eq!(p.dns.to_string(), "1.1.1.1");

    let p = plan(&hw(128, 64, 8000), Profile::Workstation, EgressMode::DirectNat);
    assert_eq!((p.host_reserve_mib, p.max_vms, p.vcpu_budget), (26_214, 25, 128));
    assert_eq!(
        (p.default_vcpu, p.default_mem_mib, p.default_disk_gib),
        (4, 4096, 20)
    );
    assert_eq!(
        (
            p.resume_reserve_vms,
            p.resume_reserve_vcpu,
            p.resume_reserve_ram_mib
        ),
        (6, 24, 24_576)
    );
    assert_eq!(p.persistent_cap_pct, 60.0);

    // Balanced on a >= 500 GiB pool takes 20 GiB uppers; a small pool caps them at a fifth of itself.
    assert_eq!(
        plan(&hw(64, 16, 1000), Profile::Balanced, EgressMode::DirectNat).default_disk_gib,
        20
    );
    assert_eq!(
        plan(&hw(64, 16, 30), Profile::Workstation, EgressMode::DirectNat).default_disk_gib,
        6
    );
    assert_eq!(
        plan(&hw(64, 16, 10), Profile::Workstation, EgressMode::DirectNat).default_disk_gib,
        4
    );
    // Few cores: the default vCPU count never exceeds them.
    assert_eq!(
        plan(&hw(32, 2, 500), Profile::Workstation, EgressMode::DirectNat).default_vcpu,
        2
    );
}

#[test]
fn tiny_and_huge_hosts_still_validate_and_warn() {
    let tiny = HostHardware {
        cpu_cores: 1,
        ram_mib: 2048,
        pool_total_bytes: 8 * GIB,
        kvm_available: false,
    };
    let huge = HostHardware {
        cpu_cores: 1024,
        ram_mib: 4 << 20,
        pool_total_bytes: 64 << 40,
        kvm_available: true,
    };
    for profile in Profile::ALL {
        let p = compute(
            &tiny,
            profile,
            Path::new("/data/pool"),
            FsType::Ext4,
            "127.0.0.1:7420".parse().unwrap(),
            EgressMode::DirectNat,
        );
        p.to_config().unwrap_or_else(|e| panic!("{profile:?}: {e}"));
        assert_eq!((p.max_vms, p.default_vcpu), (1, 1));
        let w = p.warnings.join("\n");
        assert!(
            w.contains("/dev/kvm") && w.contains("ext4") && w.contains("not even one"),
            "{w}"
        );
        assert!(p.to_env().contains("# warning: /dev/kvm"));
        let p = plan(&huge, profile, EgressMode::DirectNat);
        let c = p.to_config().unwrap_or_else(|e| panic!("{profile:?}: {e}"));
        assert!(c.max_vms <= 256 && c.vcpu_budget <= 1024 && c.resume_reserve_vms <= 16);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }
}

/// What a create without sizes is admitted as under `c`, on an empty pool of `pool_gib` GiB holding 1 GiB of bases,
/// with RAM to spare: the admission gates as the daemon runs them.
fn admit_default_create(c: &Config, pool_gib: u64) -> Result<(), Gate> {
    let req = admission::resources_for(c, None, None, None).unwrap();
    let r = Readings {
        mem_available_mib: Ok(1 << 20),
        disk: Ok(DiskStat {
            free_bytes: pool_gib * GIB - GIB,
            total_bytes: pool_gib * GIB,
        }),
        bases_bytes: GIB,
    };
    admission::admit_gated(c, &r, HostState::default(), req).map_err(|f| f.gate)
}

/// P2-11: autosize plans apply. Every generated `daemon.env` sets `SBX_DEFAULT_*` (the header says so), a create
/// without sizes gets the plan's size (the workstation's 4 vCPU / 4 GiB that its `max_vms` is counted in), and on
/// small 20-24 GiB pools that default fits tier 2 where the built-in 16 GiB default was refused.
#[test]
fn autosize_defaults_apply_and_fit_small_pools() {
    let p = plan(&hw(128, 64, 8000), Profile::Workstation, EgressMode::DirectNat);
    let env = p.to_env();
    for line in [
        "\nSBX_DEFAULT_VCPU=4\n",
        "\nSBX_DEFAULT_MEM_MIB=4096\n",
        "\nSBX_DEFAULT_DISK_GIB=20\n",
    ] {
        assert!(env.contains(line), "{line:?} missing:\n{env}");
    }
    assert!(
        env.contains(
            "# default sandbox (SBX_DEFAULT_VCPU / _MEM_MIB / _DISK_GIB): 4 vCPU / 4096 MiB / 20 GiB\n"
        ),
        "{env}"
    );
    assert!(!env.contains("sized for"), "{env}");
    let c = p.to_config().unwrap();
    let r = admission::resources_for(&c, None, None, None).unwrap();
    assert_eq!((r.vcpu, r.mem_mib, r.disk_gib), (4, 4096, 20));
    // max_vms default-sized sandboxes fit the RAM and vCPU budgets the plan wrote.
    assert!(u64::from(c.max_vms) * u64::from(c.default_mem_mib) <= c.ram_budget_mib);
    assert!(c.max_vms * c.default_vcpu <= c.vcpu_budget);
    assert_eq!(p.to_json()["env"]["SBX_DEFAULT_MEM_MIB"], "4096");

    for pool_gib in 20..=24 {
        for profile in Profile::ALL {
            let ctx = format!("{pool_gib} GiB pool / {profile:?}");
            let p = plan(&hw(32, 8, pool_gib), profile, EgressMode::DirectNat);
            assert!(
                !p.warnings
                    .iter()
                    .any(|w| w.contains("every create will be refused")),
                "{ctx}: {:?}",
                p.warnings
            );
            let c = p.to_config().unwrap_or_else(|e| panic!("{ctx}: {e}"));
            assert!(c.default_disk_gib <= 16, "{ctx}");
            admit_default_create(&c, pool_gib)
                .unwrap_or_else(|g| panic!("{ctx}: default create refused on {g:?}"));
            // The regression: with the built-in 16 GiB default the same plan refuses every create on tier 2 (16 GiB
            // + 1 GiB bases + the OCI reserve over 80 % of the pool, up to 22 GiB with these 1 GiB of bases).
            if pool_gib <= 22 {
                let builtin = Config {
                    default_vcpu: 2,
                    default_mem_mib: 2048,
                    default_disk_gib: 16,
                    ..c.clone()
                };
                assert_eq!(
                    admit_default_create(&builtin, pool_gib),
                    Err(Gate::ActiveBudget),
                    "{ctx}"
                );
            }
        }
    }
}

/// A pool too small for even one default-sized sandbox in tier 2 says so in the plan.
#[test]
fn autosize_warns_when_a_default_sandbox_cannot_fit_the_pool() {
    let p = plan(&hw(16, 4, 4), Profile::Balanced, EgressMode::DirectNat);
    p.to_config().unwrap();
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("every create will be refused")),
        "{:?}",
        p.warnings
    );
    let p = plan(&hw(16, 4, 8), Profile::Balanced, EgressMode::DirectNat);
    assert!(
        !p.warnings
            .iter()
            .any(|w| w.contains("every create will be refused")),
        "{:?}",
        p.warnings
    );
}

#[test]
fn meminfo_parsing() {
    assert_eq!(
        parse_mem_total_mib("MemTotal:       98304000 kB\nMemFree: 1 kB\n"),
        Some(96_000)
    );
    assert_eq!(parse_mem_total_mib("MemFree: 1 kB\n"), None);
}

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn autosize_command_line() {
    let a = parse_args(args(&["--autosize"])).unwrap();
    assert_eq!(
        a,
        CliArgs {
            profile: Profile::Balanced,
            pool: "/srv/sandbox".into(),
            bind: "127.0.0.1:7420".parse().unwrap(),
            egress: EgressMode::DirectNat,
            format: Format::Env,
        }
    );
    let a = parse_args(args(&[
        "--profile",
        "thread-tier",
        "--autosize",
        "--pool",
        "/data/pool",
        "--bind",
        "100.64.0.10:7420",
        "--egress",
        "wireguard-vpn",
        "--format",
        "json",
    ]))
    .unwrap();
    assert_eq!(
        (
            a.profile,
            a.pool.as_path(),
            a.bind.to_string(),
            a.egress,
            a.format
        ),
        (
            Profile::ThreadTier,
            Path::new("/data/pool"),
            "100.64.0.10:7420".to_string(),
            EgressMode::WireguardVpn,
            Format::Json
        )
    );
    // OSS Phase 3: the egress profile's name is an alias of wireguard-vpn.
    let a = parse_args(args(&["--autosize", "--egress", "wireguard-killswitch"])).unwrap();
    assert_eq!(a.egress, EgressMode::WireguardVpn);
    assert_eq!(
        "wireguard-killswitch".parse::<EgressMode>(),
        Ok(EgressMode::WireguardVpn)
    );
    assert_eq!(
        "wireguard-vpn".parse::<EgressMode>(),
        Ok(EgressMode::WireguardVpn)
    );
    assert!("wireguard".parse::<EgressMode>().is_err());
    for bad in [
        &["--autosize", "--profile", "huge"][..],
        &["--autosize", "--profile"],
        &["--autosize", "--egress", "tor"],
        &["--autosize", "--format", "yaml"],
        &["--autosize", "--bind", "localhost"],
        &["--autosize", "--pool", "relative/dir"],
        &["--autosize", "--pool", "/a#b"],
        &["--autosize", "--pool", "/a b"],
        &["--autosize", "--config", "/etc/x"],
    ] {
        assert!(
            matches!(parse_args(args(bad)), Err(CliError::Usage(_))),
            "{bad:?}"
        );
    }
    // Rendering: env and JSON for a fixture; a bind the daemon would refuse is refused here too.
    let h = hw(32, 8, 400);
    let mut a = parse_args(args(&[
        "--autosize",
        "--pool",
        "/data/pool",
        "--bind",
        "100.64.0.10:7420",
    ]))
    .unwrap();
    let env = render(&a, &h, FsType::Xfs).unwrap();
    assert!(
        env.starts_with("# home-sandboxd daemon.env generated by"),
        "{env}"
    );
    assert!(
        env.contains("\nSBX_BIND=100.64.0.10:7420\n") && env.contains("\nSBX_POOL_ROOT=/data/pool\n"),
        "{env}"
    );
    assert!(env.contains("(xfs, 400 GiB)"), "{env}");
    let mut c = Config::default();
    c.apply_env(&env).unwrap();
    c.validate().unwrap();
    a.format = Format::Json;
    let j: Value = serde_json::from_str(&render(&a, &h, FsType::Xfs).unwrap()).unwrap();
    assert_eq!(j["profile"], "balanced");
    assert_eq!(j["fs_type"], "xfs");
    assert_eq!(j["hardware"]["ram_mib"], 32 * 1024);
    assert_eq!(j["env"]["SBX_POOL_ROOT"], "/data/pool");
    assert_eq!(j["env"]["MAX_VMS"], j["max_vms"].to_string());
    a.bind = "0.0.0.0:7420".parse().unwrap();
    match render(&a, &h, FsType::Xfs) {
        Err(CliError::Failed(e)) => assert!(e.contains("refusing to bind"), "{e}"),
        other => panic!("{other:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn autosize_probes_this_host() {
    let d = tempfile::tempdir().unwrap();
    let pool = d.path().join("not/created/yet");
    let pool_s = pool.display().to_string();
    let env = run_cli(args(&["--autosize", "--pool", &pool_s])).unwrap();
    let mut c = Config::default();
    c.apply_env(&env).unwrap();
    c.validate().unwrap();
    assert_eq!(c.pool_root, pool);
    assert!(!pool.exists(), "--autosize creates nothing");
    let j: Value = serde_json::from_str(
        &run_cli(args(&[
            "--autosize",
            "--pool",
            &pool_s,
            "--format",
            "json",
            "--profile",
            "workstation",
        ]))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(j["profile"], "workstation");
    assert!(j["hardware"]["ram_mib"].as_u64().unwrap() > 0);
    assert!(j["hardware"]["cpu_cores"].as_u64().unwrap() >= 1);
    assert_eq!(j["fs_type"], storage::detect_fs_type(d.path()).as_str());
}

/// A running sandbox whose upper allocates `bytes` (real blocks via `fallocate`).
async fn running_with_allocated(e: &Env, bytes: u64) -> String {
    let id = create_running(e).await;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(upper_of(e, &id))
        .unwrap();
    storage::fallocate_for_test(&f, bytes).unwrap();
    let alloc = storage::upper_allocated(&e.cfg, &id).unwrap();
    assert!(alloc > storage::SLOW_FREEZE_LIMIT_BYTES, "{alloc}");
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_reflink_pool_refuses_to_freeze_a_big_running_upper() {
    let e = env();
    storage::force_pool_reflink(&e.cfg, false);
    let id = running_with_allocated(&e, 600 << 20).await;
    let alloc = storage::upper_allocated(&e.cfg, &id).unwrap();
    let (s, v) = save(&e, "big", &id).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "snapshot_requires_stop", "{v}");
    assert_eq!(v["error"]["allocated_bytes"], alloc, "{v}");
    assert_eq!(v["error"]["limit_bytes"], 536_870_912u64, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("allow_slow_freeze: true"),
        "{v}"
    );
    // Nothing was frozen, cloned or listed; the guest still answers.
    let (_, l) = call(&e.app, "GET", "/v1/warm-bases", None).await;
    assert_eq!(l["bases"], json!([]), "{l}");
    assert_eq!(std::fs::read_dir(&e.cfg.spool_dir).unwrap().count(), 0);
    let (_, g) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(g["state"], "running");
    // The caller accepts the long freeze.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "big", "sandbox_id": id, "allow_slow_freeze": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["frozen"], true, "{v}");
    // A stopped sandbox needs no freeze: always saved.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    let (s, v) = save(&e, "big-stopped", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reflink_pools_and_small_uppers_save_running_sandboxes_as_before() {
    // A pool that reflinks: a big running upper is saved without the flag.
    let e = env();
    storage::force_pool_reflink(&e.cfg, true);
    let id = running_with_allocated(&e, 600 << 20).await;
    let (s, v) = save(&e, "big", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // No reflink, but a small upper: saved without the flag.
    let e = env();
    storage::force_pool_reflink(&e.cfg, false);
    let id = create_running(&e).await;
    scribble(&e, &id, &[(0, noise(100_000, 3))]);
    let (s, v) = save(&e, "small", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // An unknown field is still refused; `allow_slow_freeze` must be a bool.
    let (s, _) = call(
        &e.app,
        "POST",
        "/v1/warm-bases",
        Some(json!({"name": "x", "sandbox_id": id, "allow_slow_freeze": "yes"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
