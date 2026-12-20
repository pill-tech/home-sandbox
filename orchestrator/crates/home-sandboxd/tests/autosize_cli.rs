//! `home-sandboxd --autosize` end to end: the built binary prints a daemon.env (or JSON) that the daemon accepts,
//! exits 0, and never reads a config file or starts anything.

use home_sandboxd::config::Config;
use std::process::Command;

fn autosize(extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_home-sandboxd"))
        .arg("--autosize")
        .args(extra)
        .output()
        .expect("spawn home-sandboxd")
}

#[test]
fn autosize_prints_a_valid_daemon_env() {
    let d = tempfile::tempdir().unwrap();
    let pool = d.path().join("pool");
    let pool_s = pool.to_str().unwrap();
    for profile in ["balanced", "thread-tier", "workstation"] {
        let out = autosize(&["--profile", profile, "--pool", pool_s, "--format", "env"]);
        assert!(out.status.success(), "{profile}: {out:?}");
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(body.contains(&format!("--profile {profile} ")), "{body}");
        let mut c = Config::default();
        c.apply_env(&body)
            .unwrap_or_else(|e| panic!("{profile}: {e}\n{body}"));
        c.validate().unwrap_or_else(|e| panic!("{profile}: {e}\n{body}"));
        assert_eq!(c.pool_root, pool);
        assert_eq!(c.balloon_reclaim_enabled, profile == "thread-tier");
    }
    // The default format is env; nothing was created.
    let out = autosize(&["--pool", pool_s, "--egress", "wireguard-vpn"]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("\nSBX_DNS=10.200.0.1\n"));
    assert!(!pool.exists());
}

#[test]
fn autosize_prints_json() {
    let d = tempfile::tempdir().unwrap();
    let pool = d.path().display().to_string();
    let out = autosize(&["--format", "json", "--pool", &pool, "--bind", "100.64.0.10:7420"]);
    assert!(out.status.success(), "{out:?}");
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["profile"], "balanced");
    assert_eq!(j["bind"], "100.64.0.10:7420");
    assert_eq!(j["env"]["SBX_POOL_ROOT"], pool.as_str());
    assert!(j["max_vms"].as_u64().unwrap() >= 1);
    let env: String = j["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| format!("{k}={}\n", v.as_str().unwrap()))
        .collect();
    let mut c = Config::default();
    c.apply_env(&env).unwrap();
    c.validate().unwrap();
}

#[test]
fn autosize_refuses_bad_arguments() {
    for bad in [
        &["--profile", "huge"][..],
        &["--format", "yaml"],
        &["--pool", "relative"],
        &["--egress"],
    ] {
        let out = autosize(bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--autosize"),
            "{out:?}"
        );
    }
    // A bind the daemon would refuse: no daemon.env is printed.
    let out = autosize(&["--bind", "0.0.0.0:7420"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty());
}
