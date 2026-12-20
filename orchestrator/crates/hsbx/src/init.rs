//! `hsbx init`: hardware preflight, the autosize plan (`home-sandboxd --autosize`, spec §2.5B) as a table, and —
//! unless `--dry-run` — `daemon.env` and a fresh 48-character `api-token` (both `0600`) in `/etc/home-sandbox` (or
//! `--output-dir`), then `home-sandboxd --config <daemon.env> --check-config`.
//!
//! The token comes from `/dev/urandom` and is never printed. `daemon.env` gets `SBX_TOKEN_FILE=<dir>/api-token` so
//! the daemon (and `--check-config`) read the token written beside it. Existing files are never overwritten without
//! `--yes`. The daemon binary is `$HSBX_DAEMON_BIN`, else `home-sandboxd` on `PATH` or in the usual install folders.

use crate::args::Opts;
use crate::fail::Fail;
use crate::out::{self, Done};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const DEFAULT_DIR: &str = "/etc/home-sandbox";
pub const TOKEN_LEN: usize = 48;
const TOKEN_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// `home-sandboxd`: `$HSBX_DAEMON_BIN` (as given, even if missing, so a typo is reported), else the first executable
/// one on `PATH` or in `/usr/local/bin`, `/usr/local/sbin`, `/usr/bin`, `/usr/sbin`.
pub fn daemon_bin() -> Option<PathBuf> {
    if let Some(b) = std::env::var_os("HSBX_DAEMON_BIN").filter(|b| !b.is_empty()) {
        return Some(PathBuf::from(b));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin"].map(PathBuf::from))
        .map(|d| d.join("home-sandboxd"))
        .find(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

/// A 48-character token over `[A-Za-z0-9]` from `/dev/urandom` (rejection sampling: no modulo bias).
pub fn new_token() -> std::io::Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut out = String::with_capacity(TOKEN_LEN);
    let mut buf = [0u8; 64];
    // 62 * 4 = 248: bytes at or above it would favour the first 8 symbols.
    let limit = (256 / TOKEN_ALPHABET.len() * TOKEN_ALPHABET.len()) as u8;
    while out.len() < TOKEN_LEN {
        f.read_exact(&mut buf)?;
        for &b in buf.iter().filter(|b| **b < limit) {
            if out.len() == TOKEN_LEN {
                break;
            }
            out.push(TOKEN_ALPHABET[b as usize % TOKEN_ALPHABET.len()] as char);
        }
    }
    Ok(out)
}

/// Runs the daemon binary; its stdout, or a failure with the last line of its stderr.
fn run_daemon(bin: &Path, args: &[String]) -> Result<String, Fail> {
    let o = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Fail::general("daemon_bin", format!("{}: {e}", bin.display())))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let last = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string();
        return Err(Fail::general(
            "autosize_failed",
            format!(
                "{} {} exited {}: {last}",
                bin.display(),
                args.join(" "),
                o.status.code().unwrap_or(-1)
            ),
        ));
    }
    String::from_utf8(o.stdout)
        .map_err(|_| Fail::general("autosize_failed", "the daemon's output is not UTF-8"))
}

/// The plan's JSON flattened to `a.b` keys and scalar cells, in order.
pub fn flatten(prefix: &str, v: &Value, rows: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, x, rows);
            }
        }
        Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
            rows.push((
                prefix.to_string(),
                a.iter().map(out::scalar).collect::<Vec<_>>().join(","),
            ));
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                flatten(&format!("{prefix}.{i}"), x, rows);
            }
        }
        other => rows.push((prefix.to_string(), out::scalar(other))),
    }
}

/// `daemon.env` from the autosize env lines: every line `KEY=VALUE` (or a comment), with `SBX_TOKEN_FILE` set to
/// `token_path`.
pub fn daemon_env(env_lines: &str, token_path: &Path) -> Result<String, Fail> {
    let mut out = String::new();
    for line in env_lines.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let Some((k, _)) = t.split_once('=') else {
            return Err(Fail::general(
                "autosize_failed",
                format!("not a KEY=VALUE line: {t}"),
            ));
        };
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(Fail::general("autosize_failed", format!("bad key in: {t}")));
        }
        if k == "SBX_TOKEN_FILE" {
            continue;
        }
        out.push_str(t);
        out.push('\n');
    }
    out.push_str(&format!("SBX_TOKEN_FILE={}\n", token_path.display()));
    Ok(out)
}

/// Writes `body` to `path` with mode `0600`: a fresh file beside it (never through a link or into an existing file),
/// synced, then renamed over `path`.
fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.hsbx-{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    let r = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        // The umask can only take bits away; this pins the exact mode.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Local hardware checks: `(check, status, detail)`.
pub fn preflight() -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    let kvm = Path::new("/dev/kvm");
    let kvm_ok = {
        let c = std::ffi::CString::new("/dev/kvm").expect("literal");
        // SAFETY: access(2) on a NUL-terminated path.
        unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
    };
    rows.push((
        "kvm".into(),
        if kvm_ok { "ok" } else { "fail" }.into(),
        if kvm.exists() {
            "/dev/kvm".into()
        } else {
            "/dev/kvm missing".into()
        },
    ));
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    rows.push((
        "cpu_cores".into(),
        if cores > 0 { "ok" } else { "warn" }.into(),
        cores.to_string(),
    ));
    let mem_kib = std::fs::read_to_string("/proc/meminfo").ok().and_then(|m| {
        m.lines()
            .find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u64>().ok())
    });
    rows.push(match mem_kib {
        Some(k) => ("ram".into(), "ok".into(), out::bytes(k * 1024)),
        None => ("ram".into(), "warn".into(), "unknown".into()),
    });
    rows
}

pub fn init(o: &Opts) -> Result<Done, Fail> {
    if let Some(p) = o.value("--profile") {
        if !matches!(p, "balanced" | "thread-tier" | "workstation") {
            return Err(Fail::usage(
                "bad_value",
                format!("--profile {p}: balanced|thread-tier|workstation"),
            ));
        }
    }
    if let Some(e) = o.value("--egress") {
        // `wireguard-killswitch` (the host egress profile's name) is an alias of wireguard-vpn.
        if !matches!(
            e,
            "direct-nat" | "wireguard-vpn" | "wireguard-killswitch" | "none"
        ) {
            return Err(Fail::usage(
                "bad_value",
                format!("--egress {e}: direct-nat|wireguard-vpn|wireguard-killswitch|none"),
            ));
        }
    }
    let dry = o.flag("--dry-run");
    // Absolute: `daemon.env` names the token file by this path, and the daemon reads it from its own working folder
    // (`/` under systemd), never from where `hsbx init` ran (#664 M9).
    let given = o.value("--output-dir").unwrap_or(DEFAULT_DIR);
    let dir = std::path::absolute(given)
        .map_err(|e| Fail::usage("bad_value", format!("--output-dir {given}: {e}")))?;
    let bin = daemon_bin().ok_or_else(|| {
        Fail::general(
            "daemon_not_found",
            "home-sandboxd is not installed; set HSBX_DAEMON_BIN",
        )
    })?;
    let mut args: Vec<String> = vec!["--autosize".into()];
    for flag in ["--profile", "--pool", "--bind", "--egress"] {
        if let Some(v) = o.value(flag) {
            args.push(flag.into());
            args.push(v.into());
        }
    }
    let with_format = |f: &str| {
        let mut a = args.clone();
        a.push("--format".into());
        a.push(f.into());
        a
    };
    let plan: Value = serde_json::from_str(&run_daemon(&bin, &with_format("json"))?)
        .map_err(|e| Fail::general("autosize_failed", format!("the autosize plan is not JSON: {e}")))?;
    let mut rows: Vec<(String, String)> = Vec::new();
    flatten("", &plan, &mut rows);
    let checks = preflight();
    for (c, status, detail) in &checks {
        rows.push((format!("check.{c}"), format!("{status} {detail}")));
    }
    let checks_json: Vec<Value> = checks
        .iter()
        .map(|(c, s, d)| json!({"check": c, "status": s, "detail": d}))
        .collect();
    let env_path = dir.join("daemon.env");
    let token_path = dir.join("api-token");
    let mut result = Map::new();
    result.insert("plan".into(), plan);
    result.insert("preflight".into(), json!(checks_json));
    result.insert("dry_run".into(), json!(dry));
    if dry {
        rows.push(("daemon_env".into(), format!("{} skip", env_path.display())));
        rows.push(("api_token".into(), format!("{} skip", token_path.display())));
        result.insert("files".into(), json!([]));
        return Ok(Done::kv(rows, Value::Object(result)));
    }
    let env_body = daemon_env(&run_daemon(&bin, &with_format("env"))?, &token_path)?;
    let yes = o.flag("--yes");
    for p in [&env_path, &token_path] {
        if !yes && std::fs::symlink_metadata(p).is_ok() {
            return Err(Fail::conflict(
                "exists",
                format!("{} exists; pass --yes to replace it", p.display()),
            ));
        }
    }
    if !dir.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| Fail::general("local_io", format!("{}: {e}", dir.display())))?;
    }
    let token = new_token().map_err(|e| Fail::general("local_io", format!("/dev/urandom: {e}")))?;
    write_private(&token_path, format!("{token}\n").as_bytes())
        .map_err(|e| Fail::general("local_io", format!("{}: {e}", token_path.display())))?;
    write_private(&env_path, env_body.as_bytes())
        .map_err(|e| Fail::general("local_io", format!("{}: {e}", env_path.display())))?;
    rows.push(("daemon_env".into(), format!("{} 0600", env_path.display())));
    rows.push(("api_token".into(), format!("{} 0600", token_path.display())));
    result.insert(
        "files".into(),
        json!([
            {"path": env_path.display().to_string(), "mode": "0600"},
            {"path": token_path.display().to_string(), "mode": "0600"},
        ]),
    );
    // `--check-config` with the files just written.
    let check = if bin.is_file() {
        let o = Command::new(&bin)
            .arg("--config")
            .arg(&env_path)
            .arg("--check-config")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Fail::general("daemon_bin", format!("{}: {e}", bin.display())))?;
        let text = if o.status.success() { &o.stdout } else { &o.stderr };
        let last = String::from_utf8_lossy(text)
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string();
        if o.status.success() {
            json!({"status": "ok", "detail": last})
        } else {
            json!({"status": "fail", "detail": last})
        }
    } else {
        json!({"status": "warn", "detail": format!("{} missing", bin.display())})
    };
    let failed = check["status"] == "fail";
    rows.push((
        "check_config".into(),
        format!(
            "{} {}",
            out::scalar(&check["status"]),
            out::scalar(&check["detail"])
        ),
    ));
    result.insert("check_config".into(), check);
    if failed {
        // The files stay: they are what the operator fixes and re-checks.
        return Err(Fail::general(
            "check_config_failed",
            out::scalar(&result["check_config"]["detail"]),
        ));
    }
    Ok(Done::kv(rows, Value::Object(result)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_48_alphanumerics_and_differ() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), TOKEN_LEN);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, b);
    }

    #[test]
    fn daemon_env_sets_the_token_file() {
        let e = daemon_env(
            "# autosize\nSBX_MAX_VMS=12\nSBX_TOKEN_FILE=/elsewhere\n\n",
            Path::new("/etc/x/api-token"),
        )
        .unwrap();
        assert_eq!(
            e,
            "# autosize\nSBX_MAX_VMS=12\n\nSBX_TOKEN_FILE=/etc/x/api-token\n"
        );
        assert!(daemon_env("not a line", Path::new("/t")).is_err());
        assert!(daemon_env("lower=1", Path::new("/t")).is_err());
    }

    #[test]
    fn plans_flatten() {
        let mut rows = Vec::new();
        flatten(
            "",
            &json!({"profile": "balanced", "hw": {"cpu_cores": 8}, "dns": ["1.1.1.1"], "n": null}),
            &mut rows,
        );
        rows.sort();
        assert_eq!(
            rows,
            vec![
                ("dns".to_string(), "1.1.1.1".to_string()),
                ("hw.cpu_cores".into(), "8".into()),
                ("n".into(), "-".into()),
                ("profile".into(), "balanced".into()),
            ]
        );
    }

    #[test]
    fn private_files_are_0600() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        write_private(&p, b"x").unwrap();
        write_private(&p, b"y").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&p).unwrap(), b"y");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
