//! `hsbx bases build [NAME] --from-image <OCI_REF>`: `POST /v1/bases/build`. The daemon pulls and builds; nothing is
//! needed here but the API. A registry password or token comes from stdin or the environment, never from an argument
//! (`ps` and the shell's history would show it).

use crate::args::Opts;
use crate::fail::Fail;
use crate::http::Api;
use crate::out::{self, Done};
use serde_json::{json, Map, Value};
use std::io::{IsTerminal, Read};
use std::time::Duration;

/// The longest any host allows a build. Without `--timeout` the host's own limit (`SBX_BASE_BUILD_TIMEOUT_S`) decides,
/// which is not known here, so this is what is waited for.
const MAX_TIMEOUT_S: u64 = 3600;
/// Waited for beyond the build's own timeout: the builder's teardown and the install.
const MARGIN: Duration = Duration::from_secs(60);
const MAX_SECRET: u64 = 8192;

/// The options only `build` takes.
pub const OPTIONS: &[&str] = &[
    "--from-image",
    "--replace",
    "--builder-base",
    "--platform",
    "--vcpu",
    "--mem",
    "--disk",
    "--timeout",
    "--registry-user",
    "--registry-pass-stdin",
    "--registry-token-stdin",
];

/// Whether `s` can name a base (the daemon's rule).
fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// A base name from an image reference: `python:3.13` is `python-3.13`, `gcr.io/distroless/static-debian12:nonroot`
/// is `distroless-static-debian12-nonroot`. The registry, Docker Hub's `library/` and a digest are left out.
pub fn derive_name(image: &str) -> Option<String> {
    let s = image.split('@').next().unwrap_or("");
    let (host, path) = match s.split_once('/') {
        Some((h, p)) if h.contains('.') || h.contains(':') || h == "localhost" => (Some(h), p),
        _ => (None, s),
    };
    let path = match host {
        None | Some("docker.io" | "index.docker.io" | "registry-1.docker.io") => {
            path.strip_prefix("library/").unwrap_or(path)
        }
        Some(_) => path,
    };
    let name: String = path
        .to_ascii_lowercase()
        .chars()
        .map(|c| if matches!(c, '/' | ':') { '-' } else { c })
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .collect();
    let punct = |c: char| matches!(c, '.' | '_' | '-');
    let name = name.trim_start_matches(punct);
    let name = name[..name.len().min(64)].trim_end_matches(punct);
    valid_name(name).then(|| name.to_string())
}

/// The secret on `src`, one trailing newline dropped. Errors never repeat it.
fn read_secret(src: &mut dyn Read, what: &str) -> Result<String, Fail> {
    let bad = |m: &str| Fail::usage("bad_credentials", format!("{what} on stdin {m}"));
    let mut s = String::new();
    src.take(MAX_SECRET + 2)
        .read_to_string(&mut s)
        .map_err(|_| bad("cannot be read as text"))?;
    let s = s.strip_suffix('\n').unwrap_or(&s);
    let s = s.strip_suffix('\r').unwrap_or(s);
    if s.is_empty() {
        return Err(bad("is empty"));
    }
    if s.len() as u64 > MAX_SECRET {
        return Err(bad("is too long"));
    }
    Ok(s.to_string())
}

/// `registry_auth` of the request, if any.
fn registry_auth(
    o: &Opts,
    env: &dyn Fn(&str) -> Option<String>,
    stdin: &mut dyn FnMut(&str) -> Result<String, Fail>,
) -> Result<Option<Value>, Fail> {
    let (pass_in, token_in) = (o.flag("--registry-pass-stdin"), o.flag("--registry-token-stdin"));
    let user = o.value("--registry-user");
    let env = |k: &str| env(k).filter(|v| !v.is_empty());
    if token_in && (pass_in || user.is_some()) {
        return Err(Fail::usage(
            "bad_args",
            "--registry-token-stdin goes without --registry-user and --registry-pass-stdin",
        ));
    }
    if token_in {
        return Ok(Some(json!({"token": stdin("the registry token")?})));
    }
    let Some(user) = user else {
        if pass_in {
            return Err(Fail::usage(
                "bad_args",
                "--registry-pass-stdin needs --registry-user",
            ));
        }
        return Ok(env("HSBX_REGISTRY_TOKEN").map(|t| json!({ "token": t })));
    };
    let pass = if pass_in {
        stdin("the registry password")?
    } else {
        env("HSBX_REGISTRY_PASSWORD").ok_or_else(|| {
            Fail::usage(
                "bad_args",
                "--registry-user needs --registry-pass-stdin or HSBX_REGISTRY_PASSWORD",
            )
        })?
    };
    Ok(Some(json!({"username": user, "password": pass})))
}

/// The request body, and how long to wait for its answer.
fn request(
    o: &Opts,
    env: &dyn Fn(&str) -> Option<String>,
    stdin: &mut dyn FnMut(&str) -> Result<String, Fail>,
) -> Result<(Value, Duration), Fail> {
    let image = o
        .value("--from-image")
        .ok_or_else(|| Fail::usage("bad_args", "bases build needs --from-image <OCI_REF>"))?;
    let name = match o.pos.get(1) {
        Some(n) if valid_name(n) => n.clone(),
        Some(n) => {
            return Err(Fail::usage(
                "bad_name",
                format!("{n:?}: a base name is 1 to 64 of a-z 0-9 . _ - and starts with a letter or digit"),
            ))
        }
        None => derive_name(image).ok_or_else(|| {
            Fail::usage(
                "bad_name",
                format!("no base name can be made from {image:?}: name it, hsbx bases build <NAME> --from-image ..."),
            )
        })?,
    };
    let mut b = Map::new();
    b.insert("name".into(), json!(name));
    b.insert("from_image".into(), json!(image));
    if o.flag("--replace") {
        b.insert("replace".into(), json!(true));
    }
    for (flag, key) in [("--builder-base", "builder_base"), ("--platform", "platform")] {
        if let Some(v) = o.value(flag) {
            b.insert(key.into(), json!(v));
        }
    }
    for (flag, key) in [("--vcpu", "vcpu"), ("--mem", "mem_mib"), ("--disk", "disk_gib")] {
        if let Some(n) = o.number::<u32>(flag)? {
            b.insert(key.into(), json!(n));
        }
    }
    let timeout = o.number::<u64>("--timeout")?;
    if let Some(t) = timeout {
        if !(30..=MAX_TIMEOUT_S).contains(&t) {
            return Err(Fail::usage(
                "bad_value",
                format!("--timeout {t}: 30 to {MAX_TIMEOUT_S} seconds"),
            ));
        }
        b.insert("timeout_s".into(), json!(t));
    }
    if let Some(a) = registry_auth(o, env, stdin)? {
        b.insert("registry_auth".into(), a);
    }
    let wait = Duration::from_secs(timeout.unwrap_or(MAX_TIMEOUT_S)) + MARGIN;
    Ok((Value::Object(b), wait))
}

pub fn build(api: &Api, o: &Opts) -> Result<Done, Fail> {
    let (body, wait) = request(o, &|k| std::env::var(k).ok(), &mut |what| {
        let mut s = std::io::stdin();
        if s.is_terminal() {
            return Err(Fail::usage(
                "bad_credentials",
                format!("{what} is read from a pipe or a file, not typed (it would show)"),
            ));
        }
        read_secret(&mut s, what)
    })?;
    let (_, v) = api.call("POST", "/v1/bases/build", Some(&body), wait)?;
    let size = |k: &str| v[k].as_u64().map(out::bytes).unwrap_or_default();
    let rows = vec![
        ("name".to_string(), out::scalar(&v["name"])),
        (
            "sha256".into(),
            v["sha256"].as_str().unwrap_or("").chars().take(12).collect(),
        ),
        ("size".into(), size("bytes")),
        ("unpacked".into(), size("unpacked_bytes")),
        ("replaced".into(), out::scalar(&v["replaced"])),
        ("source".into(), out::scalar(&v["source"]["oci_ref"])),
        ("digest".into(), out::scalar(&v["source"]["oci_digest"])),
    ];
    Ok(Done::kv(rows, v))
}

/// The `SOURCE` cell of a base: `python:3.13@sha256:<12 hex>`; empty for one not built from an image.
pub fn source_cell(b: &Value) -> String {
    let s = &b["source"];
    let (Some(r), Some(d)) = (s["oci_ref"].as_str(), s["oci_digest"].as_str()) else {
        return String::new();
    };
    let short: String = d.chars().take("sha256:".len() + 12).collect();
    format!("{}@{short}", r.split('@').next().unwrap_or(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{parse, Parsed};

    #[test]
    fn names_come_from_the_image() {
        let long = format!("x/{}", "a.".repeat(60));
        for (image, want) in [
            ("python:3.13", Some("python-3.13")),
            ("alpine", Some("alpine")),
            ("docker.io/library/python:3.13", Some("python-3.13")),
            ("grafana/loki:3", Some("grafana-loki-3")),
            (
                "gcr.io/distroless/python3-debian12",
                Some("distroless-python3-debian12"),
            ),
            (
                "gcr.io/distroless/python3-debian12:nonroot@sha256:abc",
                Some("distroless-python3-debian12-nonroot"),
            ),
            ("localhost:5000/team/app:V1.2_RC", Some("team-app-v1.2_rc")),
            ("", None),
            ("@sha256:abc", None),
            ("gcr.io/:::", None),
        ] {
            assert_eq!(derive_name(image).as_deref(), want, "{image}");
        }
        let n = derive_name(&long).unwrap();
        assert!(n.len() <= 64 && valid_name(&n) && n.ends_with('a'), "{n}");
    }

    fn req(line: &str, env: &[(&str, &str)], stdin: &str) -> Result<(Value, Duration), Fail> {
        let args: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        let Parsed::Run { opts, .. } = parse(&args)? else {
            panic!("{line}")
        };
        request(
            &opts,
            &|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()),
            &mut |what| read_secret(&mut stdin.as_bytes(), what),
        )
    }

    #[test]
    fn requests_carry_what_was_given() {
        let (b, wait) = req("bases build --from-image python:3.13", &[], "").unwrap();
        assert_eq!(b, json!({"name": "python-3.13", "from_image": "python:3.13"}));
        // The host's own limit, which may be the highest there is, plus the teardown.
        assert_eq!(wait, Duration::from_secs(3660));
        let (b, wait) = req(
            "bases build my-py --from-image python:3.13 --replace --builder-base dev --platform linux/amd64 --vcpu 4 \
             --mem 4096 --disk 32 --timeout 900",
            &[],
            "",
        )
        .unwrap();
        assert_eq!(
            b,
            json!({"name": "my-py", "from_image": "python:3.13", "replace": true, "builder_base": "dev",
                "platform": "linux/amd64", "vcpu": 4, "mem_mib": 4096, "disk_gib": 32, "timeout_s": 900})
        );
        assert_eq!(wait, Duration::from_secs(960));
        for bad in [
            "bases build",
            "bases build Bad --from-image x",
            "bases build --from-image :::",
            "bases build x --from-image x --timeout 5",
            "bases build x --from-image x --vcpu two",
        ] {
            assert_eq!(req(bad, &[], "").unwrap_err().exit, 2, "{bad}");
        }
    }

    #[test]
    fn credentials_come_from_stdin_or_the_environment() {
        let auth = |line: &str, env: &[(&str, &str)], stdin: &str| {
            req(&format!("bases build x --from-image x {line}"), env, stdin)
                .map(|(b, _)| b["registry_auth"].clone())
        };
        let pw = [("HSBX_REGISTRY_PASSWORD", "envpw")];
        let tok = [("HSBX_REGISTRY_TOKEN", "envtok")];
        assert_eq!(auth("", &[], "").unwrap(), Value::Null);
        assert_eq!(auth("", &pw, "").unwrap(), Value::Null, "a password needs a user");
        assert_eq!(
            auth("--registry-user u --registry-pass-stdin", &pw, "p w\r\n").unwrap(),
            json!({"username": "u", "password": "p w"})
        );
        assert_eq!(
            auth("--registry-user u", &pw, "").unwrap(),
            json!({"username": "u", "password": "envpw"})
        );
        assert_eq!(
            auth("--registry-token-stdin", &tok, "t1\n").unwrap(),
            json!({"token": "t1"})
        );
        assert_eq!(auth("", &tok, "").unwrap(), json!({"token": "envtok"}));
        for (bad, stdin) in [
            ("--registry-user u", ""),
            ("--registry-pass-stdin", "p"),
            ("--registry-user u --registry-token-stdin", "p"),
            (
                "--registry-user u --registry-pass-stdin --registry-token-stdin",
                "p",
            ),
            ("--registry-user u --registry-pass-stdin", "\n"),
            ("--registry-pass hunter2", ""),
            ("--registry-pass=hunter2", ""),
        ] {
            let e = auth(bad, &[], stdin).unwrap_err();
            assert_eq!(e.exit, 2, "{bad}");
            assert!(!e.message.contains("hunter2"), "{}", e.message);
        }
        let long = "x".repeat(9000);
        assert!(auth("--registry-token-stdin", &[], &long).is_err());
    }

    #[test]
    fn sources_are_short() {
        let d = format!("sha256:{}", "0123456789abcdef".repeat(4));
        let cell = |r: &str| source_cell(&json!({"source": {"oci_ref": r, "oci_digest": d}}));
        assert_eq!(cell("python:3.13"), "python:3.13@sha256:0123456789ab");
        assert_eq!(cell(&format!("alpine@{d}")), "alpine@sha256:0123456789ab");
        assert_eq!(source_cell(&json!({"name": "base"})), "");
    }
}
