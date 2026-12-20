//! The command line and process setup shared by `home-sandbox-http-bridge-proxy` and wrappers that pin a fixed
//! policy (they parse with `policy_flags = false`, so their command line stays exactly the connection and limit
//! flags, and set their policy on the parsed [`Config`] before [`run`]).

use crate::policy::{add_strip_headers, RouteTable, Routes};
use crate::{listen_fd, serve, Config};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Bytes in an `--error-prefix`.
const MAX_ERROR_PREFIX: usize = 64;

#[derive(Debug)]
pub struct Args {
    pub cfg: Config,
    pub listen: Option<SocketAddr>,
    /// Log the route policy at startup (the policy flags were accepted).
    pub describe_policy: bool,
}

fn num<T: std::str::FromStr>(k: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{k}={v:?} is not a number"))
}

fn positive(k: &str, v: &str) -> Result<u64, String> {
    let n: u64 = num(k, v)?;
    if n == 0 {
        return Err(format!("{k} must be > 0"));
    }
    Ok(n)
}

/// 1..=64 printable ASCII bytes, no leading or trailing space (it starts every error body's message).
fn error_prefix(v: &str) -> Result<String, String> {
    let printable = v.bytes().all(|b| (0x20..0x7f).contains(&b));
    if v.is_empty() || v.len() > MAX_ERROR_PREFIX || !printable || v.trim() != v {
        return Err(format!(
            "--error-prefix={v:?}: 1..={MAX_ERROR_PREFIX} printable ASCII bytes, no leading or trailing space"
        ));
    }
    Ok(v.to_string())
}

/// Parse the command line (without the program name). `Err("")`: `--help` was asked for. With `policy_flags`, also
/// `--profile inference`, `--routes FILE` (read and validated here, so a bad file stops the start), repeatable
/// `--strip-header NAME` and `--error-prefix STR`; without, those are unknown options.
pub fn parse(argv: &[String], policy_flags: bool) -> Result<Args, String> {
    let repeatable: &[&str] = if policy_flags { &["strip-header"] } else { &[] };
    let mut kv: Vec<(String, String)> = Vec::new();
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "-h" || a == "--help" {
            return Err(String::new());
        }
        let Some(flag) = a.strip_prefix("--") else {
            return Err(format!("unexpected argument {a:?}"));
        };
        let (k, v) = match flag.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => {
                let v = it.next().ok_or_else(|| format!("--{flag} needs a value"))?;
                (flag.to_string(), v.clone())
            }
        };
        if !repeatable.contains(&k.as_str()) && kv.iter().any(|(x, _)| *x == k) {
            return Err(format!("--{k} given twice"));
        }
        kv.push((k, v));
    }
    let mut upstream: Option<SocketAddrV4> = None;
    let mut listen = None;
    let mut cfg = Config::new("0.0.0.0:0".parse().expect("literal"));
    let (mut profile, mut routes, mut strip): (Option<&str>, Option<&str>, Vec<&str>) =
        (None, None, Vec::new());
    for (k, v) in &kv {
        match k.as_str() {
            "upstream" => {
                upstream = Some(
                    v.parse()
                        .map_err(|_| format!("--upstream={v:?} is not a numeric IPv4 address:port"))?,
                )
            }
            "listen" => {
                listen = Some(
                    v.parse()
                        .map_err(|_| format!("--listen={v:?} is not an address:port"))?,
                )
            }
            "max-conns" => cfg.max_conns = positive(k, v)? as usize,
            "max-conns-per-ip" => cfg.max_conns_per_ip = positive(k, v)? as usize,
            "max-body-bytes" => cfg.max_body = positive(k, v)?,
            "header-timeout-s" => cfg.header_timeout = Duration::from_secs(positive(k, v)?),
            "connect-timeout-s" => cfg.connect_timeout = Duration::from_secs(positive(k, v)?),
            "idle-timeout-s" => cfg.idle_timeout = Duration::from_secs(positive(k, v)?),
            "drain-timeout-s" => cfg.drain_timeout = Duration::from_secs(num(k, v)?),
            "pool-max-idle" => cfg.pool_max_idle = num(k, v)?,
            "pool-idle-ttl-s" => cfg.pool_idle_ttl = Duration::from_secs(positive(k, v)?),
            "max-rps-per-ip" => cfg.max_rps_per_ip = num(k, v)?,
            "max-burst-per-ip" => {
                cfg.max_burst_per_ip =
                    u32::try_from(positive(k, v)?).map_err(|_| format!("{k}={v:?} is too large"))?
            }
            "profile" if policy_flags => profile = Some(v.as_str()),
            "routes" if policy_flags => routes = Some(v.as_str()),
            "strip-header" if policy_flags => strip.push(v.as_str()),
            "error-prefix" if policy_flags => cfg.error_prefix = error_prefix(v)?,
            _ => return Err(format!("unknown option --{k}")),
        }
    }
    let up = upstream.ok_or("--upstream A.B.C.D:PORT is required")?;
    if up.ip().is_unspecified() || up.port() == 0 {
        return Err(format!("--upstream={up} is not a usable address"));
    }
    cfg.upstream = up;
    if cfg.max_conns_per_ip > cfg.max_conns {
        return Err("--max-conns-per-ip must not exceed --max-conns".into());
    }
    match (profile, routes) {
        (Some(_), Some(_)) => return Err("--profile and --routes: pick one".into()),
        (Some("inference") | None, None) => cfg.routes = Arc::new(Routes::Inference),
        (Some(p), None) => return Err(format!("--profile={p:?}: the only profile is \"inference\"")),
        (None, Some(path)) => {
            if path.is_empty() {
                return Err("--routes needs a file".into());
            }
            let t = RouteTable::load(Path::new(path)).map_err(|e| format!("--routes {e}"))?;
            cfg.routes = Arc::new(t.routes);
            cfg.strip_headers = t.strip_headers;
        }
    }
    add_strip_headers(&mut cfg.strip_headers, &strip).map_err(|e| format!("--strip-header: {e}"))?;
    Ok(Args {
        cfg,
        listen,
        describe_policy: policy_flags,
    })
}

/// Serve until SIGTERM / SIGINT: the socket systemd passed (fd 3) or `--listen`. Returns the exit code (2: usage or
/// socket-activation error, 1: runtime error). Call before any thread exists (reads and clears `LISTEN_*`).
pub fn run(args: Args, usage: &str) -> i32 {
    let name = args.cfg.log_name.clone();
    let passed = match listen_fd() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{name}: socket activation: {e}");
            return 2;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{name}: runtime: {e}");
            return 1;
        }
    };
    rt.block_on(async move {
        let (std_listener, how) = match (passed, args.listen) {
            (Some(_), Some(_)) => {
                eprintln!("{name}: --listen and a systemd socket: pick one");
                return 2;
            }
            (Some(l), None) => (l, "systemd socket (fd 3)".to_string()),
            (None, Some(a)) => match std::net::TcpListener::bind(a) {
                Ok(l) => (l, format!("--listen {a}")),
                Err(e) => {
                    eprintln!("{name}: bind {a}: {e}");
                    return 1;
                }
            },
            (None, None) => {
                eprintln!("{name}: no systemd socket and no --listen\n{usage}");
                return 2;
            }
        };
        let listener = match std_listener
            .set_nonblocking(true)
            .and_then(|()| tokio::net::TcpListener::from_std(std_listener))
        {
            Ok(l) => l,
            Err(e) => {
                eprintln!("{name}: listener: {e}");
                return 1;
            }
        };
        let local = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "?".into());
        use tokio::signal::unix::{signal, SignalKind};
        let (mut term, mut int) = match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(t), Ok(i)) => (t, i),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("{name}: signals: {e}");
                return 1;
            }
        };
        let c = &args.cfg;
        eprintln!(
            "{name}: serving {local} ({how}) -> {} (allow-list; max {} connections, {} per \
             source; {} requests/s per source, burst {}; body <= {} bytes; upstream pool {} idle, {} s)",
            c.upstream,
            c.max_conns,
            c.max_conns_per_ip,
            c.max_rps_per_ip,
            c.max_burst_per_ip,
            c.max_body,
            c.pool_max_idle,
            c.pool_idle_ttl.as_secs()
        );
        if args.describe_policy {
            let strip: Vec<&str> = c.strip_headers.iter().map(|h| h.as_str()).collect();
            eprintln!(
                "{name}: route policy: {}; extra headers stripped: [{}]; error prefix {:?}",
                c.routes.describe(),
                strip.join(", "),
                c.error_prefix
            );
        }
        let stop_name = name.clone();
        let shutdown = async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            eprintln!("{stop_name}: stopping (finishing open responses)");
        };
        serve(listener, args.cfg, shutdown).await;
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Method;

    fn p(s: &str) -> Result<Args, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>(), true)
    }

    fn fixed(s: &str) -> Result<Args, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>(), false)
    }

    #[test]
    fn defaults_are_the_inference_profile() {
        let a = p("--upstream=198.51.100.10:8317 --max-conns=512 --max-conns-per-ip=32").unwrap();
        assert_eq!(a.cfg.upstream.to_string(), "198.51.100.10:8317");
        assert_eq!((a.cfg.max_conns, a.cfg.max_conns_per_ip), (512, 32));
        assert_eq!(a.cfg.max_body, 32 * 1024 * 1024);
        assert_eq!(a.cfg.header_timeout, Duration::from_secs(30));
        assert_eq!(a.cfg.connect_timeout, Duration::from_secs(10));
        assert_eq!(a.cfg.idle_timeout, Duration::from_secs(900));
        assert_eq!(a.cfg.pool_max_idle, 64);
        assert_eq!(a.cfg.pool_idle_ttl, Duration::from_secs(30));
        assert_eq!((a.cfg.max_rps_per_ip, a.cfg.max_burst_per_ip), (50, 100));
        assert_eq!(*a.cfg.routes, Routes::Inference);
        assert!(a.cfg.strip_headers.is_empty());
        assert_eq!(a.cfg.error_prefix, "http-bridge");
        assert_eq!(a.cfg.upstream_label, "the upstream");
        assert_eq!(a.cfg.log_name, "home-sandbox-http-bridge-proxy");
        assert!(a.listen.is_none() && a.describe_policy);
        let a = p("--upstream 198.51.100.10:8317 --profile inference --listen 127.0.0.1:0").unwrap();
        assert_eq!(*a.cfg.routes, Routes::Inference);
        assert_eq!(a.listen, Some("127.0.0.1:0".parse().unwrap()));
    }

    #[test]
    fn policy_flags() {
        let a = p(
            "--upstream 198.51.100.10:8317 --strip-header X-Internal-Flag --strip-header=x-other \
                   --strip-header x-internal-flag --error-prefix my-bridge",
        )
        .unwrap();
        let names: Vec<&str> = a.cfg.strip_headers.iter().map(|h| h.as_str()).collect();
        assert_eq!(names, ["x-internal-flag", "x-other"]);
        assert_eq!(a.cfg.error_prefix, "my-bridge");
        // A route file's headers come first, the flags' are added.
        let dir = std::env::temp_dir().join(format!("sbx-http-bridge-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("routes.json");
        std::fs::write(
            &f,
            r#"{"allow":[{"method":"POST","path_exact":"/v1/run"}],"strip_headers":["x-from-file"]}"#,
        )
        .unwrap();
        let a = p(&format!(
            "--upstream 198.51.100.10:8317 --routes {} --strip-header x-from-flag",
            f.display()
        ))
        .unwrap();
        let names: Vec<&str> = a.cfg.strip_headers.iter().map(|h| h.as_str()).collect();
        assert_eq!(names, ["x-from-file", "x-from-flag"]);
        assert!(a.cfg.routes.allows(&Method::POST, "/v1/run"));
        assert!(!a.cfg.routes.allows(&Method::GET, "/v1/models"));
        // Fail closed: a broken file stops the start.
        let bad = dir.join("bad.json");
        std::fs::write(&bad, r#"{"allow":[{"method":"POST","path_exact":"v1/run"}]}"#).unwrap();
        let e = p(&format!(
            "--upstream 198.51.100.10:8317 --routes {}",
            bad.display()
        ))
        .unwrap_err();
        assert!(e.starts_with("--routes ") && e.contains("path_exact"), "{e}");
        let e = p(&format!(
            "--upstream 198.51.100.10:8317 --routes {}",
            dir.join("missing.json").display()
        ))
        .unwrap_err();
        assert!(e.starts_with("--routes "), "{e}");
        let e = p(&format!(
            "--upstream 198.51.100.10:8317 --routes {} --profile inference",
            f.display()
        ))
        .unwrap_err();
        assert!(e.contains("pick one"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refusals() {
        for bad in [
            "",
            "--upstream upstream.example.test:8317",
            "--upstream localhost:8317",
            "--upstream [::1]:8317",
            "--upstream 198.51.100.10",
            "--upstream 0.0.0.0:8317",
            "--upstream 198.51.100.10:0",
            "--upstream 1.2.3.4:5 --upstream 1.2.3.4:6",
            "--upstream 1.2.3.4:5 --max-conns 0",
            "--upstream 1.2.3.4:5 --max-conns 4 --max-conns-per-ip 5",
            "--upstream 1.2.3.4:5 --bogus 1",
            "--upstream 1.2.3.4:5 --max-burst-per-ip 0",
            "--upstream 1.2.3.4:5 --max-burst-per-ip 4294967296",
            "--upstream 1.2.3.4:5 --max-rps-per-ip -1",
            "--upstream 1.2.3.4:5 --pool-idle-ttl-s 0",
            "--upstream 1.2.3.4:5 stray",
            "--upstream",
            "--upstream 1.2.3.4:5 --profile coding",
            "--upstream 1.2.3.4:5 --profile inference --profile inference",
            "--upstream 1.2.3.4:5 --routes=",
            "--upstream 1.2.3.4:5 --strip-header bad:name",
            "--upstream 1.2.3.4:5 --strip-header=",
            "--upstream 1.2.3.4:5 --error-prefix=",
            "--upstream 1.2.3.4:5 --error-prefix= x",
            "--upstream 1.2.3.4:5 --error-prefix=bad\u{7f}",
            "--upstream 1.2.3.4:5 --error-prefix a --error-prefix b",
        ] {
            assert!(p(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(p(&format!("--upstream 1.2.3.4:5 --error-prefix {}", "x".repeat(65))).is_err());
        assert_eq!(p("--help").unwrap_err(), "");
    }

    #[test]
    fn without_policy_flags_the_command_line_is_the_fixed_one() {
        let a = fixed("--upstream 198.51.100.10:8317").unwrap();
        assert!(!a.describe_policy);
        for flag in [
            "--profile inference",
            "--routes /dev/null",
            "--strip-header x-a",
            "--error-prefix x",
        ] {
            let e = fixed(&format!("--upstream 198.51.100.10:8317 {flag}")).unwrap_err();
            assert!(e.starts_with("unknown option --"), "{flag}: {e}");
        }
    }
}
