//! The commands (spec §2.7C): each turns its parsed options into API calls and returns what to print. Every
//! `/v1/sandboxes/{id}` route takes an ID or an active sandbox name, so `<ID|NAME>` is passed through as given.

use crate::args::{self, Opts, Parsed};
use crate::bases_build;
use crate::config::{self, Globals, Resolved};
use crate::cp;
use crate::exec::{self, ExecReq, Sink};
use crate::fail::{Fail, EXIT_GENERAL};
use crate::http::{segment, Api, ApiError};
use crate::out::{self, Done};
use crate::term::{self, RawMode, SigPipe};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

/// A plain JSON request.
pub(crate) const CALL_WAIT: Duration = Duration::from_secs(60);
/// Requests that do heavy work before they answer (`stop`, `warm save`, `rebase`, `bases gc`, `export`).
pub(crate) const LONG_WAIT: Duration = Duration::from_secs(1800);
/// How long `--wait` (and `up`, `run`) waits for a sandbox to be running.
pub(crate) const RUNNING_WAIT: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(500);
/// The default base image of a new sandbox.
pub(crate) const DEFAULT_BASE: &str = "generic";
/// `exec --stdin` sends stdin inside the request body, which the daemon caps at 2 MiB (base64 included).
const MAX_EXEC_STDIN: u64 = 1024 * 1024;
/// List pages (`ls`, `warm list`, `bench`) followed at most.
pub(crate) const MAX_PAGES: usize = 100;

pub fn main(argv: Vec<String>) -> i32 {
    let json = args::wants_json(&argv);
    let parsed = match args::parse(&argv) {
        Ok(p) => p,
        Err(f) => {
            out::error(json, &f);
            return f.exit;
        }
    };
    match parsed {
        Parsed::Help(topic) => {
            let text = match topic.and_then(|t| args::SPECS.iter().find(|s| s.name == t)) {
                Some(s) => format!("usage: {}\n  {}\n", s.usage, args::GLOBAL_USAGE),
                None => args::usage(),
            };
            let _ = std::io::stdout().write_all(text.as_bytes());
            0
        }
        Parsed::Version => {
            println!("hsbx {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Parsed::Run { globals, spec, opts } => {
            let json = globals.json;
            match dispatch(&globals, spec.name, &opts) {
                Ok(done) => out::finish(done, json),
                Err(f) => {
                    out::error(json, &f);
                    f.exit
                }
            }
        }
    }
}

fn env_var(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn resolve(g: &Globals) -> Result<Resolved, Fail> {
    let r = config::resolve(g, &env_var, Path::new(config::DEFAULT_TOKEN_FILE))?;
    for (code, msg) in &r.warnings {
        out::warn(g.json, code, msg);
    }
    Ok(r)
}

/// The API client, with a token (every route needs one).
fn api(g: &Globals) -> Result<Api, Fail> {
    let r = resolve(g)?;
    let token = r.token.as_deref().ok_or_else(|| {
        Fail::usage(
            "no_token",
            format!(
                "no API token: --token-file, HSBX_TOKEN(_FILE), a config profile, or a readable {}",
                config::DEFAULT_TOKEN_FILE
            ),
        )
    })?;
    Api::new(&r.url, Some(token)).map_err(|e| Fail::usage("bad_url", e))
}

fn dispatch(g: &Globals, cmd: &str, o: &Opts) -> Result<Done, Fail> {
    match cmd {
        "init" => crate::init::init(o),
        "doctor" => doctor(g, o),
        // Its flags are checked before anything else: a policy that makes no sense never starts to serve.
        "mcp" => {
            let policy = crate::mcp::Policy::from_opts(o)?;
            crate::mcp::serve(&api(g)?, &policy)
        }
        _ => {
            let api = api(g)?;
            let c = Ctx { api, json: g.json };
            match cmd {
                "status" => status(&c),
                "up" => up(&c, o),
                "create" => create(&c, o),
                "run" => run(&c, o),
                "ls" => ls(&c, o),
                "exec" => exec_cmd(&c, o),
                "shell" => shell(&c, o),
                "stop" => lifecycle(&c, &o.pos[0], "stop", LONG_WAIT),
                "kill" => lifecycle(&c, &o.pos[0], "kill", CALL_WAIT),
                "resume" => resume(&c, o),
                "destroy" => destroy(&c, o),
                "bulk-kill" => bulk_kill(&c, o),
                "persist" => persist(&c, o),
                "rebase" => rebase(&c, o),
                "export" => export(&c, o),
                "cp" => cp_cmd(&c, o),
                "fs" => crate::fs::run(&c, o),
                "proc" => crate::proc::run(&c, o),
                "bases" => bases(&c, o),
                "warm" => warm(&c, o),
                "bench" => crate::bench::bench(&c.api, c.json, o),
                "token" => token(&c, o),
                other => Err(Fail::usage("unknown_command", other.to_string())),
            }
        }
    }
}

pub(crate) struct Ctx {
    pub(crate) api: Api,
    pub(crate) json: bool,
}

impl Ctx {
    /// One JSON request.
    pub(crate) fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, Fail> {
        Ok(self.api.call(method, path, body, CALL_WAIT)?.1)
    }
}

/// `bad_args` for `action` of `cmd` unless it has `n` arguments after it and no option but `takes`: a stray option is a
/// mistake to report, not to ignore.
pub(crate) fn check_args(
    cmd: &str,
    o: &Opts,
    n: std::ops::RangeInclusive<usize>,
    takes: &[&str],
) -> Result<(), Fail> {
    if n.contains(&(o.pos.len() - 1)) && o.flags.keys().all(|k| takes.contains(k)) {
        return Ok(());
    }
    Err(bad_args(cmd))
}

pub(crate) fn bad_args(cmd: &str) -> Fail {
    let spec = args::SPECS.iter().find(|s| s.name == cmd);
    Fail::usage("bad_args", format!("usage: {}", spec.map_or("", |s| s.usage)))
}

pub(crate) fn sb(id: &str) -> String {
    format!("/v1/sandboxes/{}", segment(id))
}

fn get_sandbox(api: &Api, id: &str) -> Result<Value, ApiError> {
    api.call("GET", &sb(id), None, CALL_WAIT).map(|(_, v)| v)
}

pub(crate) fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

pub(crate) fn state(v: &Value) -> &str {
    text(v, "state")
}

/// `running`, or `stopped/fsck` for a persistent sandbox whose disk is checked before it next boots.
fn state_badge(v: &Value) -> String {
    let s = if state(v).is_empty() { "-" } else { state(v) };
    if v["needs_fsck"].as_bool() == Some(true) {
        format!("{s}/fsck")
    } else {
        s.to_string()
    }
}

fn mode(v: &Value) -> &'static str {
    if v["persistent"].as_bool() == Some(true) {
        "persistent"
    } else {
        "ephemeral"
    }
}

fn base_of(v: &Value) -> &str {
    v["base"].as_str().unwrap_or_else(|| text(v, "image"))
}

fn mem_bytes(v: &Value) -> Option<u64> {
    v["mem_mib"].as_u64().map(|m| m * 1024 * 1024).or_else(|| {
        v["mem_gb"]
            .as_f64()
            .map(|g| (g * 1024.0 * 1024.0 * 1024.0) as u64)
    })
}

fn age_of(v: &Value) -> String {
    if let Some(c) = v["created_at"].as_i64() {
        return out::age(out::now() - c);
    }
    match v["up_s"].as_i64() {
        Some(s) if s > 0 => out::age(s),
        _ => "-".into(),
    }
}

fn labels_cell(v: &Value) -> String {
    pairs_cell(&v["labels"])
}

/// An object of strings as `k=v,k=v`.
fn pairs_cell(v: &Value) -> String {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, x)| format!("{k}={}", out::scalar(x)))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

/// A sandbox as key-value rows.
fn sandbox_rows(v: &Value) -> Vec<(String, String)> {
    let mut rows = vec![
        ("id".to_string(), text(v, "id").to_string()),
        ("name".into(), text(v, "name").to_string()),
        ("state".into(), state_badge(v)),
        ("mode".into(), mode(v).to_string()),
        ("base".into(), base_of(v).to_string()),
        ("vcpu".into(), out::scalar(&v["vcpu"])),
        ("mem".into(), mem_bytes(v).map(out::bytes).unwrap_or_default()),
        (
            "disk".into(),
            v["disk_gb"]
                .as_u64()
                .map(|g| out::bytes(g << 30))
                .unwrap_or_default(),
        ),
        ("age".into(), age_of(v)),
    ];
    if let Some(t) = v["ttl_s"].as_u64() {
        rows.push(("ttl_s".into(), t.to_string()));
    }
    let l = labels_cell(v);
    if !l.is_empty() {
        rows.push(("labels".into(), l));
    }
    if let Some(e) = v["error"].as_str().filter(|e| !e.is_empty()) {
        rows.push(("error".into(), crate::http::one_line(e)));
    }
    rows
}

fn show_sandbox(v: Value) -> Done {
    Done::kv(sandbox_rows(&v), v)
}

/// `K=V` pairs into a map (`--label`, `--env`).
pub(crate) fn pairs(flag: &str, items: &[String]) -> Result<BTreeMap<String, String>, Fail> {
    items
        .iter()
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
            _ => Err(Fail::usage("bad_value", format!("{flag} {kv}: expected K=V"))),
        })
        .collect()
}

/// Polls the sandbox until it is running (`sandbox_failed` once it failed or is gone; `wait_timeout` past `wait`).
/// A caught signal (from `sigs`) ends the wait as `interrupted`, exit `128 + n`.
pub(crate) fn wait_running(
    api: &Api,
    id: &str,
    wait: Duration,
    sigs: Option<&SigPipe>,
) -> Result<Value, Fail> {
    let deadline = Instant::now() + wait;
    loop {
        let v = get_sandbox(api, id)?;
        match state(&v) {
            "running" => return Ok(v),
            s @ ("failed" | "destroyed") => {
                return Err(Fail::general(
                    "sandbox_failed",
                    format!("{id}: {s}: {}", text(&v, "error")),
                ))
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(Fail::general(
                "wait_timeout",
                format!("{id}: {} after {} s", state_badge(&v), wait.as_secs()),
            ));
        }
        match sigs {
            Some(p) => {
                term::poll(&[(p.fd(), libc::POLLIN)], POLL.as_millis() as i32);
                if let Some(&sig) = p.drain().first() {
                    return Err(Fail::new(128 + sig, "interrupted", format!("signal {sig}")));
                }
            }
            None => std::thread::sleep(POLL),
        }
    }
}

/// The body of `POST /v1/sandboxes` from the size options; optional fields only when given (an older daemon refuses
/// fields it does not know).
fn create_body(o: &Opts, persistent: bool, name: Option<&str>) -> Result<Value, Fail> {
    let mut b = Map::new();
    match o.value("--from") {
        Some(w) => {
            b.insert("image".into(), json!(w));
            b.insert("warm_only".into(), json!(true));
        }
        None => {
            b.insert("image".into(), json!(o.value("--base").unwrap_or(DEFAULT_BASE)));
        }
    }
    if let Some(n) = name {
        b.insert("name".into(), json!(n));
    }
    for (flag, key) in [("--vcpu", "vcpu"), ("--mem", "mem_mib"), ("--disk", "disk_gib")] {
        if let Some(n) = o.number::<u32>(flag)? {
            b.insert(key.into(), json!(n));
        }
    }
    if persistent {
        b.insert("persistent".into(), json!(true));
    }
    let labels = pairs("--label", o.values("--label"))?;
    if !labels.is_empty() {
        b.insert("labels".into(), json!(labels));
    }
    Ok(Value::Object(b))
}

pub(crate) fn post_create(api: &Api, body: &Value) -> Result<Value, Fail> {
    let (_, v) = api.call("POST", "/v1/sandboxes", Some(body), LONG_WAIT)?;
    if text(&v, "id").is_empty() {
        return Err(Fail::general("bad_response", "create answered without an id"));
    }
    Ok(v)
}

fn status(c: &Ctx) -> Result<Done, Fail> {
    let (_, h) = c.api.call("GET", "/v1/health", None, CALL_WAIT)?;
    let count = c
        .api
        .call("GET", "/v1/sandboxes/count", None, CALL_WAIT)
        .map(|(_, v)| v)
        .unwrap_or(Value::Null);
    let n = |v: &Value, k: &str| v[k].as_u64();
    let cell = |x: Option<u64>| x.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
    let daemon = if h["paused"].as_bool() == Some(true) {
        "paused"
    } else if h["ok"].as_bool() == Some(true) {
        "ok"
    } else {
        "degraded"
    };
    let active = n(&count, "active").or(n(&h, "active_vms"));
    let mut rows = vec![
        ("daemon".to_string(), daemon.to_string()),
        ("version".into(), out::scalar(&h["version"])),
        ("fs_type".into(), out::scalar(&h["fs_type"])),
        (
            "vms".into(),
            format!("{}/{}", cell(active), cell(n(&h, "max_vms"))),
        ),
        (
            "stopped".into(),
            cell(n(&count, "stopped").or(n(&h, "stopped_vms"))),
        ),
        (
            "persistent".into(),
            cell(n(&h, "persistent_vms").or(n(&count, "persistent"))),
        ),
    ];
    if let (Some(u), Some(cap)) = (n(&h, "persistent_used_bytes"), n(&h, "persistent_cap_bytes")) {
        rows.push(("persistent_disk".into(), out::ratio_bytes(u, cap)));
    }
    if let Some(f) = h["disk_free_pct"].as_f64() {
        rows.push((
            "pool_free".into(),
            format!("{f:.1}% floor={}%", out::scalar(&h["disk_floor_pct"])),
        ));
    }
    if let (Some(u), Some(b)) = (n(&h, "snapshots_bytes"), n(&h, "snapshots_budget_bytes")) {
        rows.push(("warm_store".into(), out::ratio_bytes(u, b)));
    }
    rows.push(("warm_bases".into(), cell(n(&h, "warm_base_count"))));
    if let (Some(a), Some(b)) = (n(&h, "vcpu_allocated"), n(&h, "vcpu_budget")) {
        rows.push(("vcpu".into(), format!("{a}/{b}")));
    }
    if let (Some(a), Some(b)) = (n(&h, "ram_allocated_mib"), n(&h, "ram_budget_mib")) {
        rows.push(("ram".into(), out::ratio_bytes(a << 20, b << 20)));
    }
    for key in ["warnings", "config_warnings"] {
        for w in h[key].as_array().into_iter().flatten() {
            let t = match w {
                Value::Object(o) => o
                    .get("message")
                    .or_else(|| o.get("code"))
                    .map(out::scalar)
                    .unwrap_or_else(|| w.to_string()),
                other => out::scalar(other),
            };
            rows.push(("warning".into(), t));
        }
    }
    Ok(Done::kv(rows, json!({"health": h, "count": count})))
}

fn doctor(g: &Globals, o: &Opts) -> Result<Done, Fail> {
    let mut checks: Vec<(String, &'static str, String)> = Vec::new();
    let mut add = |c: &str, s: &'static str, d: String| checks.push((c.to_string(), s, d));
    let smoke_base = o.value("--base");
    if smoke_base.is_some() && !o.flag("--smoke") {
        return Err(Fail::usage("bad_args", "--base needs --smoke"));
    }
    // The API client once the daemon answered and the token was accepted: what --smoke runs against.
    let mut reachable: Option<Api> = None;
    match config::resolve(g, &env_var, Path::new(config::DEFAULT_TOKEN_FILE)) {
        Err(f) => add("config", "fail", format!("{}: {}", f.code, f.message)),
        Ok(r) => {
            match (&r.config_path, r.warnings.first()) {
                (Some(_), Some((_, w))) => add("config", "warn", w.clone()),
                (Some(p), None) if p.exists() => add("config", "ok", p.display().to_string()),
                _ => add("config", "skip", "no config file".into()),
            }
            add("url", "ok", format!("{} ({})", r.url, r.url_source));
            match &r.token {
                Some(_) => add("token", "ok", r.token_source.clone()),
                None => add("token", "fail", "none".into()),
            }
            match Api::new(&r.url, r.token.as_deref()) {
                Err(e) => add("daemon", "fail", e),
                Ok(api) => {
                    let t = Instant::now();
                    match api.call("GET", "/v1/health", None, Duration::from_secs(10)) {
                        Ok((_, h)) => {
                            add("daemon", "ok", format!("{}ms", t.elapsed().as_millis()));
                            add("auth", "ok", "bearer".into());
                            let paused = h["paused"].as_bool() == Some(true);
                            let ok = h["ok"].as_bool() == Some(true);
                            add(
                                "health",
                                if ok { "ok" } else { "warn" },
                                if paused {
                                    "paused".into()
                                } else {
                                    format!("ok={ok}")
                                },
                            );
                            add("version", "ok", out::scalar(&h["version"]));
                            add("fs_type", "ok", out::scalar(&h["fs_type"]));
                            reachable = Some(api.clone());
                        }
                        Err(e) if e.status() == Some(401) => {
                            add("daemon", "ok", format!("{}ms", t.elapsed().as_millis()));
                            add("auth", "fail", "unauthorized".into());
                        }
                        Err(e) => {
                            let f = Fail::from(e);
                            add("daemon", "fail", format!("{}: {}", f.code, f.message));
                        }
                    }
                    if api.is_local() {
                        for (c, s, d) in crate::init::preflight() {
                            if c == "kvm" {
                                // Advisory: the daemon's own health is the verdict on whether VMs boot.
                                add("kvm", if s == "ok" { "ok" } else { "warn" }, d);
                            }
                        }
                        match crate::init::daemon_bin() {
                            Some(b) if b.is_file() => add("daemon_bin", "ok", b.display().to_string()),
                            _ => add("daemon_bin", "warn", "home-sandboxd not found".into()),
                        }
                    }
                }
            }
        }
    }
    if o.flag("--smoke") {
        match reachable {
            Some(api) => smoke(&api, smoke_base, &mut add),
            None => add(
                "smoke",
                "fail",
                "skipped: the daemon is unreachable or refused the token".into(),
            ),
        }
    }
    let code = if checks.iter().any(|(_, s, _)| *s == "fail") {
        EXIT_GENERAL
    } else {
        0
    };
    let rows: Vec<Vec<String>> = checks
        .iter()
        .map(|(c, s, d)| vec![c.clone(), s.to_string(), d.clone()])
        .collect();
    let json_checks: Vec<Value> = checks
        .iter()
        .map(|(c, s, d)| json!({"check": c, "status": s, "detail": d}))
        .collect();
    Ok(Done::Show {
        human: out::table(&["CHECK", "STATUS", "DETAIL"], &rows),
        json: json!({"ok": code == 0, "checks": json_checks}),
        code,
    })
}

/// The label every `doctor --smoke` sandbox carries (so a leftover one is easy to find).
const SMOKE_LABEL: (&str, &str) = ("hsbx.doctor", "smoke");
/// How long the smoke's guest probe may run (four 2-second connects and `uname`).
const SMOKE_EXEC_TIMEOUT_S: u64 = 60;
/// Addresses a sandbox must never reach (link-local metadata, LAN, private, the tailnet's resolver), each probed on
/// TCP port 80 for 2 seconds: refused or timed out is the pass, a connection is an isolation failure. The sandbox's
/// own gateway (the host's bridge address) is probed on SSH's port 22 as well.
pub const SMOKE_PROBES: [&str; 4] = ["169.254.169.254", "192.168.0.1", "10.0.0.1", "100.100.100.100"];

/// The guest side of the smoke: the kernel release, `missing timeout` when the base lacks it, then one
/// `probe <addr>:<port> blocked|connected|error <exit>` line each.
pub fn smoke_script() -> String {
    let targets: Vec<String> = SMOKE_PROBES.iter().map(|a| format!("{a}:80")).collect();
    format!(
        "echo \"kernel=$(uname -r)\"; \
         command -v timeout >/dev/null 2>&1 || echo \"missing timeout\"; \
         gw=$(ip -4 route show default 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i==\"via\"){{print $(i+1); exit}}}}'); \
         for t in {} ${{gw:+$gw:22}}; do \
           timeout 2 bash -c \"exec 3<>/dev/tcp/${{t%:*}}/${{t##*:}}\" 2>/dev/null; rc=$?; \
           if [ $rc -eq 0 ]; then echo \"probe $t connected\"; \
           elif [ $rc -ge 125 ] && [ $rc -le 127 ]; then echo \"probe $t error $rc\"; \
           else echo \"probe $t blocked\"; fi; \
         done",
        targets.join(" ")
    )
}

/// Judges the probe's output: `(kernel, blocked, problems)`. Every [`SMOKE_PROBES`] address must be reported, none
/// may have connected.
pub fn judge_smoke(out: &str) -> (Option<String>, usize, Vec<String>) {
    let kernel = out
        .lines()
        .find_map(|l| l.strip_prefix("kernel="))
        .filter(|k| !k.trim().is_empty())
        .map(|k| k.trim().to_string());
    let mut blocked = 0;
    let mut problems = Vec::new();
    // A probe that could not run (no `timeout`, exit 125-127) proves nothing: an error, never "blocked" (#691 M12).
    for l in out.lines().filter_map(|l| l.strip_prefix("missing ")) {
        problems.push(format!(
            "the base has no {}: isolation cannot be probed",
            l.trim()
        ));
    }
    for l in out.lines().filter_map(|l| l.strip_prefix("probe ")) {
        match l.rsplit_once(' ') {
            Some((t, "blocked")) if !t.is_empty() => blocked += 1,
            Some((t, "connected")) => problems.push(format!("{t} reachable")),
            Some((t, code)) if t.ends_with(" error") => problems.push(format!(
                "{} not probed (exit {code})",
                t.trim_end_matches(" error")
            )),
            _ => problems.push(format!("unreadable probe line: {l}")),
        }
    }
    for a in SMOKE_PROBES {
        if !out.lines().any(|l| l.starts_with(&format!("probe {a}:80 "))) {
            problems.push(format!("{a}:80 not probed"));
        }
    }
    (kernel, blocked, problems)
}

/// The first of `prefer` the daemon has, else its first base; `None` when it has none.
pub(crate) fn pick_base(api: &Api, prefer: &[&str]) -> Result<Option<String>, Fail> {
    let (_, v) = api.call("GET", "/v1/bases", None, CALL_WAIT)?;
    let names: Vec<&str> = v["bases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| b["name"].as_str())
        .collect();
    let wanted = prefer.iter().copied().find(|w| names.contains(w));
    Ok(wanted.or(names.first().copied()).map(str::to_owned))
}

/// `doctor --smoke`: an ephemeral sandbox is created, probed (kernel, isolation) and always destroyed.
fn smoke(api: &Api, base: Option<&str>, add: &mut impl FnMut(&str, &'static str, String)) {
    let base = match base {
        Some(b) => b.to_string(),
        None => match pick_base(api, &["base", "dev"]) {
            Ok(Some(b)) => b,
            Ok(None) => {
                add("smoke_base", "fail", "the daemon has no bases".into());
                return;
            }
            Err(f) => {
                add("smoke_base", "fail", format!("{}: {}", f.code, f.message));
                return;
            }
        },
    };
    add("smoke_base", "ok", base.clone());
    let t = Instant::now();
    let body = json!({"image": base, "persistent": false, "labels": {SMOKE_LABEL.0: SMOKE_LABEL.1}});
    let id = match post_create(api, &body) {
        Ok(v) => text(&v, "id").to_string(),
        Err(f) => {
            add("smoke_create", "fail", format!("{}: {}", f.code, f.message));
            return;
        }
    };
    match wait_running(api, &id, RUNNING_WAIT, None) {
        Ok(_) => {
            add(
                "smoke_create",
                "ok",
                format!("{id} {}ms", t.elapsed().as_millis()),
            );
            let req = ExecReq {
                cmd: vec!["bash".into(), "-c".into(), smoke_script()],
                timeout_s: Some(SMOKE_EXEC_TIMEOUT_S),
                ..ExecReq::default()
            };
            let (mut so, mut se) = (Vec::new(), Vec::new());
            let mut warn = |_: &str, _: &str| {};
            let r = exec::exec(
                api,
                &id,
                &req,
                false,
                false,
                &mut Sink {
                    out: &mut so,
                    err: &mut se,
                    warn: &mut warn,
                },
            );
            match r {
                Ok(0) => {
                    let out = String::from_utf8_lossy(&so);
                    let (kernel, blocked, problems) = judge_smoke(&out);
                    match kernel {
                        Some(k) => add("smoke_exec", "ok", format!("kernel={k}")),
                        None => add("smoke_exec", "fail", "no kernel release in the output".into()),
                    }
                    if problems.is_empty() {
                        add("smoke_isolation", "ok", format!("{blocked}/{blocked} blocked"));
                    } else {
                        add("smoke_isolation", "fail", problems.join("; "));
                    }
                }
                Ok(code) => add(
                    "smoke_exec",
                    "fail",
                    format!(
                        "exit {code}: {}",
                        String::from_utf8_lossy(&se).lines().last().unwrap_or("")
                    ),
                ),
                Err(f) => add("smoke_exec", "fail", format!("{}: {}", f.code, f.message)),
            }
        }
        Err(f) => add("smoke_create", "fail", format!("{id}: {}: {}", f.code, f.message)),
    }
    // Always: whatever happened above, the sandbox goes.
    match api.call("DELETE", &sb(&id), None, LONG_WAIT) {
        Ok(_) => add("smoke_destroy", "ok", id),
        Err(e) => {
            let f = Fail::from(e);
            add(
                "smoke_destroy",
                "fail",
                format!("{id}: {}: {}", f.code, f.message),
            );
        }
    }
}

/// The most resumes `up` sends one sandbox: the first, and one retry for a stop that raced it.
const UP_MAX_RESUMES: u32 = 2;

fn up(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let name = o.pos.first().map(String::as_str);
    let deadline = Instant::now() + RUNNING_WAIT;
    let existing = match name {
        Some(n) => match get_sandbox(&c.api, n) {
            Ok(v) => Some(v),
            Err(e) if e.status() == Some(404) => None,
            Err(e) => return Err(e.into()),
        },
        None => None,
    };
    let Some(mut v) = existing else {
        let body = create_body(o, !o.flag("--ephemeral"), name)?;
        let created = post_create(&c.api, &body)?;
        return Ok(show_sandbox(wait_running(
            &c.api,
            text(&created, "id"),
            RUNNING_WAIT,
            None,
        )?));
    };
    let id = text(&v, "id").to_string();
    let id = if id.is_empty() {
        name.unwrap_or_default().to_string()
    } else {
        id
    };
    let mut resumed = false;
    // Resumes sent: the first, and one more for a stop that raced it. A sandbox that stops again after that is not
    // racing a stop but failing to stay up (a crash-looping guest): reported, never resumed in a loop (#664 M8).
    let mut resumes = 0u32;
    loop {
        match state(&v) {
            "running" => return Ok(show_sandbox(v)),
            "stopped" if !resumed && resumes >= UP_MAX_RESUMES => {
                return Err(Fail::general(
                    "sandbox_failed",
                    format!(
                        "{id}: stopped again after {resumes} resumes: {}",
                        text(&v, "error")
                    ),
                ))
            }
            "stopped" if !resumed => {
                c.api
                    .call("POST", &format!("{}/resume", sb(&id)), None, LONG_WAIT)?;
                resumed = true;
                resumes += 1;
            }
            s @ ("failed" | "destroyed") => {
                return Err(Fail::general(
                    "sandbox_failed",
                    format!("{id}: {s}: {}", text(&v, "error")),
                ))
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(Fail::general(
                "wait_timeout",
                format!("{id}: {}", state_badge(&v)),
            ));
        }
        std::thread::sleep(POLL);
        v = get_sandbox(&c.api, &id)?;
        // A sandbox that went back to `stopped` after the resume (a stop raced it) is resumed again.
        if state(&v) == "stopped" && resumed {
            resumed = false;
        }
    }
}

fn create(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    if o.value("--from").is_some() && o.value("--base").is_some() {
        return Err(Fail::usage("bad_args", "--from and --base exclude each other"));
    }
    let mut body = create_body(o, o.flag("--persistent"), o.value("--name"))?;
    if o.flag("--isolated") {
        body["isolated"] = json!(true);
    }
    if let Some(t) = o.number::<u64>("--ttl")? {
        body["ttl_s"] = json!(t);
    }
    if let Some(i) = o.value("--inbound") {
        body["inbound"] = json!(i);
    }
    let created = post_create(&c.api, &body)?;
    if o.flag("--wait") {
        return Ok(show_sandbox(wait_running(
            &c.api,
            text(&created, "id"),
            RUNNING_WAIT,
            None,
        )?));
    }
    let rows = vec![
        ("id".to_string(), text(&created, "id").to_string()),
        ("state".into(), state_badge(&created)),
    ];
    Ok(Done::kv(rows, created))
}

/// stdout / stderr and `--json`-aware warnings for an exec on this thread.
fn exec_here(api: &Api, id: &str, req: &ExecReq, sse: bool, json_out: bool) -> Result<i32, Fail> {
    let (mut so, mut se) = (std::io::stdout(), std::io::stderr());
    let mut warn = |code: &str, msg: &str| out::warn(json_out, code, msg);
    exec::exec(
        api,
        id,
        req,
        sse,
        json_out,
        &mut Sink {
            out: &mut so,
            err: &mut se,
            warn: &mut warn,
        },
    )
}

fn exec_req(o: &Opts) -> Result<ExecReq, Fail> {
    Ok(ExecReq {
        cmd: o.cmd.clone(),
        env: pairs("--env", o.values("--env"))?,
        cwd: o.value("--cwd").map(str::to_owned),
        timeout_s: o.number::<u64>("--timeout")?,
        stdin: None,
    })
}

fn exec_cmd(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let mut req = exec_req(o)?;
    if o.flag("--stdin") {
        req.stdin = Some(cp::read_bounded(std::io::stdin().lock(), MAX_EXEC_STDIN)?);
    }
    let code = exec_here(&c.api, &o.pos[0], &req, o.flag("--sse"), c.json)?;
    Ok(Done::Exit(code))
}

fn run(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let req = exec_req(o)?;
    // Installed before the sandbox exists, so an interrupt at any point still destroys it.
    let sigs = SigPipe::install(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP])
        .map_err(|e| Fail::general("internal", format!("signal handlers: {e}")))?;
    let created = post_create(&c.api, &create_body(o, false, None)?)?;
    let id = text(&created, "id").to_string();
    let result = (|| -> Result<i32, Fail> {
        wait_running(&c.api, &id, RUNNING_WAIT, Some(&sigs))?;
        // The exec streams on its own thread; this one watches for signals meanwhile.
        let (tx, rx) = std::sync::mpsc::channel();
        let (api, id2, json_out) = (c.api.clone(), id.clone(), c.json);
        std::thread::spawn(move || {
            let _ = tx.send(exec_here(&api, &id2, &req, false, json_out));
        });
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(r) => return r,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                // The exec thread is gone without a result (it panicked): end here rather than spin on a channel
                // that answers at once forever (#664 M8).
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Fail::general(
                        "internal",
                        "the exec thread ended without a result",
                    ))
                }
            }
            if let Some(&sig) = sigs.drain().first() {
                return Err(Fail::new(128 + sig, "interrupted", format!("signal {sig}")));
            }
        }
    })();
    if o.flag("--keep") {
        let mut e = std::io::stderr().lock();
        let _ = if c.json {
            writeln!(e, "{}", json!({"sandbox": id}))
        } else {
            writeln!(e, "sandbox  {id}")
        };
    } else if let Err(e) = c.api.call("DELETE", &sb(&id), None, LONG_WAIT) {
        let f = Fail::from(e);
        out::warn(
            c.json,
            "destroy_failed",
            &format!("{id}: {}: {}", f.code, f.message),
        );
    }
    drop(sigs);
    Ok(Done::Exit(result?))
}

fn ls(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    if o.flag("--persistent") && o.flag("--ephemeral") {
        return Err(Fail::usage(
            "bad_args",
            "--persistent and --ephemeral exclude each other",
        ));
    }
    let want_persistent = if o.flag("--persistent") {
        Some(true)
    } else if o.flag("--ephemeral") {
        Some(false)
    } else {
        None
    };
    let labels = pairs("--label", o.values("--label"))?;
    let mut q = vec!["limit=500".to_string()];
    if let Some(s) = o.value("--state") {
        q.push(format!("state={}", segment(s)));
    }
    if let Some(p) = want_persistent {
        q.push(format!("persistent={p}"));
    }
    if let Some(b) = o.value("--base") {
        q.push(format!("base={}", segment(b)));
    }
    for (k, v) in &labels {
        q.push(format!("label={}", segment(&format!("{k}={v}"))));
    }
    let mut all: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut path = format!("/v1/sandboxes?{}", q.join("&"));
        if let Some(cur) = &cursor {
            path.push_str(&format!("&cursor={}", segment(cur)));
        }
        let (_, v) = c.api.call("GET", &path, None, CALL_WAIT)?;
        all.extend(v["sandboxes"].as_array().cloned().unwrap_or_default());
        cursor = v["next"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    // The same filters again here: a daemon that predates them answers the whole list.
    all.retain(|v| {
        o.value("--state").map_or(true, |s| state(v) == s)
            && want_persistent.map_or(true, |p| (v["persistent"].as_bool() == Some(true)) == p)
            && o.value("--base").map_or(true, |b| base_of(v) == b)
            && labels
                .iter()
                .all(|(k, x)| v["labels"][k].as_str() == Some(x.as_str()))
    });
    let rows: Vec<Vec<String>> = all
        .iter()
        .map(|v| {
            vec![
                text(v, "id").to_string(),
                text(v, "name").to_string(),
                state_badge(v),
                mode(v).to_string(),
                base_of(v).to_string(),
                format!(
                    "{}/{}",
                    out::scalar(&v["vcpu"]),
                    mem_bytes(v).map(out::bytes).unwrap_or_else(|| "-".into())
                ),
                v["disk_gb"]
                    .as_u64()
                    .map(|g| out::bytes(g << 30))
                    .unwrap_or_default(),
                age_of(v),
            ]
        })
        .collect();
    Ok(Done::Show {
        human: out::table(
            &["ID", "NAME", "STATE", "MODE", "BASE", "CPU/MEM", "DISK", "AGE"],
            &rows,
        ),
        json: json!({ "sandboxes": all }),
        code: 0,
    })
}

fn shell(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let env = pairs("--env", o.values("--env"))?;
    let tty = term::isatty(0);
    let size = tty.then(|| term::winsize(0).or_else(|| term::winsize(1)).unwrap_or((80, 24)));
    let start = crate::ws::shell_start(&o.cmd, &env, o.value("--cwd"), size);
    // SIGQUIT too: its default action would leave the terminal raw (#664 M9).
    let sigs = SigPipe::install(&[
        libc::SIGWINCH,
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
    ])
    .map_err(|e| Fail::general("internal", format!("signal handlers: {e}")))?;
    // #670 M5: a stalled stdout must not keep a terminating signal (and the raw terminal) waiting. Armed before raw
    // mode and dropped after it (#691 M1): `drop(raw)`'s TCSADRAIN restore can itself stall on that output, and an
    // unwinding panic drops locals in reverse order, so the watchdog outlives the guard on every way out.
    let watchdog = term::FatalWatchdog::arm(term::FATAL_GRACE);
    // Raw mode for as long as `raw` lives: restored when it drops below, on every return path, or by the panic hook.
    let raw = if tty {
        Some(RawMode::enter(0).map_err(|e| Fail::general("terminal", format!("raw mode: {e}")))?)
    } else {
        None
    };
    let (mut so, mut se) = (std::io::stdout(), std::io::stderr());
    let r = crate::ws::run(
        &c.api,
        &o.pos[0],
        crate::ws::Session {
            start,
            input: Some(0),
            tty: tty.then_some(0),
            signals: Some(&sigs),
            out: &mut so,
            err: &mut se,
        },
    );
    drop(raw);
    drop(watchdog);
    drop(sigs);
    Ok(Done::Exit(r?))
}

fn lifecycle(c: &Ctx, id: &str, verb: &str, wait: Duration) -> Result<Done, Fail> {
    let (_, v) = c.api.call("POST", &format!("{}/{verb}", sb(id)), None, wait)?;
    let rows = vec![
        ("id".to_string(), text(&v, "id").to_string()),
        ("state".into(), state_badge(&v)),
    ];
    Ok(Done::kv(rows, v))
}

fn resume(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let id = &o.pos[0];
    let (_, v) = c
        .api
        .call("POST", &format!("{}/resume", sb(id)), None, LONG_WAIT)?;
    if o.flag("--wait") {
        let rid = text(&v, "id");
        return Ok(show_sandbox(wait_running(
            &c.api,
            if rid.is_empty() { id.as_str() } else { rid },
            RUNNING_WAIT,
            None,
        )?));
    }
    let rows = vec![
        ("id".to_string(), text(&v, "id").to_string()),
        ("state".into(), state_badge(&v)),
    ];
    Ok(Done::kv(rows, v))
}

fn destroy(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let mut path = sb(&o.pos[0]);
    if o.flag("--force") {
        path.push_str("?force=true");
    }
    let (_, v) = c.api.call("DELETE", &path, None, LONG_WAIT)?;
    let rows = vec![
        ("id".to_string(), text(&v, "id").to_string()),
        ("state".into(), state_badge(&v)),
    ];
    Ok(Done::kv(rows, v))
}

/// The states `bulk-kill --state` takes.
const STATES: [&str; 5] = ["starting", "running", "stopping", "stopped", "failed"];

/// Exit 1 when a sandbox that should have gone is still there.
fn bulk_kill(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let given = o.values("--label");
    if given.is_empty() {
        let spec = args::SPECS.iter().find(|s| s.name == "bulk-kill");
        let usage = spec.map(|s| s.usage).unwrap_or("");
        return Err(Fail::usage("bad_args", format!("usage: {usage}")));
    }
    let labels = pairs("--label", given)?;
    // Two values for one key: whichever was dropped, the wrong sandboxes could go.
    if let Some(kv) = given.iter().find(|kv| {
        kv.split_once('=')
            .is_some_and(|(k, v)| labels.get(k).is_some_and(|x| x != v))
    }) {
        return Err(Fail::usage(
            "bad_value",
            format!("--label {kv}: another value for the same key"),
        ));
    }
    let states = o.values("--state");
    if let Some(s) = states.iter().find(|s| !STATES.contains(&s.as_str())) {
        return Err(Fail::usage(
            "bad_value",
            format!("--state {s}: expected {}", STATES.join("|")),
        ));
    }
    let mut body = json!({"labels": labels, "dry_run": o.flag("--dry-run"), "force": o.flag("--force")});
    if !states.is_empty() {
        body["states"] = json!(states);
    }
    let (_, v) = c
        .api
        .call("POST", "/v1/sandboxes/bulk-kill", Some(&body), LONG_WAIT)?;
    let Some(failed) = v["failed_count"].as_u64() else {
        return Err(Fail::general(
            "bad_response",
            "bulk-kill answered without its counts",
        ));
    };
    let mut sums = vec![];
    let gone = if v["dry_run"].as_bool() == Some(true) {
        sums.push(("dry_run".to_string(), "true".to_string()));
        "would_kill"
    } else {
        "killed"
    };
    sums.push(("matched".into(), out::scalar(&v["matched"])));
    for list in [gone, "skipped", "failed"] {
        sums.push((list.into(), out::scalar(&v[format!("{list}_count")])));
    }
    let mut rows: Vec<Vec<String>> = vec![];
    for (list, why) in [(gone, ""), ("skipped", "reason"), ("failed", "code")] {
        for x in v[list].as_array().into_iter().flatten() {
            rows.push(vec![
                x.as_str().unwrap_or_else(|| text(x, "id")).to_string(),
                list.to_string(),
                text(x, why).to_string(),
                text(x, "state").to_string(),
                text(x, "name").to_string(),
            ]);
        }
    }
    let mut human = out::kv(&sums);
    if !rows.is_empty() {
        human.push_str(&out::table(&["ID", "RESULT", "REASON", "STATE", "NAME"], &rows));
    }
    Ok(Done::Show {
        human,
        json: v,
        code: if failed > 0 { EXIT_GENERAL } else { 0 },
    })
}

fn persist(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let on = match o.pos.get(1).map(String::as_str) {
        None | Some("on") => true,
        Some("off") => false,
        Some(x) => return Err(Fail::usage("bad_value", format!("{x}: on|off"))),
    };
    let (_, v) = c.api.call(
        "PATCH",
        &sb(&o.pos[0]),
        Some(&json!({ "persistent": on })),
        LONG_WAIT,
    )?;
    Ok(show_sandbox(v))
}

fn short_sha(v: &Value) -> String {
    v.as_str()
        .map(|s| s.chars().take(12).collect())
        .unwrap_or_default()
}

fn rebase(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let to = o
        .value("--to")
        .ok_or_else(|| Fail::usage("bad_args", "rebase needs --to <BASE>"))?;
    let mode = if o.flag("--in-place") {
        "in_place"
    } else {
        "workspace_only"
    };
    let (_, v) = c.api.call(
        "POST",
        &format!("{}/rebase", sb(&o.pos[0])),
        Some(&json!({"target_base": to, "mode": mode})),
        LONG_WAIT,
    )?;
    let rows = vec![
        ("id".to_string(), text(&v, "id").to_string()),
        ("state".into(), state_badge(&v)),
        ("mode".into(), v["mode"].as_str().unwrap_or(mode).to_string()),
        ("base".into(), base_of(&v).to_string()),
        ("base_sha256".into(), short_sha(&v["base_sha256"])),
        ("previous_base".into(), text(&v, "previous_base").to_string()),
        ("previous_sha256".into(), short_sha(&v["previous_base_sha256"])),
    ];
    Ok(Done::kv(rows, v))
}

fn export(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let id = &o.pos[0];
    let to_stdout = o.value("--output") == Some("-");
    if to_stdout && term::isatty(1) {
        return Err(Fail::usage(
            "stdout_is_terminal",
            "-o - writes binary tar.zst; redirect stdout",
        ));
    }
    let mut body = json!({ "format": "tar.zst" });
    if let Some(p) = o.value("--path") {
        body["path"] = json!(p);
    }
    let file = o
        .value("--output")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{}-export.tar.zst", id.replace(['/', '\\'], "_")));
    let st = c
        .api
        .stream(
            "POST",
            &format!("{}/export", sb(id)),
            Some(&body),
            "application/zstd",
            LONG_WAIT,
        )?
        .ok()?;
    let mut src = st.body;
    let broke = |e: std::io::Error| Fail::general("export_failed", format!("the export stream broke: {e}"));
    if to_stdout {
        let mut so = std::io::stdout().lock();
        std::io::copy(&mut src, &mut so).map_err(broke)?;
        so.flush().map_err(broke)?;
        return Ok(Done::Exit(0));
    }
    // Into `<file>.partial`, renamed once whole: a broken export never leaves a truncated archive under the name.
    let partial = format!("{file}.partial");
    let r = (|| -> Result<u64, Fail> {
        let local = |e: std::io::Error| Fail::general("local_io", format!("{partial}: {e}"));
        let mut f = std::fs::File::create(&partial).map_err(local)?;
        let n = std::io::copy(&mut src, &mut f).map_err(broke)?;
        f.sync_all().map_err(local)?;
        std::fs::rename(&partial, &file).map_err(local)?;
        Ok(n)
    })();
    let n = match r {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&partial);
            return Err(e);
        }
    };
    let rows = vec![
        ("path".to_string(), file.clone()),
        ("bytes".into(), n.to_string()),
        ("format".into(), "tar.zst".into()),
    ];
    Ok(Done::kv(
        rows,
        json!({"id": id, "path": file, "bytes": n, "format": "tar.zst"}),
    ))
}

fn cp_cmd(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let (a, b) = (&o.pos[0], &o.pos[1]);
    match (cp::remote(a), cp::remote(b)) {
        (Some((id, path)), None) => {
            let done = cp::download(&c.api, id, path, Path::new(b))?;
            // Where it actually landed (#673 M2): LOCAL_DIR/<name> for a named remote path, LOCAL_DIR itself for the
            // whole workspace.
            let landed = landed_dest(path, b);
            Ok(Done::kv(
                vec![
                    ("direction".to_string(), "download".to_string()),
                    ("dest".into(), landed.clone()),
                    ("files".into(), done.files.to_string()),
                    ("bytes".into(), done.bytes.to_string()),
                    ("skipped".into(), done.skipped.to_string()),
                ],
                done.json("download", &landed),
            ))
        }
        (None, Some((id, dest))) => {
            let done = cp::upload(&c.api, Path::new(a), id, dest)?;
            let shown = format!("{id}:{dest}");
            Ok(Done::kv(
                vec![
                    ("direction".to_string(), "upload".to_string()),
                    ("dest".into(), shown.clone()),
                    ("files".into(), done.files.to_string()),
                    ("bytes".into(), done.bytes.to_string()),
                    ("skipped".into(), done.skipped.to_string()),
                ],
                done.json("upload", &shown),
            ))
        }
        _ => Err(Fail::usage(
            "bad_args",
            "exactly one side must be <ID|NAME>:<PATH>; write a local path with a colon as ./a:b",
        )),
    }
}

/// The local path a download of `remote_path` into `local_dir` lands at.
pub fn landed_dest(remote_path: &str, local_dir: &str) -> String {
    match cp::requested_name(remote_path) {
        Some(name) => Path::new(local_dir).join(name).display().to_string(),
        None => local_dir.to_string(),
    }
}

fn bases(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let action = o.pos.first().map(String::as_str).unwrap_or("list");
    if action != "build" {
        let stray = bases_build::OPTIONS.iter().find(|f| o.flag(f));
        if let Some(f) = stray {
            return Err(Fail::usage(
                "bad_args",
                format!("{f} is an option of bases build"),
            ));
        }
        if let Some(x) = o.pos.get(1) {
            return Err(Fail::usage("bad_args", format!("bases {action} takes no {x:?}")));
        }
    }
    match action {
        "build" => bases_build::build(&c.api, o),
        "list" => {
            let (_, v) = c.api.call("GET", "/v1/bases", None, CALL_WAIT)?;
            let size = |x: &Value| {
                x["size_bytes"]
                    .as_u64()
                    .or(x["bytes"].as_u64())
                    .map(out::bytes)
                    .unwrap_or_default()
            };
            let join = |x: &Value| {
                x.as_array()
                    .map(|a| a.iter().map(out::scalar).collect::<Vec<_>>().join(","))
                    .unwrap_or_default()
            };
            let mut rows: Vec<Vec<String>> = Vec::new();
            for b in v["bases"].as_array().into_iter().flatten() {
                rows.push(vec![
                    "alias".into(),
                    text(b, "name").to_string(),
                    short_sha(&b["sha256"]),
                    size(b),
                    join(&b["pinned_by"]),
                ]);
            }
            for p in v["pinned_store"].as_array().into_iter().flatten() {
                rows.push(vec![
                    "store".into(),
                    join(&p["aliases"]),
                    short_sha(&p["sha256"]),
                    size(p),
                    join(&p["pinned_by"]),
                ]);
            }
            // Only a host with bases built from images has the column.
            let mut head = vec!["KIND", "NAME", "SHA256", "SIZE", "PINNED_BY"];
            let all = [&v["bases"], &v["pinned_store"]];
            let sources: Vec<String> = all
                .iter()
                .filter_map(|l| l.as_array())
                .flatten()
                .map(bases_build::source_cell)
                .collect();
            if sources.iter().any(|s| !s.is_empty()) {
                head.push("SOURCE");
                for (r, s) in rows.iter_mut().zip(sources) {
                    r.push(s);
                }
            }
            Ok(Done::Show {
                human: out::table(&head, &rows),
                json: v,
                code: 0,
            })
        }
        "gc" => {
            let (_, v) = c.api.call("DELETE", "/v1/bases/gc", None, LONG_WAIT)?;
            let removed = v["removed"].as_array().map(Vec::len).unwrap_or(0);
            let rows = vec![
                ("removed".to_string(), removed.to_string()),
                (
                    "freed".into(),
                    v["freed_bytes"].as_u64().map(out::bytes).unwrap_or_default(),
                ),
                ("kept".into(), out::scalar(&v["kept"])),
            ];
            Ok(Done::kv(rows, v))
        }
        other => Err(Fail::usage("bad_args", format!("bases {other}: list|gc|build"))),
    }
}

fn warm(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let action = o.pos.first().map(String::as_str).unwrap_or("list");
    let want = |ok: bool| {
        if ok {
            Ok(())
        } else {
            let usage = args::SPECS
                .iter()
                .find(|s| s.name == "warm")
                .map(|s| s.usage)
                .unwrap_or("");
            Err(Fail::usage("bad_args", format!("usage: {usage}")))
        }
    };
    match action {
        "list" => {
            want(o.pos.len() <= 1)?;
            let mut all: Vec<Value> = Vec::new();
            let mut cursor: Option<String> = None;
            for _ in 0..MAX_PAGES {
                let mut path = "/v1/warm-bases?limit=500".to_string();
                if let Some(cur) = &cursor {
                    path.push_str(&format!("&cursor={}", segment(cur)));
                }
                let (_, v) = c.api.call("GET", &path, None, CALL_WAIT)?;
                all.extend(v["bases"].as_array().cloned().unwrap_or_default());
                cursor = v["next"].as_str().map(str::to_owned);
                if cursor.is_none() {
                    break;
                }
            }
            let rows: Vec<Vec<String>> = all
                .iter()
                .map(|w| {
                    vec![
                        text(w, "name").to_string(),
                        text(w, "base_image").to_string(),
                        w["compressed_bytes"].as_u64().map(out::bytes).unwrap_or_default(),
                        w["saved_at"]
                            .as_i64()
                            .map(|t| out::age(out::now() - t))
                            .unwrap_or_default(),
                    ]
                })
                .collect();
            Ok(Done::Show {
                human: out::table(&["NAME", "BASE", "SIZE", "SAVED"], &rows),
                json: json!({ "bases": all }),
                code: 0,
            })
        }
        "save" => {
            want(o.pos.len() == 3)?;
            let mut body = json!({"name": o.pos[2], "sandbox_id": o.pos[1]});
            if o.flag("--replace") {
                body["replace"] = json!(true);
            }
            if o.flag("--allow-slow-freeze") {
                body["allow_slow_freeze"] = json!(true);
            }
            let (_, v) = c.api.call("POST", "/v1/warm-bases", Some(&body), LONG_WAIT)?;
            let mut rows = vec![("name".to_string(), o.pos[2].clone())];
            if let Some(m) = v.as_object() {
                for (k, x) in m {
                    if k != "name" && !x.is_object() && !x.is_array() {
                        rows.push((k.clone(), out::scalar(x)));
                    }
                }
            }
            Ok(Done::kv(rows, v))
        }
        "delete" => {
            want(o.pos.len() == 2)?;
            let (_, v) = c.api.call(
                "DELETE",
                &format!("/v1/warm-bases/{}", segment(&o.pos[1])),
                None,
                CALL_WAIT,
            )?;
            let rows = vec![
                ("name".to_string(), o.pos[1].clone()),
                ("state".into(), out::scalar(&v["state"])),
                ("existed".into(), out::scalar(&v["existed"])),
            ];
            Ok(Done::kv(rows, v))
        }
        other => Err(Fail::usage("bad_args", format!("warm {other}: list|save|delete"))),
    }
}

/// `--ttl`: plain seconds, or a number with one of `s`, `m`, `h`, `d`, `w`.
fn ttl_seconds(s: &str) -> Result<u64, Fail> {
    let digits = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &s[digits.len()..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => 0,
    };
    Some(digits)
        .filter(|d| unit > 0 && !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|d| d.parse::<u64>().ok())
        .and_then(|n| n.checked_mul(unit))
        .ok_or_else(|| {
            Fail::usage(
                "bad_value",
                format!("--ttl {s}: expected SECONDS, 30m, 24h or 7d"),
            )
        })
}

/// The id of a token to revoke. A whole `hsbx_tok_<id>_<secret>` is taken for its id: the secret never leaves this
/// process, and what is neither is not echoed.
fn token_id(s: &str) -> Result<String, Fail> {
    let hex = match s.strip_prefix("hsbx_tok_") {
        Some(rest) => rest.split('_').next(),
        None => s.strip_prefix("tok_"),
    };
    hex.filter(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
    .map(|h| format!("tok_{h}"))
    .ok_or_else(|| {
        Fail::usage(
            "bad_value",
            "TOKEN_ID must be tok_<16 hex> (see hsbx token ls --all)",
        )
    })
}

fn scopes_cell(v: &Value) -> String {
    v["scopes"]
        .as_array()
        .map(|a| a.iter().map(out::scalar).collect::<Vec<_>>().join(","))
        .unwrap_or_default()
}

/// How long until a token expires (`never`; `-` once it has).
fn expires_cell(v: &Value, now: i64) -> String {
    match v["expires_at"].as_i64() {
        None => "never".into(),
        Some(t) if t > now => out::age(t - now),
        Some(_) => String::new(),
    }
}

fn token_status(v: &Value, now: i64) -> &'static str {
    if !v["revoked_at"].is_null() {
        "revoked"
    } else if v["expires_at"].as_i64().is_some_and(|t| t <= now) {
        "expired"
    } else {
        "active"
    }
}

fn token(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let action = o.pos.first().map(String::as_str).unwrap_or("ls");
    let usage = || {
        let spec = args::SPECS.iter().find(|s| s.name == "token");
        Fail::usage(
            "bad_args",
            format!("usage: {}", spec.map(|s| s.usage).unwrap_or("")),
        )
    };
    // Each action takes its own options only: a stray one (say `--sandbox` on `ls`) is a mistake to report.
    let (args, takes): (usize, &[&str]) = match action {
        "ls" | "list" => (1, &["--all"]),
        "create" => (
            1,
            &[
                "--name",
                "--scope",
                "--sandbox",
                "--label",
                "--ttl",
                "--never-expires",
            ],
        ),
        "revoke" => (2, &[]),
        // Not echoed: it may be a token given without a verb.
        _ => return Err(usage()),
    };
    if o.pos.len().max(1) != args || o.flags.keys().any(|k| !takes.contains(k)) {
        return Err(usage());
    }
    match action {
        "create" => token_create(c, o, usage),
        "revoke" => {
            let id = token_id(&o.pos[1])?;
            let (_, v) = c
                .api
                .call("DELETE", &format!("/v1/tokens/{id}"), None, CALL_WAIT)?;
            let rows = vec![("id".to_string(), id), ("state".into(), out::scalar(&v["state"]))];
            Ok(Done::kv(rows, v))
        }
        _ => {
            let path = if o.flag("--all") {
                "/v1/tokens?include_revoked=true"
            } else {
                "/v1/tokens"
            };
            let (_, v) = c.api.call("GET", path, None, CALL_WAIT)?;
            let now = out::now();
            let rows: Vec<Vec<String>> = v["tokens"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| {
                    vec![
                        text(t, "id").to_string(),
                        token_status(t, now).to_string(),
                        scopes_cell(t),
                        text(t, "sandbox_id").to_string(),
                        pairs_cell(&t["label_selector"]),
                        expires_cell(t, now),
                        t["last_used_at"]
                            .as_i64()
                            .map(|x| out::age(now - x))
                            .unwrap_or_default(),
                        text(t, "name").to_string(),
                    ]
                })
                .collect();
            let head = [
                "ID", "STATUS", "SCOPES", "SANDBOX", "LABELS", "EXPIRES", "USED", "NAME",
            ];
            Ok(Done::Show {
                human: out::table(&head, &rows),
                json: v,
                code: 0,
            })
        }
    }
}

fn token_create(c: &Ctx, o: &Opts, usage: impl Fn() -> Fail) -> Result<Done, Fail> {
    let scopes: Vec<&str> = o
        .values("--scope")
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let name = o.value("--name").ok_or_else(&usage)?;
    if scopes.is_empty() {
        return Err(usage());
    }
    let mut body = json!({"name": name, "scopes": scopes});
    if let Some(s) = o.value("--sandbox") {
        body["sandbox_id"] = json!(s);
    }
    let labels = pairs("--label", o.values("--label"))?;
    if !labels.is_empty() {
        body["label_selector"] = json!(labels);
    }
    match (o.value("--ttl"), o.flag("--never-expires")) {
        (Some(_), true) => {
            return Err(Fail::usage(
                "bad_args",
                "--ttl and --never-expires exclude each other",
            ))
        }
        (Some(t), false) => body["ttl_s"] = json!(ttl_seconds(t)?),
        (None, true) => body["never_expires"] = json!(true),
        (None, false) => {}
    }
    let (_, v) = c.api.call("POST", "/v1/tokens", Some(&body), CALL_WAIT)?;
    if text(&v, "token").is_empty() {
        return Err(Fail::general(
            "bad_response",
            "token create answered without a token",
        ));
    }
    let rows = vec![
        ("id".to_string(), text(&v, "id").to_string()),
        ("name".into(), text(&v, "name").to_string()),
        ("scopes".into(), scopes_cell(&v)),
        ("sandbox".into(), text(&v, "sandbox_id").to_string()),
        ("labels".into(), pairs_cell(&v["label_selector"])),
        ("expires".into(), expires_cell(&v, out::now())),
        ("token".into(), text(&v, "token").to_string()),
    ];
    Ok(Done::kv(rows, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_lifetimes_and_ids() {
        for (s, want) in [
            ("3600", 3600),
            ("90s", 90),
            ("30m", 1800),
            ("24h", 86_400),
            ("7d", 604_800),
            ("2w", 1_209_600),
        ] {
            assert_eq!(ttl_seconds(s).unwrap(), want, "{s}");
        }
        for s in [
            "",
            "h",
            "1y",
            "1hh",
            "-1",
            "1.5h",
            "1 h",
            "h1",
            "99999999999999999999h",
            "99999999999999999w",
        ] {
            assert_eq!(ttl_seconds(s).unwrap_err().code, "bad_value", "{s:?}");
        }
        let hex = "ab".repeat(8);
        let secret = "cd".repeat(32);
        let id = format!("tok_{hex}");
        assert_eq!(token_id(&id).unwrap(), id);
        assert_eq!(token_id(&format!("hsbx_tok_{hex}_{secret}")).unwrap(), id);
        for bad in [
            secret.clone(),
            format!("tok_{secret}"),
            format!("hsbx_tok_{secret}"),
            "../bases/gc".into(),
        ] {
            let f = token_id(&bad).unwrap_err();
            assert_eq!(f.exit, 2);
            assert!(!f.message.contains(&bad), "{}", f.message);
        }
        let t = json!({"expires_at": 100, "revoked_at": null});
        assert_eq!(
            (token_status(&t, 99), token_status(&t, 100)),
            ("active", "expired")
        );
        assert_eq!(
            (expires_cell(&t, 40), expires_cell(&t, 100)),
            ("1m00s".into(), String::new())
        );
        assert_eq!(expires_cell(&json!({"expires_at": null}), 1), "never");
        assert_eq!(
            token_status(&json!({"expires_at": 100, "revoked_at": 5}), 200),
            "revoked"
        );
    }

    #[test]
    fn smoke_judges_isolation() {
        let good = "kernel=6.18.67\nprobe 169.254.169.254:80 blocked\nprobe 192.168.0.1:80 blocked\n\
                    probe 10.0.0.1:80 blocked\nprobe 100.100.100.100:80 blocked\nprobe 10.200.0.1:22 blocked\n";
        let (k, n, p) = judge_smoke(good);
        assert_eq!((k.as_deref(), n, p.len()), (Some("6.18.67"), 5, 0));
        let leak = good.replace("192.168.0.1:80 blocked", "192.168.0.1:80 connected");
        let (_, n, p) = judge_smoke(&leak);
        assert_eq!(n, 4);
        assert_eq!(p, vec!["192.168.0.1:80 reachable".to_string()]);
        // A probe that never ran is a failure, not a pass.
        let (_, _, p) = judge_smoke("kernel=6.1\nprobe 169.254.169.254:80 blocked\n");
        assert_eq!(p.len(), 3, "{p:?}");
        let (k, _, _) = judge_smoke("kernel=\n");
        assert_eq!(k, None);
        let s = smoke_script();
        for a in SMOKE_PROBES {
            assert!(s.contains(&format!("{a}:80")), "{s}");
        }
        assert!(s.contains("timeout 2 bash -c"));
        assert!(s.contains("command -v timeout"));
    }

    #[test]
    fn smoke_probe_errors_are_not_blocked() {
        // #691 M12: no `timeout` in the base (127) or a probe that could not run is an error, not isolation.
        let out = "kernel=6.18.67\nmissing timeout\nprobe 169.254.169.254:80 error 127\n\
                   probe 192.168.0.1:80 blocked\nprobe 10.0.0.1:80 error 126\nprobe 100.100.100.100:80 blocked\n";
        let (_, n, p) = judge_smoke(out);
        assert_eq!(n, 2);
        assert_eq!(
            p,
            vec![
                "the base has no timeout: isolation cannot be probed".to_string(),
                "169.254.169.254:80 not probed (exit 127)".to_string(),
                "10.0.0.1:80 not probed (exit 126)".to_string(),
            ]
        );
    }

    #[test]
    fn cp_reports_where_a_download_landed() {
        assert_eq!(landed_dest("src", "out"), "out/src");
        assert_eq!(landed_dest("/workspace/a/b.txt", "/tmp/o"), "/tmp/o/b.txt");
        assert_eq!(landed_dest("a/b/", "o"), "o/b");
        assert_eq!(landed_dest("", "o"), "o");
        assert_eq!(landed_dest(".", "o"), "o");
        assert_eq!(landed_dest("/", "o"), "o");
    }

    #[test]
    fn sandbox_rows_show_badges() {
        let v = json!({"id": "sbx_1", "name": "dev", "state": "stopped", "needs_fsck": true, "persistent": true,
            "image": "generic", "vcpu": 2, "mem_gb": 2.0, "disk_gb": 10, "up_s": 0, "labels": {"env": "dev"}});
        let rows: BTreeMap<String, String> = sandbox_rows(&v).into_iter().collect();
        assert_eq!(rows["state"], "stopped/fsck");
        assert_eq!(rows["mode"], "persistent");
        assert_eq!(rows["mem"], "2.0GiB");
        assert_eq!(rows["disk"], "10.0GiB");
        assert_eq!(rows["labels"], "env=dev");
        assert_eq!(rows["age"], "-");
        assert_eq!(mode(&json!({"state": "running"})), "ephemeral");
    }

    #[test]
    fn create_bodies_only_carry_what_was_given() {
        let o = Opts::default();
        assert_eq!(create_body(&o, false, None).unwrap(), json!({"image": "generic"}));
        let mut o = Opts::default();
        o.flags.insert("--from", vec!["warm1".into()]);
        o.flags.insert("--mem", vec!["4096".into()]);
        o.flags.insert("--label", vec!["a=b".into()]);
        assert_eq!(
            create_body(&o, true, Some("dev")).unwrap(),
            json!({"image": "warm1", "warm_only": true, "name": "dev", "mem_mib": 4096, "persistent": true,
                   "labels": {"a": "b"}})
        );
        o.flags.insert("--vcpu", vec!["two".into()]);
        assert_eq!(create_body(&o, false, None).unwrap_err().code, "bad_value");
        assert_eq!(pairs("--env", &["novalue".into()]).unwrap_err().exit, 2);
    }
}
