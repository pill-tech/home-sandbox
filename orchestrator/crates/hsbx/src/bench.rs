//! `hsbx bench`: end-to-end timings of real sandboxes against a live daemon (docs/benchmarks.md). Every create here is
//! a cold kernel boot, and every report says so (`boot_mode`): nothing is restored from a memory snapshot or claimed
//! from a pool. "Ready" is the daemon's `running`; "first command" is a command that really ran and exited 0.
//!
//! The suites run on their own thread while the calling one watches for signals, so SIGINT / SIGTERM / SIGHUP always
//! reach the cleanup, whatever request is in flight. Cleanup destroys what the run created (by id) and whatever else
//! carries the run's label (a create whose answer was lost). The label is checked again here before anything is
//! destroyed: a daemon that ignores the filter answers with every sandbox it has.

use crate::args::Opts;
use crate::cli::{pick_base, sb, state, text, CALL_WAIT, DEFAULT_BASE, MAX_PAGES};
use crate::exec::{self, ExecReq, Sink};
use crate::fail::{Fail, EXIT_GENERAL};
use crate::http::{one_line, segment, Api};
use crate::out::{self, Done};
use crate::term::SigPipe;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const SCHEMA_VERSION: u32 = 1;
pub const BOOT_MODE: &str = "cold_kernel_boot";
pub const QUANTILE_METHOD: &str = "nearest_rank";
/// The label every sandbox of a run carries; its value is the run's id.
pub const LABEL: &str = "hsbx_bench";

const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Longest wait for one state change (`running`, `stopped`).
const STATE_WAIT: Duration = Duration::from_secs(180);
const PROBE_TIMEOUT_S: u64 = 30;
const ACTIVE_TIMEOUT_S: u64 = 300;
/// Between the last guest's work and the `MemAvailable` reading.
const SETTLE: Duration = Duration::from_secs(2);
/// The daemon *stops* a sandbox past its TTL: the backstop when this process is killed outright.
const TTL_S: u64 = 600;
/// Requests in flight at once for `--active-cmd` and teardown.
const FAN_OUT: usize = 8;
/// How long an interrupted run waits for the requests in flight before it cleans up.
const HALT_GRACE: Duration = Duration::from_secs(10);
const CLEANUP_ROUNDS: usize = 5;

const LIFECYCLE_METRICS: &[&str] = &[
    "create_api_ms",
    "ready_ms",
    "first_command_ms",
    "exec_only_ms",
    "stop_ms",
    "resume_ready_ms",
    "resume_first_command_ms",
    "destroy_ms",
];
const BOOT_METRICS: &[&str] = &["create_api_ms", "ready_ms", "first_command_ms"];
const STATS: [&str; 6] = ["min", "p50", "p95", "p99", "max", "mean"];

// ---------------------------------------------------------------------------------------------------------------
// Statistics.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Quantiles {
    pub n: usize,
    pub min: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    pub mean: f64,
}

/// Nearest-rank quantiles: `p` is the sample at rank `ceil(p/100 * n)` of the sorted samples, so always a value that
/// was measured. `None` without samples.
pub fn quantiles(samples: &[f64]) -> Option<Quantiles> {
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    // Integer arithmetic: 0.95 * n in floating point can land just past a whole rank.
    let rank = |p: usize| s[(p * n).div_ceil(100).max(1) - 1];
    Some(Quantiles {
        n,
        min: *s.first()?,
        p50: rank(50),
        p95: rank(95),
        p99: rank(99),
        max: *s.last()?,
        mean: s.iter().sum::<f64>() / n as f64,
    })
}

impl Quantiles {
    fn json(&self) -> Value {
        json!({"n": self.n, "min": round(self.min), "p50": round(self.p50), "p95": round(self.p95),
            "p99": round(self.p99), "max": round(self.max), "mean": round(self.mean)})
    }
}

/// Three decimals: microseconds, for a value in milliseconds.
fn round(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

/// `n` VMs in `wall_ms`, per second.
fn rate(n: usize, wall_ms: f64) -> Option<f64> {
    (n > 0 && wall_ms > 0.0).then(|| round(n as f64 * 1000.0 / wall_ms))
}

/// Usable VMs per second over the first and the last quarter (rounded up) of a sequential ramp, given each VM's
/// `(launched, usable)` in milliseconds since the ramp began, in launch order.
pub fn quartile_rates(spans: &[(f64, f64)]) -> (Option<f64>, Option<f64>) {
    let k = spans.len().div_ceil(4);
    let of = |q: &[(f64, f64)]| match (q.first(), q.last()) {
        (Some(a), Some(b)) => rate(q.len(), b.1 - a.0),
        _ => None,
    };
    (of(&spans[..k]), of(&spans[spans.len() - k..]))
}

// ---------------------------------------------------------------------------------------------------------------
// Configuration.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Config {
    suites: Vec<&'static str>,
    base: Option<String>,
    vcpu: u32,
    mem_mib: u32,
    disk_gib: u32,
    iterations: usize,
    concurrency: usize,
    density_count: usize,
    active_cmd: Option<String>,
    keep_on_error: bool,
}

fn ranged(o: &Opts, flag: &str, default: u32, max: u32) -> Result<u32, Fail> {
    let n = o.number::<u32>(flag)?.unwrap_or(default);
    if (1..=max).contains(&n) {
        return Ok(n);
    }
    let range = if max == u32::MAX {
        "at least 1".to_string()
    } else {
        format!("1..={max}")
    };
    Err(Fail::usage("bad_value", format!("{flag} {n}: expected {range}")))
}

fn config(o: &Opts) -> Result<Config, Fail> {
    let suites = match o.value("--suite").unwrap_or("lifecycle") {
        "lifecycle" => vec!["lifecycle"],
        "burst" => vec!["burst"],
        "density" => vec!["density"],
        "all" => vec!["lifecycle", "burst", "density"],
        other => {
            return Err(Fail::usage(
                "bad_value",
                format!("--suite {other}: lifecycle|burst|density|all"),
            ))
        }
    };
    let active_cmd = o.value("--active-cmd").map(str::to_owned);
    if active_cmd.as_deref().is_some_and(|c| c.trim().is_empty()) {
        return Err(Fail::usage("bad_value", "--active-cmd is empty"));
    }
    if active_cmd.is_some() && !suites.contains(&"density") {
        return Err(Fail::usage(
            "bad_args",
            "--active-cmd needs --suite density or all",
        ));
    }
    Ok(Config {
        suites,
        base: o.value("--base").map(str::to_owned),
        vcpu: ranged(o, "--vcpu", 2, u32::MAX)?,
        mem_mib: ranged(o, "--mem", 2048, u32::MAX)?,
        disk_gib: ranged(o, "--disk", 16, u32::MAX)?,
        iterations: ranged(o, "--iterations", 10, 200)? as usize,
        concurrency: ranged(o, "--concurrency", 8, 128)? as usize,
        density_count: ranged(o, "--density-count", 10, 256)? as usize,
        active_cmd,
        keep_on_error: o.flag("--keep-on-error"),
    })
}

/// `bench_<unix seconds>_<8 hex>`: valid as a label value, unique per run.
fn run_id() -> Result<String, Fail> {
    let mut b = [0u8; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Fail::general("internal", format!("/dev/urandom: {e}")))?;
    Ok(format!("bench_{}_{:08x}", out::now(), u32::from_ne_bytes(b)))
}

// ---------------------------------------------------------------------------------------------------------------
// One run.
// ---------------------------------------------------------------------------------------------------------------

struct Run {
    api: Api,
    id: String,
    base: String,
    cfg: Config,
    /// Sandboxes created and not yet destroyed.
    live: Mutex<BTreeSet<String>>,
    /// Set on a signal: no new work.
    halt: AtomicBool,
}

/// One sandbox's row: its timings in the order taken, and what ended it early.
#[derive(Debug, Default)]
struct Row {
    sandbox: Option<String>,
    ms: Vec<(&'static str, f64)>,
    extra: Map<String, Value>,
    fail: Option<Fail>,
}

impl Row {
    fn get(&self, metric: &str) -> Option<f64> {
        self.ms.iter().find(|(k, _)| *k == metric).map(|(_, v)| *v)
    }

    fn json(&self, index: usize) -> Value {
        let mut m = Map::new();
        m.insert("index".into(), json!(index));
        m.insert("sandbox_id".into(), json!(self.sandbox));
        for (k, v) in &self.ms {
            m.insert((*k).into(), json!(round(*v)));
        }
        m.extend(self.extra.clone());
        m.insert("error".into(), json!(self.fail.as_ref().map(fail_json)));
        Value::Object(m)
    }
}

fn fail_json(f: &Fail) -> Value {
    json!({"code": f.code, "message": one_line(&f.message), "status": f.status})
}

/// Admission said no: a result to report, not a malfunction.
fn is_refusal(f: &Fail) -> bool {
    f.status == Some(503)
}

/// `{metric: quantiles}` over the rows that got as far as each metric (`null`: none did).
fn summary(rows: &[Row], metrics: &[&'static str]) -> Value {
    metrics
        .iter()
        .map(|m| {
            let v: Vec<f64> = rows.iter().filter_map(|r| r.get(m)).collect();
            (m.to_string(), json!(quantiles(&v).map(|q| q.json())))
        })
        .collect::<Map<_, _>>()
        .into()
}

/// The counts every suite reports, so nothing that went wrong hides behind the quantiles.
fn tally(suite: &mut Value, rows: &[Row]) {
    let mut by_code: BTreeMap<&str, usize> = BTreeMap::new();
    for f in rows.iter().filter_map(|r| r.fail.as_ref()) {
        *by_code.entry(f.code.as_str()).or_default() += 1;
    }
    let failed = rows.iter().filter(|r| r.fail.is_some()).count();
    let refused = rows
        .iter()
        .filter(|r| r.fail.as_ref().is_some_and(is_refusal))
        .count();
    suite["attempted"] = json!(rows.len());
    suite["succeeded"] = json!(rows.len() - failed);
    suite["refused_503"] = json!(refused);
    suite["errors"] = json!(failed - refused);
    suite["failures_by_code"] = json!(by_code);
    suite["raw"] = rows.iter().enumerate().map(|(i, r)| r.json(i)).collect();
}

/// The first malfunction among the rows, or a run where every create was refused (nothing was measured).
fn verdict(rows: &[Row]) -> Option<Fail> {
    let fails = || rows.iter().filter_map(|r| r.fail.as_ref());
    if let Some(f) = fails().find(|f| !is_refusal(f)) {
        return Some(f.clone());
    }
    let f = fails().next()?;
    (fails().count() == rows.len()).then(|| {
        Fail::general(
            "nothing_measured",
            format!("every create was refused: {}: {}", f.code, f.message),
        )
    })
}

/// A suite's report and its failure, if it had one.
type Suite = (Value, Option<Fail>);

impl Run {
    fn live(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.live.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn go_on(&self) -> Result<(), Fail> {
        if self.halt.load(Ordering::SeqCst) {
            return Err(Fail::general("interrupted", "the run was interrupted"));
        }
        Ok(())
    }

    /// Polls until the sandbox is in `want`. Any other settled state is a failure, not something to wait out.
    fn wait_state(&self, id: &str, want: &str) -> Result<Value, Fail> {
        let deadline = Instant::now() + STATE_WAIT;
        loop {
            self.go_on()?;
            let (_, v) = self.api.call("GET", &sb(id), None, CALL_WAIT)?;
            let s = state(&v);
            if s == want {
                return Ok(v);
            }
            if matches!(s, "failed" | "destroyed" | "stopped") {
                return Err(Fail::general(
                    "sandbox_failed",
                    format!("{id}: {s}: {}", text(&v, "error")),
                ));
            }
            if Instant::now() >= deadline {
                return Err(Fail::general(
                    "wait_timeout",
                    format!("{id}: {s} after {} s, expected {want}", STATE_WAIT.as_secs()),
                ));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    fn exec(&self, id: &str, cmd: &[&str], timeout_s: u64) -> Result<(), Fail> {
        self.go_on()?;
        let req = ExecReq {
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            timeout_s: Some(timeout_s),
            ..ExecReq::default()
        };
        let mut sink = Sink {
            out: &mut std::io::sink(),
            err: &mut std::io::sink(),
            warn: &mut |_, _| {},
        };
        match exec::exec(&self.api, id, &req, false, false, &mut sink)? {
            0 => Ok(()),
            code => Err(Fail::general(
                "command_failed",
                format!("{id}: the command exited {code}"),
            )),
        }
    }

    /// Creates one sandbox and runs its first command. Every timing counts from just before the create request.
    fn boot(&self, ttl_s: u64) -> Row {
        let mut row = Row::default();
        row.fail = self.boot_into(&mut row, ttl_s).err();
        row
    }

    fn boot_into(&self, row: &mut Row, ttl_s: u64) -> Result<(), Fail> {
        self.go_on()?;
        let body = json!({"image": self.base, "vcpu": self.cfg.vcpu, "mem_mib": self.cfg.mem_mib,
            "disk_gib": self.cfg.disk_gib, "ttl_s": ttl_s, "persistent": false, "labels": {LABEL: self.id}});
        let t = Instant::now();
        let (_, v) = self.api.call("POST", "/v1/sandboxes", Some(&body), CALL_WAIT)?;
        let created = ms(t);
        let id = text(&v, "id").to_string();
        if id.is_empty() {
            return Err(Fail::general("bad_response", "create answered without an id"));
        }
        self.live().insert(id.clone());
        row.sandbox = Some(id.clone());
        row.ms.push(("create_api_ms", created));
        self.wait_state(&id, "running")?;
        row.ms.push(("ready_ms", ms(t)));
        self.exec(&id, &["true"], PROBE_TIMEOUT_S)?;
        row.ms.push(("first_command_ms", ms(t)));
        Ok(())
    }

    /// Destroys one sandbox; already gone counts.
    fn destroy(&self, id: &str) -> Result<(), Fail> {
        match self.api.call("DELETE", &sb(id), None, CALL_WAIT) {
            Err(e) if e.status() != Some(404) => Err(e.into()),
            _ => {
                self.live().remove(id);
                Ok(())
            }
        }
    }

    /// Calls `f` for every item, [`FAN_OUT`] at a time; the answers in the items' order.
    fn fan_out<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
        let next = AtomicUsize::new(0);
        let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
        std::thread::scope(|s| {
            for _ in 0..FAN_OUT.min(items.len()) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(x) = items.get(i) else { break };
                    let r = f(x);
                    done.lock().unwrap_or_else(|p| p.into_inner()).push((i, r));
                });
            }
        });
        let mut done = done.into_inner().unwrap_or_else(|p| p.into_inner());
        done.sort_by_key(|(i, _)| *i);
        done.into_iter().map(|(_, r)| r).collect()
    }

    /// The end of a burst or density suite: its sandboxes go, unless they are kept for a look at what failed. What
    /// cannot be destroyed now is left to [`Run::cleanup`].
    fn teardown(&self, failed: bool) {
        if failed && self.cfg.keep_on_error {
            return;
        }
        let ids: Vec<String> = self.live().iter().cloned().collect();
        Self::fan_out(&ids, |id| {
            let _ = self.destroy(id);
        });
    }

    // ----- lifecycle -----

    fn lifecycle(&self) -> Suite {
        let mut rows = Vec::new();
        for _ in 0..self.cfg.iterations {
            let mut row = self.boot(TTL_S);
            if row.fail.is_none() {
                row.fail = self.cycle(&mut row).err();
            }
            let failed = row.fail.is_some();
            rows.push(row);
            if failed {
                break;
            }
        }
        // Here a refused create is a failure too: one sandbox at a time should always fit.
        let fail = rows.last().and_then(|r| r.fail.clone());
        let unclean = rows
            .iter()
            .filter(|r| r.extra.get("clean_stop") == Some(&json!(false)));
        let mut v = json!({"requested": self.cfg.iterations, "unclean_stops": unclean.count(),
            "summary": summary(&rows, LIFECYCLE_METRICS)});
        tally(&mut v, &rows);
        (v, fail)
    }

    /// The rest of a lifecycle iteration, after the first command.
    fn cycle(&self, row: &mut Row) -> Result<(), Fail> {
        let id = row.sandbox.clone().unwrap_or_default();
        let t = Instant::now();
        self.exec(&id, &["true"], PROBE_TIMEOUT_S)?;
        row.ms.push(("exec_only_ms", ms(t)));

        self.go_on()?;
        let t = Instant::now();
        let (_, v) = self
            .api
            .call("POST", &format!("{}/stop", sb(&id)), None, CALL_WAIT)?;
        if state(&v) != "stopped" {
            self.wait_state(&id, "stopped")?;
        }
        row.ms.push(("stop_ms", ms(t)));
        // A guest that did not power off in time was killed: its stop is no clean shutdown, and its resume includes a
        // disk check. Said in the row rather than averaged in unseen.
        let v = self.wait_state(&id, "stopped")?;
        row.extra.insert(
            "clean_stop".into(),
            json!(v["needs_fsck"].as_bool() != Some(true)),
        );

        let t = Instant::now();
        self.api
            .call("POST", &format!("{}/resume", sb(&id)), None, CALL_WAIT)?;
        self.wait_state(&id, "running")?;
        row.ms.push(("resume_ready_ms", ms(t)));
        self.exec(&id, &["true"], PROBE_TIMEOUT_S)?;
        row.ms.push(("resume_first_command_ms", ms(t)));

        let t = Instant::now();
        self.destroy(&id)?;
        row.ms.push(("destroy_ms", ms(t)));
        Ok(())
    }

    // ----- burst -----

    fn burst(self: &Arc<Self>) -> Suite {
        let n = self.cfg.concurrency;
        let barrier = Arc::new(Barrier::new(n));
        let threads: Vec<_> = (0..n)
            .map(|_| {
                let (run, barrier) = (self.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let start = Instant::now();
                    let row = run.boot(TTL_S);
                    (start, row, Instant::now())
                })
            })
            .collect();
        let mut rows = Vec::with_capacity(n);
        let mut span: Option<(Instant, Instant)> = None;
        for t in threads {
            match t.join() {
                Ok((start, row, end)) => {
                    span = Some(span.map_or((start, end), |(a, b)| (a.min(start), b.max(end))));
                    rows.push(row);
                }
                Err(_) => rows.push(Row {
                    fail: Some(Fail::general("internal", "a burst thread ended without a result")),
                    ..Row::default()
                }),
            }
        }
        let wall = span.map_or(0.0, |(a, b)| (b - a).as_secs_f64() * 1000.0);
        let usable = rows.iter().filter(|r| r.fail.is_none()).count();
        let mut v = json!({"concurrency": n, "batch_wall_ms": round(wall),
            "effective_vms_per_sec": rate(usable, wall), "summary": summary(&rows, BOOT_METRICS)});
        tally(&mut v, &rows);
        let fail = verdict(&rows);
        self.teardown(fail.is_some());
        (v, fail)
    }

    // ----- density -----

    fn health(&self) -> Result<Value, Fail> {
        Ok(self.api.call("GET", "/v1/health", None, CALL_WAIT)?.1)
    }

    /// Long enough for the whole ramp and every `--active-cmd`, so no VM is stopped while it is being counted.
    fn density_ttl(&self) -> u64 {
        let n = self.cfg.density_count;
        let active = match self.cfg.active_cmd {
            Some(_) => n.div_ceil(FAN_OUT) as u64 * ACTIVE_TIMEOUT_S,
            None => 0,
        };
        TTL_S + 10 * n as u64 + active
    }

    /// Whether a VM that booted still runs. One that does not (the host's OOM killer took its VMM, its guest powered
    /// off) must not count towards the density: the daemon only moves it to `stopped`.
    fn still_up(&self, id: &str) -> Result<(), Fail> {
        self.go_on()?;
        let lost = |why: String| Err(Fail::general("vm_lost", format!("{id}: {why}")));
        match self.api.call("GET", &sb(id), None, CALL_WAIT) {
            Ok((_, v)) if state(&v) == "running" => Ok(()),
            Ok((_, v)) => lost(format!("{}: {}", state(&v), text(&v, "error"))),
            Err(e) if e.status() == Some(404) => lost("destroyed".into()),
            Err(e) => Err(e.into()),
        }
    }

    fn density(&self) -> Suite {
        // An earlier suite's VMs may still be giving their memory back.
        std::thread::sleep(SETTLE);
        let before = match self.health() {
            Ok(h) => h,
            Err(f) => return (json!({"requested": self.cfg.density_count}), Some(f)),
        };
        let mut rows: Vec<Row> = Vec::new();
        let mut spans = Vec::new();
        let mut ramp_ended = "complete";
        let ramp = Instant::now();
        for _ in 0..self.cfg.density_count {
            let launched = ms(ramp);
            let mut row = self.boot(self.density_ttl());
            row.extra.insert("launched_at_ms".into(), json!(round(launched)));
            let ended = row.fail.as_ref().map(is_refusal);
            rows.push(row);
            match ended {
                None => spans.push((launched, ms(ramp))),
                // The host is full, or something broke: more launches would only repeat it.
                Some(refused) => {
                    ramp_ended = if refused { "refused" } else { "failed" };
                    break;
                }
            }
        }
        let ramp_wall = spans.last().map_or(0.0, |s| s.1);
        let booted: Vec<String> = rows
            .iter()
            .filter(|r| r.fail.is_none())
            .filter_map(|r| r.sandbox.clone())
            .collect();
        if let Some(cmd) = &self.cfg.active_cmd {
            let done = Self::fan_out(&booted, |id| self.exec(id, &["sh", "-c", cmd], ACTIVE_TIMEOUT_S));
            for (row, r) in rows.iter_mut().filter(|r| r.fail.is_none()).zip(done) {
                row.extra.insert("active_ok".into(), json!(r.is_ok()));
                row.fail = r.err();
            }
        }
        std::thread::sleep(SETTLE);
        let after = self.health();
        // Asked after the memory reading, so whatever counts as live was up when it was taken. A lost VM's row says so
        // even if its command had already failed: the loss is the cause.
        let mut live = Vec::with_capacity(booted.len());
        let up = Self::fan_out(&booted, |id| self.still_up(id));
        for (id, up) in booted.into_iter().zip(up) {
            match up {
                Ok(()) => live.push(id),
                Err(f) => {
                    let row = rows.iter_mut().find(|r| r.sandbox.as_ref() == Some(&id));
                    if let Some(row) = row {
                        row.fail = Some(f);
                    }
                }
            }
        }
        let vmm = if self.api.is_local() {
            vmm_memory(Path::new("/proc"), &live)
        } else {
            None
        };
        let fail = verdict(&rows).or_else(|| after.as_ref().err().cloned());
        let after = after.unwrap_or(Value::Null);
        let mem = |h: &Value| h["mem_available_mib"].as_i64();
        let delta = mem(&before).zip(mem(&after)).map(|(b, a)| b - a);
        let (first, last) = quartile_rates(&spans);
        let mut v = json!({
            "requested": self.cfg.density_count,
            "live": live.len(),
            "guest_mode": if self.cfg.active_cmd.is_some() { "active" } else { "idle" },
            "launch_mode": "sequential",
            "ramp_ended": ramp_ended,
            "ramp_wall_ms": round(ramp_wall),
            "vms_per_sec": rate(spans.len(), ramp_wall),
            "first_quartile_vms_per_sec": first,
            "last_quartile_vms_per_sec": last,
            "mem_avail_before_mib": mem(&before),
            "mem_avail_after_mib": mem(&after),
            "running_before": before["active_vms"],
            "running_after": after["active_vms"],
            "delta_mem_avail_mib": delta,
            "avg_mem_per_vm_mib": delta
                .filter(|_| !live.is_empty())
                .map(|d| round(d as f64 / live.len() as f64)),
            "vmm_memory": vmm,
            "summary": summary(&rows, BOOT_METRICS),
        });
        tally(&mut v, &rows);
        self.teardown(fail.is_some());
        (v, fail)
    }

    // ----- the whole run -----

    /// Every suite asked for, up to the first failure.
    fn suites(self: &Arc<Self>) -> (Map<String, Value>, Option<Fail>) {
        let mut done = Map::new();
        for &name in &self.cfg.suites {
            let (v, fail) = match name {
                "lifecycle" => self.lifecycle(),
                "burst" => self.burst(),
                _ => self.density(),
            };
            done.insert(name.into(), v);
            if fail.is_some() {
                return (done, fail);
            }
        }
        (done, None)
    }

    /// The sandboxes carrying this run's label, whatever the daemon's filter let through.
    fn labelled(&self) -> Result<Vec<String>, Fail> {
        let filter = segment(&format!("{LABEL}={}", self.id));
        let mut ids = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut path = format!("/v1/sandboxes?limit=500&label={filter}");
            if let Some(c) = &cursor {
                path.push_str(&format!("&cursor={}", segment(c)));
            }
            let (_, v) = self.api.call("GET", &path, None, CALL_WAIT)?;
            ids.extend(
                v["sandboxes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|s| s["labels"][LABEL].as_str() == Some(self.id.as_str()))
                    .map(|s| text(s, "id").to_string())
                    .filter(|id| !id.is_empty()),
            );
            cursor = v["next"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        Ok(ids)
    }

    /// Destroys everything the run still has. Done only once the daemon lists nothing with the run's label; else what
    /// is left, and why.
    fn cleanup(&self) -> Result<(), Fail> {
        let mut last = None;
        for round in 0..CLEANUP_ROUNDS {
            if round > 0 {
                std::thread::sleep(Duration::from_secs(1));
            }
            let listed = self.labelled();
            let clean = matches!(&listed, Ok(ids) if ids.is_empty());
            let mut ids = self.live().clone();
            match listed {
                Ok(l) => ids.extend(l),
                Err(f) => last = Some(f),
            }
            if clean && ids.is_empty() {
                return Ok(());
            }
            let ids: Vec<String> = ids.into_iter().collect();
            self.live().extend(ids.iter().cloned());
            for r in Self::fan_out(&ids, |id| self.destroy(id)) {
                if let Err(f) = r {
                    last = Some(f);
                }
            }
        }
        // The last round's deletes may have finished the job.
        if self.live().is_empty() && matches!(self.labelled(), Ok(l) if l.is_empty()) {
            return Ok(());
        }
        let why = last.map_or("still listed".into(), |f| format!("{}: {}", f.code, f.message));
        Err(Fail::general(
            "cleanup_failed",
            format!("label {LABEL}={}: {why}", self.id),
        ))
    }

    /// The end of a run: everything destroyed, or with `keep` nothing, and the ids of what stays. Those include a
    /// sandbox known only by its label, whose create answer was lost.
    fn finish(&self, keep: bool) -> (Vec<String>, Option<Fail>) {
        if !keep {
            return (Vec::new(), self.cleanup().err());
        }
        let mut kept = self.live().clone();
        let fail = match self.labelled() {
            Ok(ids) => {
                kept.extend(ids);
                None
            }
            Err(f) => Some(Fail::general(
                "list_failed",
                format!("label {LABEL}={}: {}: {}", self.id, f.code, f.message),
            )),
        };
        (kept.into_iter().collect(), fail)
    }
}

/// `f`'s result, from its own thread, while this one watches for signals. `Err`: the first signal, and where the result
/// still arrives. The default dispositions are back by then, so the next signal ends the process at once. (Signals
/// caught within one poll count as one: `timeout` sends its signal to the process and again to its group.)
fn watched<T: Send + 'static>(
    sigs: &mut Option<SigPipe>,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<Result<T, Fail>, (i32, mpsc::Receiver<T>)> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    loop {
        // Before the result: a signal caught as the previous step ended is answered here.
        if let Some(sig) = sigs.as_ref().and_then(|s| s.drain().first().copied()) {
            *sigs = None;
            return Err((sig, rx));
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(r) => return Ok(Ok(r)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let f = Fail::general("internal", "the bench thread ended without a result");
                return Ok(Err(f));
            }
        }
    }
}

/// Ends a run on a signal: `clean` does what cleanup is still due, and there is no report. The artifact goes first, so
/// a second signal during `clean` leaves no empty file either.
fn interrupted(
    run: &Run,
    as_json: bool,
    sig: i32,
    artifact: Option<Artifact>,
    clean: impl FnOnce() -> Option<Fail>,
) -> Fail {
    drop(artifact);
    out::warn(as_json, "interrupted", &format!("destroying {LABEL}={}", run.id));
    if let Some(f) = clean() {
        out::warn(as_json, &f.code, &f.message);
    }
    signalled(sig)
}

fn signalled(sig: i32) -> Fail {
    Fail::new(128 + sig, "interrupted", format!("signal {sig}"))
}

/// Resident (and, where readable, proportional) memory of the Firecracker processes of `ids` under `proc`; `None` when
/// none is visible (a remote daemon, a hidden `/proc`).
fn vmm_memory(proc: &Path, ids: &[String]) -> Option<Value> {
    let ids: BTreeSet<String> = ids.iter().map(|i| i.replace('_', "-")).collect();
    let field = |s: &str, key: &str| -> Option<u64> {
        s.lines()
            .find_map(|l| l.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    let (mut n, mut rss, mut pss) = (0u64, 0u64, Some(0u64));
    for e in std::fs::read_dir(proc).ok()?.flatten() {
        let name = e.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let cmdline = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        let argv: Vec<_> = cmdline.split(|b| *b == 0).map(String::from_utf8_lossy).collect();
        let vmm = argv[0].rsplit('/').next() == Some("firecracker");
        if !vmm
            || !argv
                .windows(2)
                .any(|w| w[0] == "--id" && ids.contains(w[1].as_ref()))
        {
            continue;
        }
        let read = |f: &str| std::fs::read_to_string(e.path().join(f)).unwrap_or_default();
        let Some(r) = field(&read("status"), "VmRSS:") else {
            continue;
        };
        n += 1;
        rss += r;
        pss = pss.zip(field(&read("smaps_rollup"), "Pss:")).map(|(a, b)| a + b);
    }
    (n > 0).then(|| json!({"processes": n, "rss_mib": rss / 1024, "pss_mib": pss.map(|p| p / 1024)}))
}

// ---------------------------------------------------------------------------------------------------------------
// The report.
// ---------------------------------------------------------------------------------------------------------------

/// `--out`, opened before anything is measured (a path that cannot be written fails first, not last) and emptied only
/// once there is a report to put in it.
struct Artifact {
    path: PathBuf,
    file: std::fs::File,
    new: bool,
    written: bool,
}

impl Artifact {
    fn open(path: &str) -> Result<Artifact, Fail> {
        let path = PathBuf::from(path);
        let new = !path.exists();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| Fail::usage("bad_out", format!("--out {}: {e}", path.display())))?;
        Ok(Artifact {
            path,
            file,
            new,
            written: false,
        })
    }

    fn write(&mut self, report: &Value) -> Result<(), Fail> {
        let fail =
            |e: std::io::Error| Fail::general("out_failed", format!("--out {}: {e}", self.path.display()));
        if self.file.metadata().map_err(fail)?.is_file() {
            self.file.set_len(0).map_err(fail)?;
        }
        self.file
            .write_all(format!("{report:#}\n").as_bytes())
            .map_err(fail)?;
        self.written = true;
        Ok(())
    }
}

impl Drop for Artifact {
    fn drop(&mut self) {
        if self.new && !self.written {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A number as a cell: one decimal, `-` for none.
fn cell(v: &Value) -> String {
    match v.as_f64() {
        Some(f) if v.is_f64() => format!("{f:.1}"),
        _ => out::scalar(v),
    }
}

fn human(report: &Value) -> String {
    let mut rows: Vec<(String, String)> = ["run_id", "boot_mode", "daemon_version", "server_url", "ok"]
        .iter()
        .map(|k| (k.to_string(), out::scalar(&report[*k])))
        .collect();
    let c = &report["config"];
    rows.push((
        "vm".into(),
        format!(
            "base={} vcpu={} mem_mib={} disk_gib={}",
            out::scalar(&c["base"]),
            c["vcpu"],
            c["mem_mib"],
            c["disk_gib"]
        ),
    ));
    let mut stats = Vec::new();
    for (name, suite) in report["suites"].as_object().into_iter().flatten() {
        for (k, v) in suite.as_object().into_iter().flatten() {
            if !matches!(k.as_str(), "summary" | "raw") && !v.is_object() {
                rows.push((format!("{name}.{k}"), cell(v)));
            }
        }
        for (group, label) in [("failures_by_code", "failed"), ("vmm_memory", "vmm")] {
            for (k, v) in suite[group].as_object().into_iter().flatten() {
                rows.push((format!("{name}.{label}.{k}"), cell(v)));
            }
        }
        for (metric, q) in suite["summary"].as_object().into_iter().flatten() {
            let mut r = vec![
                name.clone(),
                metric.clone(),
                q["n"].as_u64().unwrap_or(0).to_string(),
            ];
            r.extend(STATS.iter().map(|s| cell(&q[*s])));
            stats.push(r);
        }
    }
    let head = ["SUITE", "METRIC", "N", "MIN", "P50", "P95", "P99", "MAX", "MEAN"];
    out::kv(&rows) + &out::table(&head, &stats)
}

pub fn bench(api: &Api, as_json: bool, o: &Opts) -> Result<Done, Fail> {
    let cfg = config(o)?;
    let (_, before) = api.call("GET", "/v1/health", None, CALL_WAIT)?;
    let base = match &cfg.base {
        // A warm base boots from a restored disk of its own size, not the fresh one every report stands for.
        Some(b) if pick_base(api, &[b.as_str()])?.as_ref() != Some(b) => {
            return Err(Fail::usage(
                "bad_value",
                format!("--base {b}: not an EROFS base of this daemon (warm bases are not benchmarked)"),
            ))
        }
        Some(b) => b.clone(),
        None => pick_base(api, &["base", DEFAULT_BASE, "dev"])?
            .ok_or_else(|| Fail::general("no_base", "the daemon has no bases"))?,
    };
    let mut artifact = o.value("--out").map(Artifact::open).transpose()?;
    let run = Arc::new(Run {
        api: api.clone(),
        id: run_id()?,
        base,
        cfg,
        live: Mutex::default(),
        halt: AtomicBool::new(false),
    });
    // Before the first sandbox exists, so a signal at any point still destroys it.
    let mut sigs = Some(
        SigPipe::install(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP])
            .map_err(|e| Fail::general("internal", format!("signal handlers: {e}")))?,
    );
    let started_at = out::now();
    let worker = run.clone();
    let (suites, mut fail) = match watched(&mut sigs, move || worker.suites()) {
        Ok(r) => r.unwrap_or_else(|f| (Map::new(), Some(f))),
        Err((sig, rx)) => {
            run.halt.store(true, Ordering::SeqCst);
            return Err(interrupted(&run, as_json, sig, artifact, || {
                let _ = rx.recv_timeout(HALT_GRACE);
                run.cleanup().err()
            }));
        }
    };
    let keep = fail.is_some() && run.cfg.keep_on_error;
    let worker = run.clone();
    let (kept, unfinished) = match watched(&mut sigs, move || worker.finish(keep)) {
        Ok(r) => r.unwrap_or_else(|f| (Vec::new(), Some(f))),
        Err((sig, rx)) => {
            return Err(interrupted(&run, as_json, sig, artifact, || {
                // The cleanup under way goes on to its end; what was to be kept is destroyed now.
                let done = if keep { None } else { rx.recv().ok() };
                done.map_or_else(|| run.cleanup().err(), |(_, f)| f)
            }));
        }
    };
    if let Some(f) = unfinished {
        out::warn(as_json, &f.code, &f.message);
        fail = fail.or(Some(f));
    }
    if !kept.is_empty() {
        out::warn(
            as_json,
            "sandboxes_kept",
            &format!("{LABEL}={}: {}", run.id, kept.join(" ")),
        );
    }
    let worker = run.clone();
    let health = watched(&mut sigs, move || worker.health());
    // The last look: from here on a signal ends the process at once.
    let late = sigs.take().and_then(|s| s.close().first().copied());
    let after = match (health, late) {
        (Ok(h), None) => h.and_then(|h| h).unwrap_or(Value::Null),
        (Err((sig, _)), _) | (Ok(_), Some(sig)) => {
            // Only kept sandboxes are still there to destroy.
            return Err(if keep {
                interrupted(&run, as_json, sig, artifact, || run.cleanup().err())
            } else {
                signalled(sig)
            });
        }
    };
    let leftover: Vec<String> = run.live().iter().filter(|i| !kept.contains(i)).cloned().collect();
    let (host, port) = api.host_port();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let cfg = &run.cfg;
    let report = json!({
        "schema_version": SCHEMA_VERSION,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "ok": fail.is_none(),
        "failure": fail.as_ref().map(fail_json),
        "run_id": run.id,
        "started_at": started_at,
        "boot_mode": BOOT_MODE,
        "quantile_method": QUANTILE_METHOD,
        "daemon_version": before["version"],
        "server_url": format!("http://{host}:{port}"),
        "config": {
            "suites": cfg.suites,
            "base": run.base,
            "vcpu": cfg.vcpu,
            "mem_mib": cfg.mem_mib,
            "disk_gib": cfg.disk_gib,
            "iterations": cfg.iterations,
            "concurrency": cfg.concurrency,
            "density_count": cfg.density_count,
            "poll_interval_ms": POLL_INTERVAL.as_millis() as u64,
            "settle_ms": SETTLE.as_millis() as u64,
            // Never the command itself: it may hold a secret, and reports are published.
            "active_cmd_set": cfg.active_cmd.is_some(),
        },
        "host": {"before": before, "after": after},
        "suites": suites,
        "cleanup": {"kept": kept, "leftover": leftover},
    });
    let mut code = fail.as_ref().map_or(0, |f| f.exit);
    if let Some(f) = &fail {
        out::error(as_json, f);
    }
    if let Some(a) = &mut artifact {
        // The report is still printed: a full disk does not cost the measurement.
        if let Err(f) = a.write(&report) {
            out::error(as_json, &f);
            code = code.max(EXIT_GENERAL);
        }
    }
    Ok(Done::Show {
        human: human(&report),
        json: report,
        code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &[f64]) -> Quantiles {
        quantiles(s).unwrap()
    }

    #[test]
    fn quantiles_are_nearest_rank() {
        assert_eq!(quantiles(&[]), None);
        let one = q(&[7.5]);
        assert_eq!(
            (one.n, one.min, one.p50, one.p95, one.p99, one.max, one.mean),
            (1, 7.5, 7.5, 7.5, 7.5, 7.5, 7.5)
        );
        // Two samples: the median is the lower one, never a value between them that nobody measured.
        let two = q(&[20.0, 10.0]);
        assert_eq!(
            (two.min, two.p50, two.p95, two.p99, two.max, two.mean),
            (10.0, 10.0, 20.0, 20.0, 20.0, 15.0)
        );
        // Odd and even counts, unsorted.
        assert_eq!(q(&[3.0, 1.0, 2.0]).p50, 2.0);
        assert_eq!(q(&[4.0, 1.0, 3.0, 2.0]).p50, 2.0);
        // Whole ranks: p95 of 20 is the 19th, p95 and p99 of 100 the 95th and 99th.
        let up_to = |n: u32| (1..=n).rev().map(f64::from).collect::<Vec<_>>();
        assert_eq!((q(&up_to(20)).p95, q(&up_to(20)).p99), (19.0, 20.0));
        let c = q(&up_to(100));
        assert_eq!(
            (c.p50, c.p95, c.p99, c.max, c.mean),
            (50.0, 95.0, 99.0, 100.0, 50.5)
        );
        // One slow boot in ten shows in the tail and not in the median.
        let mut tail = vec![100.0; 9];
        tail.push(5000.0);
        assert_eq!((q(&tail).p50, q(&tail).p95), (100.0, 5000.0));
    }

    #[test]
    fn a_slowing_ramp_shows_in_its_last_quartile() {
        assert_eq!(quartile_rates(&[]), (None, None));
        assert_eq!(quartile_rates(&[(0.0, 500.0)]), (Some(2.0), Some(2.0)));
        // Six VMs at 100 ms each, then two at 1000 ms: the last quarter is the slow two.
        let mut spans: Vec<(f64, f64)> = (0..6)
            .map(|i| (i as f64 * 100.0, (i + 1) as f64 * 100.0))
            .collect();
        spans.extend([(600.0, 1600.0), (1600.0, 2600.0)]);
        assert_eq!(quartile_rates(&spans), (Some(10.0), Some(1.0)));
    }

    fn opts(flags: &[(&'static str, &str)]) -> Opts {
        let mut o = Opts::default();
        for (k, v) in flags {
            o.flags.insert(k, vec![v.to_string()]);
        }
        o
    }

    #[test]
    fn configuration_defaults_and_ranges() {
        let c = config(&Opts::default()).unwrap();
        assert_eq!(c.suites, ["lifecycle"]);
        assert_eq!((c.vcpu, c.mem_mib, c.disk_gib), (2, 2048, 16));
        assert_eq!((c.iterations, c.concurrency, c.density_count), (10, 8, 10));
        assert!(c.base.is_none() && c.active_cmd.is_none() && !c.keep_on_error);
        let c = config(&opts(&[("--suite", "all"), ("--active-cmd", "true")])).unwrap();
        assert_eq!(c.suites, ["lifecycle", "burst", "density"]);
        for (flag, v) in [
            ("--suite", "warm"),
            ("--iterations", "0"),
            ("--iterations", "201"),
            ("--iterations", "-1"),
            ("--concurrency", "0"),
            ("--concurrency", "129"),
            ("--density-count", "0"),
            ("--density-count", "257"),
            ("--vcpu", "0"),
            ("--mem", "2G"),
            ("--active-cmd", " "),
        ] {
            let f = config(&opts(&[(flag, v)])).unwrap_err();
            assert_eq!((f.exit, f.code.as_str()), (2, "bad_value"), "{flag} {v}");
        }
        assert_eq!(
            config(&opts(&[("--active-cmd", "true")])).unwrap_err().code,
            "bad_args"
        );
    }

    fn failed(status: Option<u16>, code: &str) -> Row {
        let mut f = Fail::general(code, "m");
        f.status = status;
        Row {
            fail: Some(f),
            ..Row::default()
        }
    }

    #[test]
    fn refusals_are_results_and_errors_are_failures() {
        let ok = Row::default;
        let refused = || failed(Some(503), "capacity_exhausted");
        assert!(verdict(&[ok(), refused()]).is_none());
        assert_eq!(verdict(&[refused(), refused()]).unwrap().code, "nothing_measured");
        let f = verdict(&[ok(), refused(), failed(Some(500), "internal")]);
        assert_eq!(f.unwrap().code, "internal");
        assert!(verdict(&[ok()]).is_none());
        let mut v = json!({});
        tally(
            &mut v,
            &[ok(), refused(), refused(), failed(None, "wait_timeout")],
        );
        assert_eq!(
            (&v["attempted"], &v["succeeded"], &v["refused_503"], &v["errors"]),
            (&json!(4), &json!(1), &json!(2), &json!(1))
        );
        assert_eq!(
            v["failures_by_code"],
            json!({"capacity_exhausted": 2, "wait_timeout": 1})
        );
    }

    #[test]
    fn vmm_memory_counts_only_this_runs_vmms() {
        let d = tempfile::tempdir().unwrap();
        let add = |pid: &str, argv: &[&str], pss: bool| {
            let p = d.path().join(pid);
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("cmdline"), argv.join("\0") + "\0").unwrap();
            std::fs::write(p.join("status"), "Name:\tfirecracker\nVmRSS:\t  204800 kB\n").unwrap();
            if pss {
                std::fs::write(p.join("smaps_rollup"), "Rss: 204800 kB\nPss:  102400 kB\n").unwrap();
            }
        };
        let fc = "/usr/local/bin/firecracker";
        add("10", &[fc, "--api-sock", "/x", "--id", "sbx-1"], true);
        add("11", &[fc, "--id", "sbx-other"], true);
        add("12", &["grep", "--id", "sbx-1"], true);
        add("self", &[fc, "--id", "sbx-1"], true);
        let ids = ["sbx_1".to_string(), "sbx_2".to_string()];
        assert_eq!(
            vmm_memory(d.path(), &ids),
            Some(json!({"processes": 1, "rss_mib": 200, "pss_mib": 100}))
        );
        // One unreadable smaps_rollup (another user's process): no partial PSS.
        add("13", &[fc, "--id", "sbx-2"], false);
        assert_eq!(
            vmm_memory(d.path(), &ids),
            Some(json!({"processes": 2, "rss_mib": 400, "pss_mib": null}))
        );
        assert_eq!(vmm_memory(d.path(), &[]), None);
        assert_eq!(vmm_memory(&d.path().join("none"), &ids), None);
    }

    #[test]
    fn run_ids_are_label_values() {
        let (a, b) = (run_id().unwrap(), run_id().unwrap());
        assert_ne!(a, b);
        assert!(a.starts_with("bench_") && a.len() < 64);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'), "{a}");
    }
}
