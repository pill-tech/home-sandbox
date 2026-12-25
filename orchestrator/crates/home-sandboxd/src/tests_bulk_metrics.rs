//! `POST /v1/sandboxes/bulk-kill` and `GET /metrics` against the mock backend, and the strict OpenMetrics 1.0 parser
//! every scrape here goes through.

use crate::api::ROUTES;
use crate::db::{now, Row};
use crate::metrics::{Gauges, Metrics, PoolGauges, UNMATCHED};
use crate::tests::*;
use crate::tests_tokens::{code, mint, sandbox, with};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const BULK: &str = "/v1/sandboxes/bulk-kill";

/// Most series one scrape can have: every route with every status class, every probe answering.
const MAX_SERIES: usize = 282;

// ---- OpenMetrics ----

type LabelSet = Vec<(String, String)>;

/// A parsed scrape: `(family, sample name, labels, value)` in order.
#[derive(Debug)]
pub(crate) struct Scrape {
    samples: Vec<(String, String, LabelSet, f64)>,
}

impl Scrape {
    /// The one sample `name` with exactly `labels` (in any order).
    pub(crate) fn value(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        self.get(name, labels)
            .unwrap_or_else(|| panic!("no sample {name} {labels:?}"))
    }

    fn get(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        let want: BTreeSet<(&str, &str)> = labels.iter().copied().collect();
        self.samples
            .iter()
            .find(|(_, n, l, _)| {
                n == name
                    && l.iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect::<BTreeSet<_>>()
                        == want
            })
            .map(|s| s.3)
    }

    /// The values of a family's samples.
    pub(crate) fn family(&self, name: &str) -> Vec<f64> {
        self.samples
            .iter()
            .filter(|(f, ..)| f == name)
            .map(|s| s.3)
            .collect()
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `text` with every escape undone; `Err` on a raw quote or an escape OpenMetrics does not have.
fn unescape(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut it = text.chars();
    while let Some(c) = it.next() {
        out.push(match c {
            '\\' => match it.next() {
                Some('n') => '\n',
                Some(c @ ('\\' | '"')) => c,
                other => return Err(format!("bad escape {other:?} in {text:?}")),
            },
            '"' => return Err(format!("raw quote in {text:?}")),
            c => c,
        });
    }
    Ok(out)
}

/// `name{k="v",...} value` (no timestamp, no exemplar: the daemon writes neither).
fn parse_sample(line: &str) -> Result<(String, LabelSet, f64), String> {
    let end = line.find(['{', ' ']).ok_or("no value")?;
    let (name, mut rest) = line.split_at(end);
    if !is_name(name) {
        return Err(format!("bad name {name:?}"));
    }
    let mut labels: LabelSet = vec![];
    if let Some(r) = rest.strip_prefix('{') {
        rest = r;
        loop {
            let (k, r) = rest.split_once("=\"").ok_or("a label without a value")?;
            if !is_name(k) || labels.iter().any(|(x, _)| x == k) {
                return Err(format!("bad or repeated label {k:?}"));
            }
            // The closing quote: the first one not escaped.
            let mut escaped = false;
            let close = r
                .char_indices()
                .find(|(_, c)| {
                    let hit = *c == '"' && !escaped;
                    escaped = *c == '\\' && !escaped;
                    hit
                })
                .ok_or("an open label value")?
                .0;
            labels.push((k.to_string(), unescape(&r[..close])?));
            rest = &r[close + 1..];
            match rest.chars().next() {
                Some(',') => rest = &rest[1..],
                Some('}') => {
                    rest = &rest[1..];
                    break;
                }
                other => return Err(format!("{other:?} after a label")),
            }
        }
    }
    let value = rest.strip_prefix(' ').ok_or("no space before the value")?;
    let v: f64 = value.parse().map_err(|_| format!("bad value {value:?}"))?;
    if !v.is_finite() || value.contains(char::is_whitespace) {
        return Err(format!("bad value {value:?}"));
    }
    Ok((name.to_string(), labels, v))
}

/// A histogram's `(le, value)` buckets, its sum and its count.
type Buckets = (Vec<(f64, f64)>, Option<f64>, Option<f64>);

/// The family being read.
#[derive(Default)]
struct Family {
    name: String,
    kind: String,
    help: bool,
    unit: bool,
    samples: Vec<(String, LabelSet, f64)>,
}

impl Family {
    /// Everything that can only be said of a whole family.
    fn check(&self) -> Result<(), String> {
        let name = &self.name;
        if self.kind.is_empty() || !self.help || self.samples.is_empty() {
            return Err(format!("{name}: a family needs a type, a help and a sample"));
        }
        let has_unit = ["_bytes", "_seconds"].iter().any(|u| name.ends_with(u));
        if has_unit != self.unit {
            return Err(format!("{name}: unit {}, but by its name {has_unit}", self.unit));
        }
        if self.kind == "counter" && name.ends_with("_total") {
            return Err(format!("{name}: _total belongs to a counter's samples"));
        }
        let mut seen = BTreeSet::new();
        for (n, l, v) in &self.samples {
            let mut key = l.clone();
            key.sort();
            if !seen.insert((n, key)) {
                return Err(format!("{n} {l:?} twice"));
            }
            let suffix = n
                .strip_prefix(name.as_str())
                .ok_or(format!("{n} in family {name}"))?;
            let ok = match self.kind.as_str() {
                "gauge" => suffix.is_empty(),
                "counter" => suffix == "_total" && *v >= 0.0,
                "info" => suffix == "_info" && *v == 1.0,
                "histogram" => ["_bucket", "_sum", "_count"].contains(&suffix) && *v >= 0.0,
                k => return Err(format!("{name}: type {k}")),
            };
            if !ok {
                return Err(format!("{n} = {v} in {} {name}", self.kind));
            }
        }
        if self.kind == "histogram" {
            return self.check_histogram();
        }
        let sets: Vec<_> = self.samples.iter().map(|s| &s.1).collect();
        if !sets.windows(2).all(|w| w[0] < w[1]) {
            return Err(format!("{name}: samples not sorted"));
        }
        Ok(())
    }

    /// Per label set: buckets in ascending order of `le`, never falling, the last one `+Inf` and equal to `_count`.
    fn check_histogram(&self) -> Result<(), String> {
        let mut by: BTreeMap<LabelSet, Buckets> = BTreeMap::new();
        for (n, l, v) in &self.samples {
            let mut rest = l.clone();
            let le = rest.iter().position(|(k, _)| k == "le").map(|i| rest.remove(i).1);
            let e = by.entry(rest).or_default();
            match (n.rsplit('_').next(), le) {
                (Some("bucket"), Some(le)) => {
                    // Canonical: a number has a point.
                    if le != "+Inf" && !le.contains('.') {
                        return Err(format!("{n}: le {le:?}"));
                    }
                    let le = le.parse().map_err(|_| format!("{n}: le {le:?}"))?;
                    e.0.push((le, *v));
                }
                (Some("sum"), None) => e.1 = Some(*v),
                (Some("count"), None) => e.2 = Some(*v),
                other => return Err(format!("{n}: {other:?}")),
            }
        }
        for (l, (buckets, sum, count)) in by {
            let rising = buckets.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1);
            let last = buckets.last().copied();
            if !rising || last.map(|b| b.0) != Some(f64::INFINITY) || last.map(|b| b.1) != count {
                return Err(format!("{} {l:?}: {buckets:?} count {count:?}", self.name));
            }
            if sum.is_none() {
                return Err(format!("{} {l:?}: no sum", self.name));
            }
        }
        Ok(())
    }
}

/// Parses a scrape, or says what is not OpenMetrics 1.0 about it. Stricter than the format where the daemon promises
/// more: every family has a help, a sample and, by its name, a unit.
pub(crate) fn parse_openmetrics(text: &str) -> Result<Scrape, String> {
    let body = text
        .strip_suffix("# EOF\n")
        .ok_or("does not end with # EOF and a newline")?;
    if text.contains('\r') || !(body.is_empty() || body.ends_with('\n')) {
        return Err("bad line endings".into());
    }
    let mut out = Scrape { samples: vec![] };
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut f = Family::default();
    let mut close = |f: &mut Family| -> Result<(), String> {
        let done = std::mem::take(f);
        if done.name.is_empty() {
            return Ok(());
        }
        done.check()?;
        for (n, l, v) in done.samples {
            out.samples.push((done.name.clone(), n, l, v));
        }
        Ok(())
    };
    for line in body.lines() {
        let at = |e: String| format!("{e}\n  in {line:?}");
        if let Some(meta) = line.strip_prefix("# ") {
            let mut it = meta.splitn(3, ' ');
            let (what, name, rest) = (it.next(), it.next().unwrap_or(""), it.next().unwrap_or(""));
            if name != f.name {
                close(&mut f)?;
                if !is_name(name) || !names.insert(name.to_string()) {
                    return Err(at("a bad family name, or one seen before".into()));
                }
                f.name = name.to_string();
            }
            let fresh = f.samples.is_empty();
            let ok = match what {
                Some("TYPE") => std::mem::replace(&mut f.kind, rest.to_string()).is_empty(),
                Some("UNIT") => !std::mem::replace(&mut f.unit, true) && name.ends_with(&format!("_{rest}")),
                Some("HELP") => {
                    unescape(rest).map_err(at)?;
                    !std::mem::replace(&mut f.help, true) && !rest.is_empty()
                }
                _ => false,
            };
            if !ok || !fresh {
                return Err(at("bad metadata".into()));
            }
        } else {
            f.samples.push(parse_sample(line).map_err(at)?);
        }
    }
    close(&mut f)?;
    Ok(out)
}

#[test]
fn the_openmetrics_parser_is_strict() {
    let ok = "# TYPE a counter\n# HELP a Help.\na_total{x=\"1\"} 1\na_total{x=\"2\"} 2.5\n# TYPE b_seconds histogram\n\
              # UNIT b_seconds seconds\n# HELP b_seconds H\nb_seconds_bucket{le=\"0.1\"} 1\nb_seconds_bucket{le=\"+Inf\"} 2\n\
              b_seconds_sum 1.5\nb_seconds_count 2\n# TYPE c info\n# HELP c H\nc_info{v=\"q\\\"\\\\\\n}, \"} 1\n# EOF\n";
    let s = parse_openmetrics(ok).unwrap();
    assert_eq!(s.samples.len(), 7);
    assert_eq!(s.value("a_total", &[("x", "2")]), 2.5);
    assert_eq!(s.value("c_info", &[("v", "q\"\\\n}, ")]), 1.0);
    for (from, to) in [
        ("# EOF\n", ""),
        ("# EOF\n", "# EOF"),
        ("# EOF\n", "\n# EOF\n"),
        ("# EOF\n", "# EOF\n# EOF\n"),
        ("# TYPE c", "\n# TYPE c"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"1\"} 1\r\n"),
        ("a_total{x=\"1\"} 1\n", "a{x=\"1\"} 1\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"2\"} 1\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"1\"} NaN\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"1\"} -1\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"1} 1\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"1\",x=\"1\"} 1\n"),
        ("a_total{x=\"1\"} 1\n", "a_total{x=\"\\q\"} 1\n"),
        ("# TYPE a counter", "# TYPE a_total counter"),
        ("# TYPE a counter\n", ""),
        ("# HELP a Help.\n", ""),
        ("# TYPE c info\n# HELP c H", "# TYPE a info\n# HELP a H"),
        ("# UNIT b_seconds seconds\n", ""),
        ("# UNIT b_seconds seconds", "# UNIT b_seconds bytes"),
        ("b_seconds_bucket{le=\"+Inf\"} 2\n", ""),
        (
            "b_seconds_bucket{le=\"+Inf\"} 2\n",
            "b_seconds_bucket{le=\"+Inf\"} 3\n",
        ),
        (
            "b_seconds_bucket{le=\"0.1\"} 1\n",
            "b_seconds_bucket{le=\"0.1\"} 5\n",
        ),
        (
            "b_seconds_bucket{le=\"0.1\"} 1\n",
            "b_seconds_bucket{le=\"1\"} 1\n",
        ),
        ("b_seconds_sum 1.5\n", ""),
        ("c_info", "c"),
    ] {
        let bad = ok.replacen(from, to, 1);
        assert_ne!(bad, ok, "{from:?}");
        assert!(parse_openmetrics(&bad).is_err(), "{from:?} -> {to:?}");
    }
}

#[test]
fn the_number_of_series_has_a_ceiling() {
    let m = Metrics::default();
    let g = Gauges {
        mem_available_mib: Some(1),
        mem_admittable_mib: Some(1),
        pool: Some(PoolGauges::default()),
        ..Gauges::default()
    };
    let count = |m: &Metrics| {
        parse_openmetrics(&crate::metrics::render(m, &g))
            .unwrap()
            .samples
            .len()
    };
    let quiet = count(&m);
    for round in 0..3 {
        for route in ROUTES.iter().map(|(_, r)| *r).chain([UNMATCHED, "/made/up"]) {
            for status in [101, 200, 201, 302, 400, 401, 404, 409, 500, 503] {
                m.http_request(route, status);
            }
        }
        assert_eq!(count(&m), MAX_SERIES, "round {round}, {quiet} without requests");
    }
}

/// `GET /metrics` as root.
async fn scrape(e: &Env) -> Scrape {
    let (s, text) = scrape_text(e, TOKEN).await;
    assert_eq!(s, StatusCode::OK, "{text}");
    parse_openmetrics(&text).unwrap_or_else(|x| panic!("{x}\n{text}"))
}

async fn scrape_text(e: &Env, token: &str) -> (StatusCode, String) {
    let (s, b, _) = call_raw(&e.app, "GET", "/metrics", None, Some(&format!("Bearer {token}"))).await;
    (s, String::from_utf8(b).unwrap())
}

// ---- Bulk kill ----

/// Room for 80 small VMs.
fn roomy() -> Env {
    env_with(|c| {
        c.max_vms = 80;
        c.vcpu_budget = 200;
    })
}

async fn bulk(e: &Env, body: Value) -> Value {
    bulk_as(e, TOKEN, body).await
}

/// A bulk kill that is answered, its lists and counts checked against each other.
async fn bulk_as(e: &Env, token: &str, body: Value) -> Value {
    let (s, v) = with(e, token, "POST", BULK, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut sum = 0;
    for list in ["killed", "would_kill", "skipped", "failed"] {
        let ids = listed(&v, list);
        assert_eq!(v[format!("{list}_count")], ids.len(), "{list}: {v}");
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "{list} not sorted: {v}");
        sum += ids.len();
    }
    assert_eq!(v["matched"], sum, "{v}");
    let never: &[&str] = if v["dry_run"] == true {
        &["killed", "failed"]
    } else {
        &["would_kill"]
    };
    assert!(never.iter().all(|l| listed(&v, l).is_empty()), "{v}");
    v
}

fn listed(v: &Value, list: &str) -> Vec<String> {
    let id = |x: &Value| x.as_str().or(x["id"].as_str()).unwrap().to_string();
    v[list]
        .as_array()
        .unwrap_or_else(|| panic!("{list}: {v}"))
        .iter()
        .map(id)
        .collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn state(e: &Env, id: &str) -> String {
    e.mgr.db().get(id).unwrap().unwrap().state
}

/// The disk and the row are really gone, as after a `DELETE`.
fn assert_destroyed(e: &Env, id: &str) {
    let r = e.mgr.db().get(id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.ip, r.cid), ("destroyed", None, None), "{id}");
    assert!(!e.cfg.vms_dir.join(id).exists(), "{id}");
}

async fn wait_destroyed(e: &Env, id: &str) {
    let t = Instant::now();
    while state(e, id) != "destroyed" {
        assert!(t.elapsed() < Duration::from_secs(10), "{id} is {}", state(e, id));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn patch(e: &Env, id: &str, body: Value) {
    let (s, v) = call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_kill_takes_all_sixty_and_no_bystander() {
    let e = roomy();
    let (mut doomed, mut kept) = (vec![], vec![]);
    for i in 0..70 {
        let (run, to) = if i % 7 == 6 {
            ("keep", &mut kept)
        } else {
            ("eval-1", &mut doomed)
        };
        to.push(sandbox(&e, &format!("s{i}"), json!({"run": run, "n": i.to_string()})).await);
    }
    assert_eq!((doomed.len(), kept.len()), (60, 10));
    // Asleep ones go too.
    for id in &doomed[..5] {
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
        assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    }
    let (app, stop) = (e.app.clone(), std::sync::Arc::new(tokio::sync::Notify::new()));
    let stopped = stop.clone();
    // The API answers everyone else meanwhile.
    let others = tokio::spawn(async move {
        let mut worst = Duration::ZERO;
        loop {
            for uri in ["/v1/health", "/metrics"] {
                let t = Instant::now();
                let auth = format!("Bearer {TOKEN}");
                assert_eq!(
                    call_raw(&app, "GET", uri, None, Some(&auth)).await.0,
                    StatusCode::OK
                );
                worst = worst.max(t.elapsed());
            }
            let pause = tokio::time::timeout(Duration::from_millis(5), stopped.notified());
            if pause.await.is_ok() {
                return worst;
            }
        }
    });
    let v = bulk(&e, json!({"labels": {"run": "eval-1"}})).await;
    stop.notify_one();
    let worst = others.await.unwrap();
    assert!(worst < Duration::from_millis(500), "{worst:?}");

    assert_eq!((&v["matched"], &v["dry_run"]), (&json!(60), &json!(false)), "{v}");
    assert_eq!(listed(&v, "killed"), sorted(doomed.clone()));
    for id in &doomed {
        assert_destroyed(&e, id);
    }
    for id in &kept {
        assert_eq!(state(&e, id), "running");
        assert!(upper_of(&e, id).is_file());
    }
    assert_eq!(e.backend.live(), 10);
    assert!(e.mgr.lock_entries() <= 10, "{}", e.mgr.lock_entries());
    let s = scrape(&e).await;
    let by = |t| s.value("home_sandbox_sandboxes_destroyed_total", &[("trigger", t)]);
    assert_eq!((by("bulk_kill"), by("api")), (60.0, 0.0));
    // Again: nothing is left to match.
    let v = bulk(&e, json!({"labels": {"run": "eval-1"}})).await;
    assert_eq!(v["matched"], 0, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_match_is_lost_to_a_page() {
    let e = env();
    let id = sandbox(&e, "one", json!({"run": "big"})).await;
    let one = e.mgr.get(&id).unwrap();
    {
        let db = e.mgr.db();
        for n in 0..700 {
            db.insert(&Row {
                id: format!("sbx_{n:016x}"),
                name: None,
                state: "stopped".into(),
                ip: None,
                cid: None,
                tap: None,
                pid: None,
                ..one.clone()
            })
            .unwrap();
        }
    }
    let body = json!({"labels": {"run": "big"}, "dry_run": true});
    let v = bulk(&e, body.clone()).await;
    assert_eq!(v["would_kill_count"], 701, "{v}");
    let mut body = body;
    body["states"] = json!(["running", "failed", "running"]);
    assert_eq!(listed(&bulk(&e, body).await, "would_kill"), [id]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dry_run_changes_nothing_and_persistent_sandboxes_need_force() {
    let e = env();
    let a = sandbox(&e, "a", json!({"env": "ci", "x": "1"})).await;
    let b = sandbox(&e, "b", json!({"env": "ci"})).await;
    let db = sandbox(&e, "db", json!({"env": "ci"})).await;
    let other = sandbox(&e, "other", json!({"env": "prod"})).await;
    patch(&e, &db, json!({"persistent": true})).await;
    let rows = || -> Vec<Row> {
        [&a, &b, &db, &other]
            .iter()
            .map(|id| e.mgr.get(id).unwrap())
            .collect()
    };
    let before = rows();
    let kept = json!([{"id": db, "name": "db", "persistent": true, "state": "running", "reason": "persistent_sandbox"}]);

    // A preview waits for no lock.
    let held = e.mgr.hold_lock(&a).await;
    let v = bulk(&e, json!({"labels": {"env": "ci"}, "dry_run": true})).await;
    assert_eq!(listed(&v, "would_kill"), sorted(vec![a.clone(), b.clone()]));
    assert_eq!(v["skipped"], kept);
    let v = bulk(
        &e,
        json!({"labels": {"env": "ci"}, "dry_run": true, "force": true}),
    )
    .await;
    assert_eq!(
        listed(&v, "would_kill"),
        sorted(vec![a.clone(), b.clone(), db.clone()])
    );
    let v = bulk(&e, json!({"labels": {"env": "ci", "x": "1"}, "dry_run": true})).await;
    assert_eq!(
        listed(&v, "would_kill"),
        std::slice::from_ref(&a),
        "every label must match"
    );
    drop(held);
    assert_eq!(rows(), before);
    assert_eq!(e.backend.live(), 4);

    // A persistent one is left alone at once, even while something else holds its lock.
    let held = e.mgr.hold_lock(&db).await;
    let t = Instant::now();
    let v = bulk(&e, json!({"labels": {"env": "ci"}})).await;
    assert!(t.elapsed() < crate::manager::BULK_KILL_LOCK_TIMEOUT);
    drop(held);
    assert_eq!(listed(&v, "killed"), sorted(vec![a.clone(), b.clone()]));
    assert_eq!(v["skipped"], kept);
    assert_eq!(state(&e, &db), "running");

    let v = bulk(&e, json!({"labels": {"env": "ci"}, "force": true})).await;
    assert_eq!(listed(&v, "killed"), std::slice::from_ref(&db));
    for id in [&a, &b, &db] {
        assert_destroyed(&e, id);
    }
    assert_eq!(state(&e, &other), "running");
    let s = scrape(&e).await;
    let n = |dry| s.value("home_sandbox_bulk_kills_total", &[("dry_run", dry)]);
    assert_eq!((n("true"), n("false")), (3.0, 2.0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_kill_never_guesses_what_was_meant() {
    let e = env();
    let id = sandbox(&e, "a", json!({"env": "ci"})).await;
    let many: BTreeMap<String, &str> = (0..33).map(|i| (format!("k{i}"), "v")).collect();
    for (body, want) in [
        (None, "invalid_input"),
        (Some(json!({})), "invalid_input"),
        (Some(json!({"force": true})), "invalid_input"),
        (Some(json!({"labels": {}})), "invalid_input"),
        (Some(json!({"labels": {}, "dry_run": true})), "invalid_input"),
        (Some(json!({"labels": {"bad key": "v"}})), "invalid_input"),
        (Some(json!({"labels": {"": "v"}})), "invalid_input"),
        (Some(json!({"labels": {"env": "a\nb"}})), "invalid_input"),
        (Some(json!({"labels": {"env": "v".repeat(257)}})), "invalid_input"),
        (Some(json!({"labels": many})), "invalid_input"),
        (
            Some(json!({"labels": {"env": "ci"}, "states": []})),
            "invalid_input",
        ),
        (
            Some(json!({"labels": {"env": "ci"}, "states": ["running", "destroyed"]})),
            "invalid_input",
        ),
        (
            Some(json!({"labels": {"env": "ci"}, "states": ["Running"]})),
            "invalid_input",
        ),
        (Some(json!({"labels": null})), "bad_request"),
        (Some(json!({"labels": {"env": 1}})), "bad_request"),
        (Some(json!({"labels": ["env=ci"]})), "bad_request"),
        (
            Some(json!({"labels": {"env": "ci"}, "dryrun": true})),
            "bad_request",
        ),
        (
            Some(json!({"labels": {"env": "ci"}, "dry_run": "yes"})),
            "bad_request",
        ),
    ] {
        let (s, v) = call(&e.app, "POST", BULK, body.clone()).await;
        assert_eq!((s, code(&v)), (StatusCode::BAD_REQUEST, want), "{body:?}: {v}");
    }
    assert_eq!(state(&e, &id), "running");
    let s = scrape(&e).await;
    assert_eq!(s.family("home_sandbox_bulk_kills"), [0.0, 0.0]);

    // The name is taken by the route, for new sandboxes and old ones.
    let body = json!({"image": "smoke-docker", "name": "bulk-kill"});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!((s, code(&v)), (StatusCode::BAD_REQUEST, "invalid_input"), "{v}");
    let uri = format!("/v1/sandboxes/{id}");
    let (s, v) = call(&e.app, "PATCH", &uri, Some(json!({"name": "bulk-kill"}))).await;
    assert_eq!((s, code(&v)), (StatusCode::BAD_REQUEST, "invalid_input"), "{v}");
}

/// What changed while a bulk kill waited for a sandbox's lock counts, not what it matched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sandbox_that_changed_meanwhile_is_left_alone() {
    let e = env();
    let mut all = vec![];
    for n in ["relabeled", "kept", "stopped", "gone", "same"] {
        all.push(sandbox(&e, n, json!({"env": "ci"})).await);
    }
    let mut held = vec![];
    for id in &all {
        held.push(e.mgr.hold_lock(id).await);
    }
    let kill = async {
        let states = json!(["running"]);
        bulk(&e, json!({"labels": {"env": "ci"}, "states": states})).await
    };
    let change = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let set = |what: &str, id: &str| {
            e.mgr
                .db()
                .raw(&format!("UPDATE sandboxes SET {what} WHERE id = '{id}'"))
        };
        set("labels = '{\"env\":\"prod\"}'", &all[0]);
        set("persistent = 1", &all[1]);
        set("state = 'stopped'", &all[2]);
        set("state = 'destroyed', name = NULL", &all[3]);
        drop(held);
    };
    let (v, ()) = tokio::join!(kill, change);
    assert_eq!(listed(&v, "killed"), all[4..], "{v}");
    let why: BTreeMap<String, (String, String)> = v["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let get = |k: &str| s[k].as_str().unwrap().to_string();
            (get("name"), (get("reason"), get("state")))
        })
        .collect();
    let want = [
        ("relabeled", "selector_changed", "running"),
        ("kept", "persistent_sandbox", "running"),
        ("stopped", "selector_changed", "stopped"),
        ("gone", "already_destroyed", "destroyed"),
    ]
    .map(|(n, r, s)| (n.to_string(), (r.to_string(), s.to_string())));
    assert_eq!(why, BTreeMap::from(want), "{v}");
    assert_eq!(state(&e, &all[0]), "running");
    assert_eq!(state(&e, &all[1]), "running");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_sandbox_fails_alone() {
    let e = roomy();
    let mut all = vec![];
    for i in 0..20 {
        all.push(sandbox(&e, &format!("s{i}"), json!({"env": "ci"})).await);
    }
    let all = sorted(all);
    let busy = e.mgr.hold_lock(&all[3]).await;
    let t = Instant::now();
    let kill = bulk(&e, json!({"labels": {"env": "ci"}}));
    let rest = async {
        for id in all.iter().filter(|id| **id != all[3]) {
            wait_destroyed(&e, id).await;
        }
        t.elapsed()
    };
    let (v, rest) = tokio::join!(kill, rest);
    let limit = crate::manager::BULK_KILL_LOCK_TIMEOUT;
    assert!(rest < limit, "{rest:?}");
    assert!(
        t.elapsed() >= limit && t.elapsed() < 2 * limit,
        "{:?}",
        t.elapsed()
    );
    assert_eq!(v["killed_count"], 19, "{v}");
    let message = "sandbox lock busy; retry or destroy individually";
    assert_eq!(
        v["failed"],
        json!([{"id": all[3], "code": "conflict", "message": message}])
    );
    assert_eq!(state(&e, &all[3]), "running");
    drop(busy);
    let v = bulk(&e, json!({"labels": {"env": "ci"}})).await;
    assert_eq!(listed(&v, "killed"), all[3..4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_hangs_up_does_not_stop_a_bulk_kill() {
    let e = env();
    let a = sandbox(&e, "a", json!({"env": "ci"})).await;
    let b = sandbox(&e, "b", json!({"env": "ci"})).await;
    let held = (e.mgr.hold_lock(&a).await, e.mgr.hold_lock(&b).await);
    let gone = tokio::time::timeout(
        Duration::from_millis(300),
        call(&e.app, "POST", BULK, Some(json!({"labels": {"env": "ci"}}))),
    );
    assert!(gone.await.is_err());
    drop(held);
    wait_destroyed(&e, &a).await;
    wait_destroyed(&e, &b).await;
}

// ---- Bulk kill with scoped tokens ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scoped_bulk_kill_stays_in_its_reach() {
    let e = env();
    let ci = sandbox(&e, "ci", json!({"env": "ci", "run": "1"})).await;
    let ci2 = sandbox(&e, "ci2", json!({"env": "ci", "run": "1"})).await;
    let prod = sandbox(&e, "prod", json!({"env": "prod", "run": "1"})).await;
    let bare = sandbox(&e, "bare", json!({"run": "1"})).await;
    let (_, by_label) = mint(&e, &["lifecycle"], json!({"label_selector": {"env": "ci"}})).await;
    let (_, by_id) = mint(&e, &["lifecycle"], json!({"sandbox_id": ci})).await;
    let (_, read) = mint(&e, &["read"], json!({})).await;

    let run = json!({"labels": {"run": "1"}, "dry_run": true});
    // Without the scope nothing is even parsed.
    for body in [Some(run.clone()), Some(json!({"nonsense": 1})), None] {
        let (s, v) = with(&e, &read, "POST", BULK, body).await;
        assert_eq!((s, code(&v)), (StatusCode::FORBIDDEN, "forbidden"));
    }
    let v = bulk_as(&e, &by_label, run.clone()).await;
    assert_eq!(listed(&v, "would_kill"), sorted(vec![ci.clone(), ci2.clone()]));
    let v = bulk_as(&e, &by_id, run).await;
    assert_eq!(listed(&v, "would_kill"), std::slice::from_ref(&ci));
    // What it may not see reads as nothing there, for real and as a preview.
    for dry in [true, false] {
        let theirs = json!({"labels": {"env": "prod"}, "dry_run": dry, "force": true});
        let nobodys = json!({"labels": {"env": "nope"}, "dry_run": dry, "force": true});
        let v = bulk_as(&e, &by_label, theirs).await;
        assert_eq!(v["matched"], 0, "{v}");
        assert_eq!(v, bulk_as(&e, &by_label, nobodys).await);
    }
    let v = bulk_as(&e, &by_id, json!({"labels": {"run": "1"}})).await;
    assert_eq!(listed(&v, "killed"), std::slice::from_ref(&ci));
    let v = bulk_as(&e, &by_label, json!({"labels": {"run": "1"}})).await;
    assert_eq!(listed(&v, "killed"), std::slice::from_ref(&ci2));
    for id in [&prod, &bare] {
        assert_eq!(state(&e, id), "running");
    }
}

/// A sandbox that leaves the token's reach while the bulk kill waits is not destroyed, and nothing it became is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scoped_bulk_kill_tells_nothing_new_of_a_sandbox_it_lost() {
    let e = env();
    let id = sandbox(&e, "mine", json!({"env": "ci", "run": "1"})).await;
    let (_, tok) = mint(&e, &["lifecycle"], json!({"label_selector": {"env": "ci"}})).await;
    let held = e.mgr.hold_lock(&id).await;
    let kill = bulk_as(&e, &tok, json!({"labels": {"run": "1"}}));
    let change = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        e.mgr.db().raw(&format!(
            "UPDATE sandboxes SET labels = '{{\"env\":\"prod\",\"run\":\"1\"}}', name = 'secret', persistent = 1 \
             WHERE id = '{id}'"
        ));
        drop(held);
    };
    let (v, ()) = tokio::join!(kill, change);
    assert_eq!(
        v["skipped"],
        json!([{"id": id, "name": "mine", "persistent": false, "state": "running", "reason": "selector_changed"}])
    );
    assert_eq!(state(&e, &id), "running");
}

/// Nor is one that a base is being built in by the time its lock is had: by its id it is `403` for that token too. The
/// root token still destroys it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scoped_bulk_kill_leaves_a_builder_alone_under_its_lock() {
    let e = env();
    let (_, tok) = mint(&e, &["lifecycle"], json!({})).await;
    for root in [false, true] {
        let id = sandbox(&e, if root { "a" } else { "b" }, json!({"run": "1"})).await;
        let name = if root { "a" } else { "b" };
        let held = e.mgr.hold_lock(&id).await;
        let ask = json!({"labels": {"run": "1"}});
        let kill = async {
            if root {
                bulk(&e, ask).await
            } else {
                bulk_as(&e, &tok, ask).await
            }
        };
        let change = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            e.mgr.db().raw(&format!(
                "UPDATE sandboxes SET labels = '{{\"home-sandbox/role\":\"base-builder\",\"run\":\"1\"}}' \
                 WHERE id = '{id}'"
            ));
            drop(held);
        };
        let (v, ()) = tokio::join!(kill, change);
        assert_eq!(v["matched"], 1, "{v}");
        if root {
            assert_eq!(listed(&v, "killed"), std::slice::from_ref(&id), "{v}");
            continue;
        }
        assert_eq!(
            v["skipped"],
            json!([{"id": id, "name": name, "persistent": false, "state": "running", "reason": "selector_changed"}])
        );
        assert_eq!(state(&e, &id), "running");
        // Out of the way of the next one.
        let (s, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
        assert_eq!(s, StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bulk_kill_stops_when_its_token_does() {
    for end in ["revoked_at = 1", "expires_at = 1"] {
        let e = roomy();
        let mut all = vec![];
        for i in 0..20 {
            all.push(sandbox(&e, &format!("s{i}"), json!({"env": "ci"})).await);
        }
        let all = sorted(all);
        let (tid, tok) = mint(&e, &["lifecycle"], json!({})).await;
        // The first one goes; the others wait for their locks, the last few for their turn.
        let mut held = vec![];
        for id in &all[1..] {
            held.push(e.mgr.hold_lock(id).await);
        }
        let kill = bulk_as(&e, &tok, json!({"labels": {"env": "ci"}}));
        let revoke = async {
            wait_destroyed(&e, &all[0]).await;
            e.mgr
                .db()
                .raw(&format!("UPDATE api_tokens SET {end} WHERE id = '{tid}'"));
            drop(held);
        };
        let (v, ()) = tokio::join!(kill, revoke);
        assert_eq!(listed(&v, "killed"), all[..1], "{end}: {v}");
        assert_eq!(listed(&v, "failed"), all[1..], "{end}: {v}");
        for f in v["failed"].as_array().unwrap() {
            assert_eq!(
                (f["code"].as_str(), f["message"].as_str()),
                (Some("unauthorized"), Some("token is no longer active"))
            );
        }
        for id in &all[1..] {
            assert_eq!(state(&e, id), "running", "{end}");
        }
        let (s, _) = with(&e, &tok, "POST", BULK, Some(json!({"labels": {"env": "ci"}}))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
}

// ---- Metrics ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_are_for_tokens_that_see_the_whole_host() {
    let e = env();
    let id = sandbox(&e, "a", json!({"env": "ci"})).await;
    let (_, read) = mint(&e, &["read"], json!({})).await;
    let (_, life) = mint(&e, &["lifecycle"], json!({})).await;
    let (_, one) = mint(&e, &["read"], json!({"sandbox_id": id})).await;
    let (_, some) = mint(&e, &["read"], json!({"label_selector": {"env": "ci"}})).await;
    let (gone_id, gone) = mint(&e, &["read"], json!({})).await;
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/tokens/{gone_id}"), None).await;
    assert_eq!(s, StatusCode::OK);

    for tok in [TOKEN, &read] {
        let auth = format!("Bearer {tok}");
        let (s, b, h) = call_raw(&e.app, "GET", "/metrics", None, Some(&auth)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            h["content-type"],
            "application/openmetrics-text; version=1.0.0; charset=utf-8"
        );
        assert_eq!(h["cache-control"], "no-store");
        parse_openmetrics(&String::from_utf8(b).unwrap()).unwrap();
        let (s, b, _) = call_raw(&e.app, "HEAD", "/metrics", None, Some(&auth)).await;
        assert_eq!((s, b.len()), (StatusCode::OK, 0));
    }
    let auth = |s: &Scrape, why| s.value("home_sandbox_auth_failures_total", &[("reason", why)]);
    let before = scrape(&e).await;
    for (tok, want, n) in [
        (&life, "forbidden", 1.0),
        (&one, "forbidden", 2.0),
        (&some, "forbidden", 3.0),
        (&gone, "unauthorized", 1.0),
    ] {
        for method in ["GET", "HEAD"] {
            let (s, _) = with(&e, tok, method, "/metrics", None).await;
            let status = if want == "forbidden" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            assert_eq!(s, status);
        }
        let now = scrape(&e).await;
        assert_eq!(auth(&now, want) - auth(&before, want), 2.0 * n, "{want}");
    }
    assert_eq!(
        call_raw(&e.app, "GET", "/metrics", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let s = scrape(&e).await;
    // Refused for its scope, then by the handler: a refusal all the same.
    let (st, _) = with(&e, &one, "POST", "/v1/sandboxes", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, bound) = mint(&e, &["lifecycle"], json!({"sandbox_id": id})).await;
    let (st, _) = with(&e, &bound, "POST", "/v1/sandboxes", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(auth(&scrape(&e).await, "forbidden") - auth(&s, "forbidden"), 2.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_follow_the_life_of_sandboxes() {
    let e = env_with(|c| {
        c.max_vms = 3;
        c.oci_cache_reserve_gib = 0;
    });
    let s = scrape(&e).await;
    let zero = |s: &Scrape, f: &str| assert!(s.family(f).iter().all(|v| *v == 0.0), "{f}");
    for f in [
        "sandboxes",
        "sandboxes_created",
        "admission_decisions",
        "boot_failures",
    ] {
        zero(&s, &format!("home_sandbox_{f}"));
    }

    // A cold create, a warm one, and refusals of every kind.
    let a = sandbox(&e, "a", json!({})).await;
    let (st, v) = save(&e, "w1", &a).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let post = |body: Value| call(&e.app, "POST", "/v1/sandboxes", Some(body));
    let (st, v) = post(json!({"image": "w1", "mem_mib": 512})).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let warm = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &warm, "running").await;
    assert_eq!(post(json!({"image": "nope"})).await.0, StatusCode::BAD_REQUEST);
    let b = sandbox(&e, "b", json!({})).await;
    let small = json!({"image": "smoke-docker", "mem_mib": 512, "disk_gib": 4});
    assert_eq!(post(small.clone()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    assert_eq!(post(small.clone()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    let paused = scrape(&e).await;
    assert_eq!(paused.value("home_sandbox_paused", &[]), 1.0);
    assert_eq!(paused.value("home_sandbox_up", &[]), 0.0);
    std::fs::remove_file(&e.cfg.pause_file).unwrap();

    // One asleep and back, one asleep and reaped, a boot that fails.
    let to = |id: &str, verb: &str| format!("/v1/sandboxes/{id}/{verb}");
    for id in [&a, &b] {
        assert_eq!(
            call(&e.app, "POST", &to(id, "kill"), None).await.0,
            StatusCode::OK
        );
    }
    let (st, v) = call(&e.app, "POST", &to(&a, "resume"), None).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &a, "running").await;
    let (st, _) = call(&e.app, "POST", &to(&a, "resume"), None).await;
    assert_eq!(st, StatusCode::OK, "running already: no verdict");
    let long_ago = now() - e.cfg.stopped_ttl_s as i64 - 5;
    e.mgr.db().set_updated_at(&b, long_ago).unwrap();
    e.mgr.watchdog_tick().await;
    assert_destroyed(&e, &b);
    let (st, _) = call(&e.app, "POST", &to(&b, "resume"), None).await;
    assert_eq!(st, StatusCode::CONFLICT, "expired");
    *e.backend.fail_launch.lock().unwrap() = true;
    let (st, v) = post(small.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let failed = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &failed, "failed").await;
    *e.backend.fail_launch.lock().unwrap() = false;
    let (st, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{warm}"), None).await;
    assert_eq!(st, StatusCode::OK);
    patch(&e, &a, json!({"persistent": true})).await;

    let s = scrape(&e).await;
    let n = |name: &str, labels: &[(&str, &str)]| s.value(&format!("home_sandbox_{name}"), labels);
    assert_eq!(n("sandboxes_created_total", &[("source", "base")]), 3.0);
    assert_eq!(n("sandboxes_created_total", &[("source", "warm_base")]), 1.0);
    assert_eq!(n("warm_base_lookups_total", &[("result", "hit")]), 1.0);
    // Four that named the base (one refused for want of room), one that named nothing.
    assert_eq!(n("warm_base_lookups_total", &[("result", "miss")]), 5.0);
    let mut verdicts = BTreeMap::new();
    for (mode, outcome, want) in [
        ("create", "admitted", 4.0),
        ("create", "capacity_exhausted", 1.0),
        ("create", "provider_paused", 1.0),
        ("create", "quota_exceeded", 0.0),
        ("create", "error", 1.0),
        ("resume", "admitted", 1.0),
        ("resume", "capacity_exhausted", 0.0),
        ("resume", "error", 1.0),
    ] {
        let labels = [("mode", mode), ("outcome", outcome)];
        assert_eq!(n("admission_decisions_total", &labels), want, "{labels:?}");
        *verdicts.entry(mode).or_insert(0.0) += want;
    }
    for (mode, want) in verdicts {
        assert_eq!(n("admission_duration_seconds_count", &[("mode", mode)]), want);
        assert_eq!(
            n(
                "admission_duration_seconds_bucket",
                &[("mode", mode), ("le", "0.5")]
            ),
            want
        );
    }
    assert_eq!(n("boot_duration_seconds_count", &[("mode", "create")]), 3.0);
    assert_eq!(n("boot_duration_seconds_count", &[("mode", "resume")]), 1.0);
    assert!(n("boot_duration_seconds_sum", &[("mode", "create")]) > 0.0);
    assert_eq!(n("boot_failures_total", &[]), 1.0);
    assert_eq!(n("sandboxes_resumed_total", &[("result", "ok")]), 1.0);
    assert_eq!(n("sandboxes_resumed_total", &[("result", "error")]), 1.0);
    for (trigger, want) in [("api", 1.0), ("bulk_kill", 0.0), ("eviction", 0.0), ("reap", 1.0)] {
        assert_eq!(n("sandboxes_destroyed_total", &[("trigger", trigger)]), want);
    }
    for (state, want) in [
        ("failed", 1.0),
        ("running", 1.0),
        ("starting", 0.0),
        ("stopped", 0.0),
        ("stopping", 0.0),
    ] {
        assert_eq!(n("sandboxes", &[("state", state)]), want, "{state}");
    }
    assert_eq!(n("sandboxes_by_kind", &[("kind", "persistent")]), 1.0);
    assert_eq!(n("sandboxes_by_kind", &[("kind", "ephemeral")]), 1.0);
    let req = |route, class| n("http_requests_total", &[("route", route), ("class", class)]);
    assert_eq!(req("/v1/sandboxes/{id}/kill", "2xx"), 2.0);
    assert_eq!(req("/v1/sandboxes/{id}/resume", "4xx"), 1.0);
    assert_eq!(req("/v1/sandboxes", "5xx"), 2.0);

    // The gauges say what `GET /v1/health` says.
    let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
    for (metric, key, unit) in [
        ("active_vms", "active_vms", 1.0),
        ("max_vms", "max_vms", 1.0),
        ("resume_max_vms", "resume_max_vms", 1.0),
        ("warm_bases", "warm_base_count", 1.0),
        ("vcpu_allocated", "vcpu_allocated", 1.0),
        ("vcpu_budget", "vcpu_budget", 1.0),
        ("resume_vcpu_budget", "resume_vcpu_budget", 1.0),
        ("ram_allocated_bytes", "ram_allocated_mib", 1_048_576.0),
        ("ram_budget_bytes", "ram_budget_mib", 1_048_576.0),
        ("ram_starting_bytes", "ram_starting_mib", 1_048_576.0),
        ("memory_available_bytes", "mem_available_mib", 1_048_576.0),
        ("memory_admittable_bytes", "mem_admittable_mib", 1_048_576.0),
        ("pool_free_ratio", "disk_free_pct", 0.01),
        ("pool_floor_ratio", "disk_floor_pct", 0.01),
        ("active_committed_bytes", "active_committed_bytes", 1.0),
        ("active_caps_bytes", "active_caps_bytes", 1.0),
        ("stopped_allocated_bytes", "stopped_allocated_bytes", 1.0),
        ("active_budget_bytes", "active_budget_bytes", 1.0),
        ("snapshots_bytes", "snapshots_bytes", 1.0),
        ("snapshots_budget_bytes", "snapshots_budget_bytes", 1.0),
        ("persistent_used_bytes", "persistent_used_bytes", 1.0),
        ("persistent_cap_bytes", "persistent_cap_bytes", 1.0),
        ("fsck_runs_total", "fsck_runs_total", 1.0),
        ("trash_pending", "trash_pending", 1.0),
    ] {
        let want = h[key].as_f64().unwrap_or_else(|| panic!("{key}: {h}")) * unit;
        let got = n(metric, &[]);
        assert!(
            (got - want).abs() <= want.abs() * 1e-9,
            "{metric}: {got}, not {want}"
        );
    }
    assert_eq!(n("up", &[]), f64::from(u8::from(h["ok"] == true)));
    assert_eq!(n("build_info", &[("version", env!("CARGO_PKG_VERSION"))]), 1.0);
    for (what, on) in [
        ("per_vm_uid", 1.0),
        ("seccomp_enabled", 1.0),
        ("landlock_enabled", 0.0),
        ("cgroup_v2_enabled", 0.0),
    ] {
        assert_eq!(n(&format!("confinement_{what}"), &[]), on, "{what}");
    }
    // They follow what the daemon enforces, as `/v1/health` tells it.
    use crate::confinement::Landlock;
    for (landlock, name, on) in [
        (Landlock::Unavailable, "unavailable", 0.0),
        (Landlock::Enforced { abi: 6 }, "enforced", 1.0),
    ] {
        e.backend.confinement.lock().unwrap().landlock = landlock;
        let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
        assert_eq!(h["confinement"]["landlock"], name);
        let s = scrape(&e).await;
        assert_eq!(s.value("home_sandbox_confinement_landlock_enabled", &[]), on);
        assert_eq!(s.value("home_sandbox_confinement_cgroup_v2_enabled", &[]), 0.0);
    }
    // Each its own: the cgroups go on and off with Landlock as it is, on and off.
    use crate::cgroup::Cgroups;
    for landlock in [Landlock::Enforced { abi: 6 }, Landlock::Unavailable] {
        for (cgroups, name, on) in [
            (Cgroups::enforced_on_paper(), "enforced", 1.0),
            (Cgroups::Unavailable, "unavailable", 0.0),
            (Cgroups::enforced_on_paper(), "enforced", 1.0),
            (Cgroups::Off, "off", 0.0),
        ] {
            let both = crate::backend::Confinement { landlock, cgroups };
            let locked = f64::from(u8::from(matches!(both.landlock, Landlock::Enforced { .. })));
            *e.backend.confinement.lock().unwrap() = both;
            let (_, h) = call(&e.app, "GET", "/v1/health", None).await;
            assert_eq!(h["confinement"]["cgroup_v2"], name);
            let s = scrape(&e).await;
            assert_eq!(
                s.value("home_sandbox_confinement_cgroup_v2_enabled", &[]),
                on,
                "{name}"
            );
            assert_eq!(s.value("home_sandbox_confinement_landlock_enabled", &[]), locked);
        }
    }

    // Blind, it still answers, without the numbers it does not have.
    e.probe.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let s = scrape(&e).await;
    assert_eq!(s.value("home_sandbox_up", &[]), 0.0);
    assert!(s.get("home_sandbox_memory_available_bytes", &[]).is_none());
    assert!(s.get("home_sandbox_pool_free_bytes", &[]).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evictions_and_isolated_vms_are_counted() {
    let e = env_with(|c| {
        c.oci_cache_reserve_gib = 0;
        c.active_budget_pct = 9.0;
        c.tier2_evict_high_pct = 90.0;
        c.tier2_evict_low_pct = 50.0;
    });
    e.probe
        .total
        .store(100 << 30, std::sync::atomic::Ordering::SeqCst);
    let a = sandbox(&e, "a", json!({})).await;
    let body = json!({"image": "smoke-docker", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "isolated": true});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let b = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &b, "running").await;
    assert_eq!(scrape(&e).await.value("home_sandbox_isolated_vms", &[]), 1.0);
    for id in [&a, &b] {
        let (s, _) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
        assert_eq!(s, StatusCode::OK);
        let mut fake = e.mgr.fake_allocated.lock().unwrap();
        fake.insert(id.clone(), 9 << 29);
    }
    e.mgr.watchdog_tick().await;
    let s = scrape(&e).await;
    assert_eq!(s.value("home_sandbox_isolated_vms", &[]), 0.0);
    let evicted = s.value("home_sandbox_proactive_evictions_total", &[]);
    assert!(evicted >= 1.0);
    assert_eq!(
        s.value(
            "home_sandbox_sandboxes_destroyed_total",
            &[("trigger", "eviction")]
        ),
        evicted
    );
}

/// Whatever clients name, send or ask for, a scrape holds none of it and never grows past its ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scrape_leaks_nothing_and_stays_small() {
    let e = roomy();
    let mut secrets: Vec<String> = vec![TOKEN.into()];
    for i in 0..12 {
        let labels = json!({format!("lk{i}zq"): format!("lv{i}zq")});
        let name = format!("name{i}zq");
        let id = sandbox(&e, &name, labels.clone()).await;
        let bound = json!({"name": format!("tokname{i}zq"), "label_selector": labels});
        let (tid, tok) = mint(&e, &["read", "lifecycle"], bound).await;
        for (m, uri) in [
            ("GET", format!("/v1/sandboxes/{name}")),
            ("GET", format!("/v1/sandboxes/{id}")),
            ("GET", format!("/v1/sandboxes/missing{i}zq")),
            ("GET", format!("/v1/path{i}zq?q=query{i}zq")),
            ("DELETE", format!("/v1/warm-bases/warm{i}zq")),
            ("POST", format!("/v1/sandboxes/{id}/exec/ex{i}zq/signal")),
            ("PUT", "/v1/sandboxes".into()),
        ] {
            with(&e, &tok, m, &uri, None).await;
            with(&e, TOKEN, m, &uri, None).await;
            with(&e, &format!("wrong{i}zq"), m, &uri, None).await;
        }
        let v = bulk_as(&e, &tok, json!({"labels": labels, "dry_run": i % 2 == 0})).await;
        assert_eq!(v["matched"], 1);
        let hex = |s: &str| s.rsplit('_').next().unwrap().to_string();
        secrets.extend([hex(&id), hex(&tid), hex(&tok)]);
    }
    let (s, text) = scrape_text(&e, TOKEN).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!text.contains("zq"), "{text}");
    for x in secrets {
        assert!(!text.contains(&x), "{x}");
    }
    let got = parse_openmetrics(&text).unwrap_or_else(|x| panic!("{x}\n{text}"));
    assert!(got.samples.len() <= MAX_SERIES, "{}", got.samples.len());

    // Static segments win over `{id}`, as in the router.
    let n = |route: &str, class: &str| {
        got.get(
            "home_sandbox_http_requests_total",
            &[("route", route), ("class", class)],
        )
    };
    assert_eq!(n(BULK, "2xx"), Some(12.0));
    assert_eq!(n(UNMATCHED, "4xx"), Some(36.0));
    let known: BTreeSet<&str> = ROUTES.iter().map(|(_, r)| *r).chain([UNMATCHED]).collect();
    for (f, _, labels, _) in &got.samples {
        if f == "home_sandbox_http_requests" {
            assert!(known.contains(labels[0].1.as_str()), "{labels:?}");
        }
    }
}
