//! OSS Phase 2 (spec §2.6C): `api/openapi.yaml` is the API's contract, and these tests hold the daemon to it.
//!
//! - The YAML parses, is OpenAPI `3.1.x`, every `$ref` resolves, every path parameter is declared, and every operation
//!   has a success response and the bearer scheme.
//! - Routes, exactly both ways: [`ROUTES`] equals the YAML's `(method, path)` set, equals the `.route(...)` calls in
//!   `api.rs` (read as source text), and equals what the live router serves (each entry answered by its handler,
//!   every other method of its path a router `405`).
//! - Error codes, exactly both ways: every code string the daemon can put in an error (collected from the source of
//!   every daemon module, by a small scanner, no regex) is in the `ErrorCode` enum, and every enum member is emitted
//!   somewhere. A module added to `src/` without being added to the scanned sources fails the build of this proof.
//! - Live round trips against the mock backend: `GET /v1/health`, `GET /v1/sandboxes/count`, `POST /v1/sandboxes`,
//!   `POST /v1/sandboxes/bulk-kill`, `PATCH /v1/sandboxes/{id}`, `GET /v1/bases`, `DELETE /v1/bases/gc` and
//!   `POST /v1/sandboxes/{id}/rebase` answer JSON that validates against the YAML's schemas (a hand-written validator:
//!   types, `required`, `enum` / `const`, `additionalProperties: false`), and `POST /v1/sandboxes/{id}/export` and
//!   `GET /metrics` their documented headers. The endpoint routes likewise, against a daemon with a certificate:
//!   `POST /v1/sandboxes/{id}/endpoints` and `DELETE /v1/sandboxes/{id}/endpoints/{port}`.

use crate::api::{access, Access, ROUTES};
use crate::auth::Scope;
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const OPENAPI_YAML: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../api/openapi.yaml"));

/// Every daemon source (the `tests*.rs` modules aside), so an error code is found wherever it is emitted; each
/// file's own `mod tests` is cut off before scanning. `api.rs` first ([`source_routes`] reads it).
/// [`every_daemon_module_is_scanned_for_error_codes`] keeps the list complete.
const SOURCES: &[(&str, &str)] = &[
    ("api.rs", include_str!("api.rs")),
    ("manager.rs", include_str!("manager.rs")),
    ("bases.rs", include_str!("bases.rs")),
    ("base_build.rs", include_str!("base_build.rs")),
    ("endpoint.rs", include_str!("endpoint.rs")),
    ("db.rs", include_str!("db.rs")),
    ("upperfs.rs", include_str!("upperfs.rs")),
    ("storage.rs", include_str!("storage.rs")),
    ("reconcile.rs", include_str!("reconcile.rs")),
    ("admission.rs", include_str!("admission.rs")),
    ("auth.rs", include_str!("auth.rs")),
    ("autosize.rs", include_str!("autosize.rs")),
    ("backend.rs", include_str!("backend.rs")),
    ("balloon.rs", include_str!("balloon.rs")),
    ("cgroup.rs", include_str!("cgroup.rs")),
    ("config.rs", include_str!("config.rs")),
    ("confinement.rs", include_str!("confinement.rs")),
    ("net.rs", include_str!("net.rs")),
    ("shutdown.rs", include_str!("shutdown.rs")),
    ("spawn.rs", include_str!("spawn.rs")),
    ("trash.rs", include_str!("trash.rs")),
    ("vsock.rs", include_str!("vsock.rs")),
    ("guest.rs", include_str!("guest.rs")),
    ("files.rs", include_str!("files.rs")),
    ("procs.rs", include_str!("procs.rs")),
    ("lib.rs", include_str!("lib.rs")),
    ("main.rs", include_str!("main.rs")),
    ("metrics.rs", include_str!("metrics.rs")),
];

/// M6: the error-code scan covers every `src/*.rs` of the daemon (test modules aside): a new module that could emit
/// a code cannot be left out of [`SOURCES`] unnoticed.
#[test]
fn every_daemon_module_is_scanned_for_error_codes() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut on_disk = BTreeSet::new();
    for ent in std::fs::read_dir(&dir).unwrap() {
        let name = ent.unwrap().file_name().to_string_lossy().into_owned();
        if name.ends_with(".rs") && !name.starts_with("tests") {
            on_disk.insert(name);
        }
    }
    let scanned: BTreeSet<String> = SOURCES.iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(scanned.len(), SOURCES.len(), "SOURCES has duplicates");
    assert_eq!(
        on_disk, scanned,
        "SOURCES must list every daemon module exactly (add the new one with include_str!)"
    );
    assert_eq!(SOURCES[0].0, "api.rs", "source_routes reads SOURCES[0]");
}

const HTTP_METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

pub(crate) fn doc() -> Value {
    serde_norway::from_str(OPENAPI_YAML).expect("api/openapi.yaml parses")
}

/// `src` without its `#[cfg(test)] mod tests` (if any): only what the daemon really runs.
fn non_test(src: &str) -> &str {
    match src.find("#[cfg(test)]\nmod tests") {
        Some(i) => &src[..i],
        None => src,
    }
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `(METHOD, path)` of every `.route("path", <method router>)` call in `api.rs`: the path literal, and each method
/// function (`get(`, `post(`, `axum::routing::delete(`, ...) called in the method router up to the `.route(`'s own
/// closing parenthesis.
fn source_routes() -> BTreeSet<(String, String)> {
    let src = non_test(SOURCES[0].1);
    let mut out = BTreeSet::new();
    let mut rest = src;
    while let Some(i) = rest.find(".route(") {
        // rustfmt puts a long call's path on a line of its own. Not a literal: a comment about `.route(...)`.
        rest = rest[i + ".route(".len()..].trim_start();
        let Some(literal) = rest.strip_prefix('"') else {
            continue;
        };
        rest = literal;
        let end = rest.find('"').expect("closed path literal");
        let path = rest[..end].to_string();
        // The method router: up to the parenthesis closing `.route(`.
        let mut depth = 1usize;
        let mut stop = rest.len();
        for (j, c) in rest[end + 1..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        stop = end + 1 + j;
                        break;
                    }
                }
                _ => {}
            }
        }
        let expr = &rest[end + 1..stop];
        let mut word = String::new();
        let mut methods = 0;
        for c in expr.chars() {
            if is_ident(c) {
                word.push(c);
                continue;
            }
            if c == '(' && HTTP_METHODS.contains(&word.as_str()) {
                out.insert((word.to_ascii_uppercase(), path.clone()));
                methods += 1;
            }
            word.clear();
        }
        assert!(methods > 0, "no method found in .route(\"{path}\", {expr})");
        rest = &rest[stop..];
    }
    out
}

fn routes_table() -> BTreeSet<(String, String)> {
    let set: BTreeSet<(String, String)> = ROUTES
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect();
    assert_eq!(set.len(), ROUTES.len(), "ROUTES has duplicates");
    set
}

fn yaml_routes(doc: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().expect("paths") {
        for k in item.as_object().expect("path item").keys() {
            if HTTP_METHODS.contains(&k.as_str()) {
                assert!(
                    out.insert((k.to_ascii_uppercase(), path.clone())),
                    "{k} {path} twice"
                );
            }
        }
    }
    out
}

#[test]
fn openapi_document_is_well_formed() {
    let d = doc();
    let v = d["openapi"].as_str().expect("openapi is a string");
    assert!(v.starts_with("3.1."), "openapi {v}");
    assert!(d["info"]["title"].is_string() && d["info"]["version"].is_string());
    assert_eq!(d["components"]["securitySchemes"]["bearerAuth"]["type"], "http");
    assert_eq!(
        d["components"]["securitySchemes"]["bearerAuth"]["scheme"],
        "bearer"
    );
    assert_eq!(
        d["security"],
        json!([{"bearerAuth": []}]),
        "every route needs the token"
    );

    // Every `$ref` resolves (a local JSON pointer).
    fn refs(d: &Value, v: &Value, at: &str) {
        match v {
            Value::Object(o) => {
                if let Some(r) = o.get("$ref") {
                    let r = r.as_str().unwrap_or_else(|| panic!("{at}: $ref is not a string"));
                    let p = r
                        .strip_prefix('#')
                        .unwrap_or_else(|| panic!("{at}: non-local $ref {r}"));
                    assert!(d.pointer(p).is_some(), "{at}: dangling $ref {r}");
                }
                for (k, x) in o {
                    refs(d, x, &format!("{at}/{k}"));
                }
            }
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, x)| refs(d, x, &format!("{at}/{i}"))),
            _ => {}
        }
    }
    refs(&d, &d, "#");

    // Every operation: its path's `{params}` declared `in: path` (on the path item or the operation), a success
    // response, and no security override.
    for (path, item) in d["paths"].as_object().unwrap() {
        let want: BTreeSet<String> = path
            .split('{')
            .skip(1)
            .map(|s| s.split('}').next().unwrap().to_string())
            .collect();
        let declared = |ps: &Value| -> Vec<String> {
            ps.as_array()
                .map(|a| {
                    a.iter()
                        .map(|p| resolve(&d, p))
                        .filter(|p| p["in"] == "path")
                        .map(|p| {
                            assert_eq!(p["required"], true, "{path}: path parameters are required");
                            p["name"].as_str().unwrap().to_string()
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        for (m, op) in item.as_object().unwrap() {
            if !HTTP_METHODS.contains(&m.as_str()) {
                continue;
            }
            let mut got: BTreeSet<String> = declared(&item["parameters"]).into_iter().collect();
            got.extend(declared(&op["parameters"]));
            assert_eq!(got, want, "{m} {path}: path parameters");
            let codes: Vec<&String> = op["responses"].as_object().expect("responses").keys().collect();
            assert!(
                codes.iter().any(|c| c.starts_with('2') || c.as_str() == "101"),
                "{m} {path}: no success response in {codes:?}"
            );
            assert!(op.get("security").is_none(), "{m} {path}: security override");
            assert!(op["operationId"].is_string(), "{m} {path}: operationId");
            // Who may call it, exactly as the daemon decides it, and the two refusals every route has.
            let scope = match access(&m.to_ascii_uppercase(), path) {
                Some(Access::Root) => "root",
                Some(Access::Scoped(s, _)) => s.as_str(),
                None => panic!("{m} {path}: api::access does not know it"),
            };
            assert_eq!(op["x-required-scope"], scope, "{m} {path}: x-required-scope");
            for (status, name) in [("401", "Unauthorized"), ("403", "Forbidden")] {
                assert_eq!(
                    op["responses"][status]["$ref"],
                    format!("#/components/responses/{name}"),
                    "{m} {path}: {status}"
                );
            }
        }
    }
}

/// The documented bounds of `disk_gib` are the daemon's own.
#[test]
fn openapi_disk_bounds_are_the_daemons() {
    let d = doc();
    let disk = &d["components"]["schemas"]["CreateRequest"]["properties"]["disk_gib"];
    let (lo, hi, _) = crate::config::DISK_GIB;
    assert_eq!(
        (disk["minimum"].as_u64(), disk["maximum"].as_u64()),
        (Some(lo.into()), Some(hi.into()))
    );
}

#[test]
fn openapi_routes_match_api_routes_exactly() {
    let table = routes_table();
    let yaml = yaml_routes(&doc());
    let undocumented: Vec<_> = table.difference(&yaml).collect();
    let ghosts: Vec<_> = yaml.difference(&table).collect();
    assert!(
        undocumented.is_empty() && ghosts.is_empty(),
        "api::ROUTES vs api/openapi.yaml: undocumented {undocumented:?}, ghost {ghosts:?}"
    );
    // And the `.route(...)` calls of `router()` name exactly ROUTES.
    let src = source_routes();
    let extra: Vec<_> = src.difference(&table).collect();
    let missing: Vec<_> = table.difference(&src).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "router() registers routes api::ROUTES lacks: {extra:?}; api::ROUTES has routes router() does not register: \
         {missing:?}"
    );
}

/// What answered a request: the router itself (no route: its JSON `404 no such route`; a method the route does not
/// serve: `405`), or a handler (any status).
#[derive(Debug, PartialEq)]
enum Answer {
    RouterNotFound,
    MethodNotAllowed,
    Handler(StatusCode),
}

async fn answer(e: &Env, method: &str, path: &str) -> Answer {
    let (s, b, _) = call_raw(&e.app, method, path, None, Some(&format!("Bearer {TOKEN}"))).await;
    if s == StatusCode::METHOD_NOT_ALLOWED {
        return Answer::MethodNotAllowed;
    }
    let router_404 = json!({"error": {"code": "not_found", "message": "no such route"}});
    if s == StatusCode::NOT_FOUND && serde_json::from_slice::<Value>(&b).ok().as_ref() == Some(&router_404) {
        return Answer::RouterNotFound;
    }
    Answer::Handler(s)
}

/// A concrete request path for a route template: ids of nothing that exists, so no handler does real work.
fn concrete(path: &str) -> String {
    path.replace("{id}", "sbx_00000000000000a1")
        .replace("{exec_id}", "ex_0")
        .replace("{proc_id}", "proc_0")
        .replace("{name}", "no-such-warm-base")
        .replace("{port}", "8931")
}

#[tokio::test]
async fn api_routes_are_exactly_what_the_router_serves() {
    let e = env();
    let mut by_path: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &(m, p) in ROUTES {
        by_path.entry(p).or_default().insert(m);
        let a = answer(&e, m, &concrete(p)).await;
        assert!(
            matches!(a, Answer::Handler(_)),
            "{m} {p} is in api::ROUTES but the router answers {a:?}"
        );
    }
    // Every other method of a served path is the router's 405.
    for (p, methods) in by_path {
        for m in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            if methods.contains(m) {
                continue;
            }
            let a = answer(&e, m, &concrete(p)).await;
            assert_eq!(a, Answer::MethodNotAllowed, "{m} {p} is not in api::ROUTES");
        }
    }
}

/// Reads the code token after `s`'s leading whitespace: `Some(Ok(literal))`, `Some(Err(identifier))` (the last path
/// segment of `crate::manager::ERR_X`, or a variable), or `None` for anything else.
fn code_token(s: &str) -> Option<Result<String, String>> {
    let s = s.trim_start();
    if let Some(r) = s.strip_prefix('"') {
        return Some(Ok(r[..r.find('"')?].to_string()));
    }
    let path: String = s.chars().take_while(|c| is_ident(*c) || *c == ':').collect();
    let last = path.rsplit("::").next()?;
    (!last.is_empty()).then(|| Err(last.to_string()))
}

/// `s` after leading whitespace, if it starts with `p`.
fn eat<'a>(s: &'a str, p: &str) -> Option<&'a str> {
    s.trim_start().strip_prefix(p)
}

/// Every `const NAME: &str = "value";` of the sources.
fn str_consts() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (_, src) in SOURCES {
        let mut rest = non_test(src);
        while let Some(i) = rest.find("const ") {
            rest = &rest[i + "const ".len()..];
            let name: String = rest.chars().take_while(|c| is_ident(*c)).collect();
            let v = eat(&rest[name.len()..], ":")
                .and_then(|r| eat(r, "&str"))
                .or_else(|| eat(&rest[name.len()..], ":").and_then(|r| eat(r, "&'static str")))
                .and_then(|r| eat(r, "="))
                .and_then(code_token);
            if let Some(Ok(v)) = v {
                out.insert(name, v);
            }
        }
    }
    out
}

/// Every error code the daemon can put in a response or an exec stream, by the source text:
/// - `ApiErr(StatusCode::X, <code>, ..)`, `coded(<status>, <code>, ..)`, `Fail::Coded(<status>, <code>, ..)`,
///   `Fail::Detailed(<status>, <code>, ..)`;
/// - `"code": <code>` in a `json!` (exec stream `error` frames, the quota error); a lowercase variable there is a
///   guest agent's own code, passed through, and is skipped;
/// - every `ERR_*` constant, and `db::NAME_CONFLICT` (a message prefix the manager maps to `name_conflict`).
///
/// `<code>` is a string literal or a constant (resolved through [`str_consts`]); anything else after a matching
/// prefix (a variable, a struct definition, a match arm) is not a call site and is skipped.
fn emitted_codes() -> BTreeMap<String, String> {
    let consts = str_consts();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut add = |code: String, at: String| {
        assert!(
            !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{at}: {code:?} does not look like an error code"
        );
        out.entry(code).or_insert(at);
    };
    let resolve_const = |tok: Result<String, String>, at: &str| -> Option<String> {
        match tok {
            Ok(lit) => Some(lit),
            Err(id)
                if id
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()) =>
            {
                Some(
                    consts
                        .get(&id)
                        .unwrap_or_else(|| panic!("{at}: unknown constant {id}"))
                        .clone(),
                )
            }
            Err(_) => None,
        }
    };
    for (file, src) in SOURCES {
        let src = non_test(src);
        let line = |i: usize| src[..i].matches('\n').count() + 1;
        for needle in [
            "ApiErr(",
            "coded(",
            "Fail::Coded(",
            "Fail::Detailed(",
            "\"code\":",
        ] {
            let mut from = 0;
            while let Some(i) = src[from..].find(needle).map(|i| i + from) {
                from = i + needle.len();
                if needle != "\"code\":" && src[..i].chars().next_back().is_some_and(is_ident) {
                    continue; // part of a longer name
                }
                let line_start = src[..i].rfind('\n').map_or(0, |n| n + 1);
                if src[line_start..i].trim_start().starts_with("//") {
                    continue; // a comment (the module docs quote frames)
                }
                let at = format!("{file}:{}", line(i));
                let args = &src[from..];
                let tok = match needle {
                    "\"code\":" => code_token(args),
                    "ApiErr(" => eat(args, "StatusCode::")
                        .map(|r| r.trim_start_matches(|c: char| c.is_ascii_uppercase() || c == '_'))
                        .and_then(|r| eat(r, ","))
                        .and_then(code_token),
                    _ => {
                        let r = args.trim_start();
                        let digits = r.len() - r.trim_start_matches(|c: char| c.is_ascii_digit()).len();
                        (digits > 0)
                            .then(|| eat(&r[digits..], ","))
                            .flatten()
                            .and_then(code_token)
                    }
                };
                if let Some(code) = tok.and_then(|t| resolve_const(t, &at)) {
                    add(code, at);
                }
            }
        }
    }
    for (name, v) in &consts {
        if name.starts_with("ERR_") {
            add(v.clone(), format!("const {name}"));
        }
    }
    let nc = consts.get("NAME_CONFLICT").expect("db::NAME_CONFLICT");
    add(
        nc.trim_end_matches([':', ' ']).to_string(),
        "const NAME_CONFLICT".into(),
    );
    out
}

#[test]
fn error_codes_match_the_openapi_enum_exactly() {
    let d = doc();
    let documented: BTreeSet<String> = d["components"]["schemas"]["ErrorCode"]["enum"]
        .as_array()
        .expect("ErrorCode enum")
        .iter()
        .map(|v| v.as_str().expect("string code").to_string())
        .collect();
    let emitted = emitted_codes();
    // Sanity: the scanner sees every kind of site.
    for c in [
        "bad_request",            // ApiErr(..)
        "invalid_input",          // coded(..), ERR_INVALID_INPUT
        "snapshot_requires_stop", // Fail::Detailed(..)
        "provider_paused",        // Fail::Coded(..)
        "agent_lost",             // "code": in an exec stream frame
        "persistent_quota_exceeded",
        "name_conflict",
    ] {
        assert!(emitted.contains_key(c), "scanner missed {c}: {emitted:?}");
    }
    let undocumented: Vec<_> = emitted.iter().filter(|(c, _)| !documented.contains(*c)).collect();
    assert!(
        undocumented.is_empty(),
        "error codes the daemon emits but ErrorCode lacks: {undocumented:?}"
    );
    let ghosts: Vec<_> = documented.iter().filter(|c| !emitted.contains_key(*c)).collect();
    assert!(
        ghosts.is_empty(),
        "ErrorCode members the daemon never emits: {ghosts:?}"
    );
}

fn resolve<'a>(d: &'a Value, mut s: &'a Value) -> &'a Value {
    for _ in 0..32 {
        match s.get("$ref").and_then(Value::as_str) {
            Some(r) => {
                s = d
                    .pointer(r.strip_prefix('#').expect("local $ref"))
                    .unwrap_or_else(|| panic!("dangling $ref {r}"))
            }
            None => return s,
        }
    }
    panic!("$ref loop")
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        other => panic!("unknown schema type {other}"),
    }
}

/// Validates `v` against schema `s` of document `d` (the subset of JSON Schema the contract's JSON bodies use:
/// `$ref`, `allOf`, `oneOf` / `anyOf`, `type`, `enum`, `const`, `properties`, `required`, `additionalProperties`,
/// `items`); every mismatch goes to `errs` with its location. Property names in `relax` are not required.
fn validate(d: &Value, s: &Value, v: &Value, at: &str, relax: &[&str], errs: &mut Vec<String>) {
    let s = resolve(d, s);
    for sub in s["allOf"].as_array().into_iter().flatten() {
        validate(d, sub, v, at, relax, errs);
    }
    for (kw, exactly_one) in [("oneOf", true), ("anyOf", false)] {
        if let Some(alts) = s[kw].as_array() {
            let ok = alts
                .iter()
                .filter(|alt| {
                    let mut e = vec![];
                    validate(d, alt, v, at, relax, &mut e);
                    e.is_empty()
                })
                .count();
            if ok == 0 || (exactly_one && ok > 1) {
                errs.push(format!("{at}: {v} matches {ok} of the {kw} alternatives"));
            }
        }
    }
    match &s["type"] {
        Value::String(t) if !type_ok(t, v) => errs.push(format!("{at}: {v} is not {t}")),
        Value::Array(ts) if !ts.iter().any(|t| type_ok(t.as_str().expect("type name"), v)) => {
            errs.push(format!("{at}: {v} is none of {ts:?}"))
        }
        _ => {}
    }
    if let Some(en) = s["enum"].as_array() {
        if !en.contains(v) {
            errs.push(format!("{at}: {v} is not one of {en:?}"));
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            errs.push(format!("{at}: {v} is not {c}"));
        }
    }
    if let Value::Object(o) = v {
        let props = s["properties"].as_object();
        for r in s["required"].as_array().into_iter().flatten() {
            let r = r.as_str().expect("required name");
            if !relax.contains(&r) && !o.contains_key(r) {
                errs.push(format!("{at}: required {r:?} missing"));
            }
        }
        for (k, x) in o {
            let here = format!("{at}.{k}");
            match (props.and_then(|p| p.get(k)), s.get("additionalProperties")) {
                (Some(ps), _) => validate(d, ps, x, &here, relax, errs),
                (None, Some(Value::Bool(false))) => errs.push(format!("{here}: undocumented key")),
                (None, Some(ap @ Value::Object(_))) => validate(d, ap, x, &here, relax, errs),
                _ => {}
            }
        }
    }
    if let (Value::Array(a), Some(items)) = (v, s.get("items")) {
        for (i, x) in a.iter().enumerate() {
            validate(d, items, x, &format!("{at}[{i}]"), relax, errs);
        }
    }
}

fn operation<'a>(d: &'a Value, method: &str, path: &str) -> &'a Value {
    let op = &d["paths"][path][method.to_ascii_lowercase()];
    assert!(op.is_object(), "{method} {path} is not documented");
    op
}

/// Asserts `v`, answered with `status` by `method path`, matches that response's documented JSON schema.
pub(crate) fn check_response(
    d: &Value,
    method: &str,
    path: &str,
    status: StatusCode,
    v: &Value,
    relax: &[&str],
) {
    let resp = resolve(d, &operation(d, method, path)["responses"][status.as_str()]);
    let schema = &resp["content"]["application/json"]["schema"];
    assert!(
        schema.is_object(),
        "{method} {path}: no JSON schema documented for {status}"
    );
    let mut errs = vec![];
    validate(d, schema, v, "$", relax, &mut errs);
    assert!(
        errs.is_empty(),
        "{method} {path} {status} does not match the contract:\n  {}\nbody: {v}",
        errs.join("\n  ")
    );
}

/// Asserts `v` is an event the SSE stream `GET path` documents.
pub(crate) fn check_event(d: &Value, path: &str, v: &Value) {
    let schema =
        &operation(d, "GET", path)["responses"]["200"]["content"]["text/event-stream"]["x-event-schema"];
    assert!(schema.is_object(), "{path}: no event schema");
    let mut errs = vec![];
    validate(d, schema, v, "$", &[], &mut errs);
    assert!(errs.is_empty(), "{path} event {v}: {errs:?}");
}

/// Asserts the request body `v` is valid for `method path` (the tests send what the contract allows).
pub(crate) fn check_request(d: &Value, method: &str, path: &str, v: &Value) {
    let schema = &operation(d, method, path)["requestBody"]["content"]["application/json"]["schema"];
    let mut errs = vec![];
    validate(d, schema, v, "$", &[], &mut errs);
    assert!(errs.is_empty(), "{method} {path} request {v}: {errs:?}");
}

#[tokio::test]
async fn live_responses_match_the_openapi_schemas() {
    let d = doc();
    let e = env();

    let (s, v) = call(&e.app, "GET", "/v1/health", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "GET", "/v1/health", s, &v, &[]);
    // The mock backend confines nothing, and says so.
    assert_eq!(
        v["confinement"],
        json!({"landlock": "off", "landlock_abi": null, "cgroup_v2": "off"})
    );
    let mut on = v.clone();
    on["confinement"] = json!({"landlock": "enforced", "landlock_abi": 4, "cgroup_v2": "unavailable"});
    check_response(&d, "GET", "/v1/health", s, &on, &[]);

    // A named, labelled ephemeral sandbox.
    let req = json!({"image": "smoke-docker", "thread": "thr_contract", "vcpu": 1, "mem_mib": 512, "disk_gib": 4,
        "name": "contract-a", "labels": {"team": "core"}});
    check_request(&d, "POST", "/v1/sandboxes", &req);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(req)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    check_response(&d, "POST", "/v1/sandboxes", s, &v, &[]);
    let id = v["id"].as_str().unwrap().to_string();
    let row = wait_state(&e, &id, "running").await;
    check_response(&d, "GET", "/v1/sandboxes/{id}", StatusCode::OK, &row, &[]);

    // Made persistent (pins its base), renamed, relabelled, TTL cleared.
    let patch = json!({"persistent": true, "name": "contract-b", "labels": {"env": "dev"}, "ttl_s": null});
    check_request(&d, "PATCH", "/v1/sandboxes/{id}", &patch);
    let (s, v) = call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), Some(patch)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "PATCH", "/v1/sandboxes/{id}", s, &v, &[]);
    assert_eq!(
        (v["persistent"].as_bool(), v["name"].as_str()),
        (Some(true), Some("contract-b"))
    );

    let (s, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "GET", "/v1/sandboxes/count", s, &v, &[]);
    assert_eq!(
        (v["active"].as_u64(), v["persistent"].as_u64()),
        (Some(1), Some(1)),
        "{v}"
    );

    let (s, v) = call(&e.app, "GET", "/v1/sandboxes?persistent=true&label=env=dev", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "GET", "/v1/sandboxes", s, &v, &[]);
    assert_eq!(v["sandboxes"].as_array().map(Vec::len), Some(1), "{v}");

    // A bulk kill: a preview, then with one sandbox in each list it can be in.
    let bulk = "/v1/sandboxes/bulk-kill";
    let mut ids = vec![];
    for i in 0..2 {
        let req = json!({"image": "smoke-docker", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "labels": {"env": "dev"},
            "name": format!("bulk-{i}")});
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(req)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        ids.push(v["id"].as_str().unwrap().to_string());
        wait_state(&e, &ids[i], "running").await;
    }
    let busy = e.mgr.hold_lock(&ids[1]).await;
    for (dry_run, counts) in [(true, [0, 2, 1, 0]), (false, [1, 0, 1, 1])] {
        let req =
            json!({"labels": {"env": "dev"}, "states": ["running"], "dry_run": dry_run, "force": false});
        check_request(&d, "POST", bulk, &req);
        let (s, v) = call(&e.app, "POST", bulk, Some(req)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        check_response(&d, "POST", bulk, s, &v, &[]);
        let got = ["killed", "would_kill", "skipped", "failed"].map(|k| v[k].as_array().unwrap().len());
        assert_eq!(got, counts, "{v}");
    }
    drop(busy);
    let (s, v) = call(&e.app, "POST", bulk, None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    check_response(&d, "POST", bulk, s, &v, &[]);
    let (s, v) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{}", ids[1]), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // The scrape (text, not JSON): its media type and headers.
    let auth = format!("Bearer {TOKEN}");
    let (s, _, h) = call_raw(&e.app, "GET", "/metrics", None, Some(&auth)).await;
    assert_eq!(s, StatusCode::OK);
    let ok = &operation(&d, "GET", "/metrics")["responses"]["200"];
    let media = h["content-type"].to_str().unwrap();
    assert!(ok["content"][media].is_object(), "{media}");
    assert_eq!(ok["headers"]["Cache-Control"]["schema"]["const"], "no-store");
    assert_eq!(h["cache-control"], "no-store");

    // The error shape: a persistent sandbox's DELETE without `force`.
    let (s, v) = call(&e.app, "DELETE", "/v1/sandboxes/contract-b", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    check_response(&d, "DELETE", "/v1/sandboxes/{id}", s, &v, &[]);
    assert_eq!(v["error"]["code"], "persistent_sandbox");

    // The workspace export (headers; the body is a stream, not JSON), while it runs.
    let (s, b, h) = call_raw(
        &e.app,
        "POST",
        "/v1/sandboxes/contract-b/export",
        Some(json!({"format": "tar.zst"})),
        Some(&format!("Bearer {TOKEN}")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    check_request(
        &d,
        "POST",
        "/v1/sandboxes/{id}/export",
        &json!({"format": "tar.zst"}),
    );
    let ok = &operation(&d, "POST", "/v1/sandboxes/{id}/export")["responses"]["200"];
    assert!(ok["content"]["application/zstd"].is_object());
    for k in ["content-disposition", "x-export-format"] {
        assert!(h.contains_key(k), "{k}");
        let documented = ok["headers"]
            .as_object()
            .unwrap()
            .keys()
            .any(|x| x.eq_ignore_ascii_case(k));
        assert!(documented, "{k} is not documented");
    }
    assert_eq!(h["content-type"], "application/zstd");

    // Rebase (stopped by a kill: persistent, so `stopped`), onto a second base, in place.
    let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    std::fs::write(e.cfg.bases_dir.join("dev.erofs"), b"erofs dev").unwrap();
    let req = json!({"target_base": "dev", "mode": "in_place"});
    check_request(&d, "POST", "/v1/sandboxes/{id}/rebase", &req);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/contract-b/rebase", Some(req)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "POST", "/v1/sandboxes/{id}/rebase", s, &v, &[]);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes/contract-b/rebase",
        Some(json!({"target_base": "nope"})),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("base_not_found")),
        "{v}"
    );
    check_response(&d, "POST", "/v1/sandboxes/{id}/rebase", s, &v, &[]);

    // Bases (with the pins and the store) and the store GC.
    // An unreferenced store blob, for the GC to remove.
    let stray = "a".repeat(64);
    let store = e.cfg.bases_dir.join(".store");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join(format!("{stray}.erofs")), b"stray").unwrap();
    let (s, v) = call(&e.app, "GET", "/v1/bases", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "GET", "/v1/bases", s, &v, &[]);
    assert!(v["pinned_store"].as_array().is_some_and(|a| a.len() >= 3), "{v}");
    assert!(v["bases"].as_array().is_some_and(|a| a.len() == 2), "{v}");
    let (s, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "DELETE", "/v1/bases/gc", s, &v, &[]);
    // The stray blob goes; the target base this sandbox is pinned to now stays.
    assert!(v["removed"].as_array().unwrap().contains(&json!(stray)), "{v}");
    let pinned = e.mgr.get(&id).unwrap().base_sha256.unwrap();
    assert!(!v["removed"].as_array().unwrap().contains(&json!(pinned)), "{v}");
    assert!(store.join(format!("{pinned}.erofs")).is_file());
}

/// Opening and revoking an endpoint (private and public), and the revocation's errors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_endpoint_responses_match_the_openapi_schemas() {
    const OPEN: &str = "/v1/sandboxes/{id}/endpoints";
    const REVOKE: &str = "/v1/sandboxes/{id}/endpoints/{port}";
    let d = doc();
    let ep = crate::tests_p4::ep_env();
    let e = &ep.e;
    let req = json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "inbound": "open"});
    check_request(&d, "POST", "/v1/sandboxes", &req);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(req)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    for public in [false, true] {
        let req = json!({"port": 8931, "public": public});
        check_request(&d, "POST", OPEN, &req);
        let (s, v) = call(
            &e.app,
            "POST",
            &format!("/v1/sandboxes/{id}/endpoints"),
            Some(req),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        check_response(&d, "POST", OPEN, s, &v, &[]);
        for was_open in [true, false] {
            let uri = format!("/v1/sandboxes/{id}/endpoints/8931?public={public}");
            let (s, v) = call(&e.app, "DELETE", &uri, None).await;
            assert_eq!(
                (s, v["was_open"].as_bool()),
                (StatusCode::OK, Some(was_open)),
                "{v}"
            );
            check_response(&d, "DELETE", REVOKE, s, &v, &[]);
        }
    }
    for (uri, want) in [
        (format!("/v1/sandboxes/{id}/endpoints/0"), StatusCode::BAD_REQUEST),
        (
            "/v1/sandboxes/sbx_00000000000000a1/endpoints/8931".to_string(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (s, v) = call(&e.app, "DELETE", &uri, None).await;
        assert_eq!(s, want, "{v}");
        check_response(&d, "DELETE", REVOKE, s, &v, &[]);
    }
    let (s, b, _) = call_raw(
        &e.app,
        "DELETE",
        &format!("/v1/sandboxes/{id}/endpoints/8931"),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    check_response(&d, "DELETE", REVOKE, s, &serde_json::from_slice(&b).unwrap(), &[]);
    // The contract itself: an `expires_at` is a whole number from 1, `lifetime` is required, `revoked` is `true`.
    let schemas = &d["components"]["schemas"];
    let errs = |name: &str, v: Value| {
        let mut errs = vec![];
        validate(&d, &schemas[name], &v, "$", &[], &mut errs);
        errs.len()
    };
    let opened = json!({"url": "https://h/", "port": 1, "public": true, "private": false, "lifetime": "until_stopped"});
    assert_eq!(errs("Endpoint", opened.clone()), 0);
    for (k, v, bad) in [
        ("expires_at", json!(1_800_000_000), 0),
        ("expires_at", json!("soon"), 1),
        ("lifetime", json!("forever"), 1),
        ("other", json!(1), 1),
    ] {
        let mut o = opened.clone();
        o[k] = v;
        assert_eq!(errs("Endpoint", o.clone()), bad, "{o}");
    }
    assert_eq!(schemas["Endpoint"]["properties"]["expires_at"]["minimum"], 1);
    let revoked = json!({"port": 1, "public": true, "revoked": false, "was_open": true});
    assert_eq!(errs("EndpointRevoked", revoked), 1);
}

#[tokio::test]
async fn token_responses_match_the_openapi_schemas() {
    let d = doc();
    let e = env();
    let scopes: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(d["components"]["schemas"]["TokenScope"]["enum"], json!(scopes));

    let mut made = vec![];
    for req in [
        json!({"name": "all", "scopes": scopes, "never_expires": true}),
        json!({"name": "ci", "scopes": ["read"], "label_selector": {"env": "ci"}, "ttl_s": 600}),
        json!({"name": "nulls", "scopes": ["read"], "sandbox_id": null, "label_selector": null, "ttl_s": null}),
    ] {
        check_request(&d, "POST", "/v1/tokens", &req);
        let (s, v) = call(&e.app, "POST", "/v1/tokens", Some(req)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        check_response(&d, "POST", "/v1/tokens", s, &v, &[]);
        made.push(v);
    }
    let id = made[1]["id"].as_str().unwrap();
    let auth = format!("Bearer {}", made[1]["token"].as_str().unwrap());
    let (s, b, _) = call_raw(&e.app, "GET", "/v1/sandboxes/count", None, Some(&auth)).await;
    assert_eq!(s, StatusCode::OK);
    let v = serde_json::from_slice(&b).unwrap();
    check_response(&d, "GET", "/v1/sandboxes/count", s, &v, &[]);
    // The error shape of a refusal.
    let (s, b, _) = call_raw(&e.app, "GET", "/v1/tokens", None, Some(&auth)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let v = serde_json::from_slice(&b).unwrap();
    check_response(&d, "GET", "/v1/tokens", s, &v, &[]);

    for _ in 0..2 {
        let (s, v) = call(&e.app, "DELETE", &format!("/v1/tokens/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        check_response(&d, "DELETE", "/v1/tokens/{id}", s, &v, &[]);
    }
    for (q, n) in [("", 2), ("?include_revoked=true", 3)] {
        let (s, v) = call(&e.app, "GET", &format!("/v1/tokens{q}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        check_response(&d, "GET", "/v1/tokens", s, &v, &[]);
        assert_eq!(v["tokens"].as_array().map(Vec::len), Some(n), "{v}");
    }
}
