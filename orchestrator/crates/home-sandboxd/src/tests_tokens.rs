//! Scoped API tokens: who may do what on every route, and what a token that may not learns (nothing).

use crate::api::{access, Access, On, ROUTES};
use crate::auth::{authenticate, Scope, Token};
use crate::tests::*;
use axum::body::{Body, Bytes};
use axum::http::{header, Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const ALL_SCOPES: [&str; 6] = ["bases", "exec", "files", "lifecycle", "ports", "read"];
/// A sandbox id nobody has.
const NOBODY: &str = "sbx_00000000000000a1";

/// The spec's matrix, written out again on purpose: `(method, route, scope)`, `None` for root only.
const MATRIX: &[(&str, &str, Option<&str>)] = &[
    ("GET", "/v1/health", Some("read")),
    ("GET", "/metrics", Some("read")),
    ("GET", "/v1/bases", Some("read")),
    ("DELETE", "/v1/bases/gc", Some("bases")),
    ("POST", "/v1/bases/build", Some("bases")),
    ("GET", "/v1/warm-bases", Some("read")),
    ("POST", "/v1/warm-bases", Some("lifecycle")),
    ("DELETE", "/v1/warm-bases/{name}", Some("lifecycle")),
    ("GET", "/v1/sandboxes", Some("read")),
    ("GET", "/v1/sandboxes/count", Some("read")),
    ("POST", "/v1/sandboxes", Some("lifecycle")),
    ("POST", "/v1/sandboxes/bulk-kill", Some("lifecycle")),
    ("GET", "/v1/sandboxes/{id}", Some("read")),
    ("PATCH", "/v1/sandboxes/{id}", Some("lifecycle")),
    ("DELETE", "/v1/sandboxes/{id}", Some("lifecycle")),
    ("POST", "/v1/sandboxes/{id}/stop", Some("lifecycle")),
    ("POST", "/v1/sandboxes/{id}/kill", Some("lifecycle")),
    ("POST", "/v1/sandboxes/{id}/resume", Some("lifecycle")),
    ("POST", "/v1/sandboxes/{id}/rebase", Some("lifecycle")),
    ("POST", "/v1/sandboxes/{id}/exec", Some("exec")),
    ("GET", "/v1/sandboxes/{id}/exec/ws", Some("exec")),
    ("POST", "/v1/sandboxes/{id}/exec/{exec_id}/signal", Some("exec")),
    ("POST", "/v1/sandboxes/{id}/sync", Some("files")),
    ("POST", "/v1/sandboxes/{id}/export", Some("files")),
    ("GET", "/v1/sandboxes/{id}/files/stat", Some("files")),
    ("GET", "/v1/sandboxes/{id}/files/list", Some("files")),
    ("GET", "/v1/sandboxes/{id}/files/content", Some("files")),
    ("PUT", "/v1/sandboxes/{id}/files/content", Some("files")),
    ("POST", "/v1/sandboxes/{id}/files/mkdir", Some("files")),
    ("POST", "/v1/sandboxes/{id}/files/move", Some("files")),
    ("DELETE", "/v1/sandboxes/{id}/files", Some("files")),
    ("GET", "/v1/sandboxes/{id}/files/watch", Some("files")),
    ("POST", "/v1/sandboxes/{id}/processes", Some("exec")),
    ("GET", "/v1/sandboxes/{id}/processes", Some("exec")),
    ("GET", "/v1/sandboxes/{id}/processes/{proc_id}", Some("exec")),
    (
        "GET",
        "/v1/sandboxes/{id}/processes/{proc_id}/output",
        Some("exec"),
    ),
    (
        "POST",
        "/v1/sandboxes/{id}/processes/{proc_id}/stdin",
        Some("exec"),
    ),
    (
        "POST",
        "/v1/sandboxes/{id}/processes/{proc_id}/signal",
        Some("exec"),
    ),
    ("DELETE", "/v1/sandboxes/{id}/processes/{proc_id}", Some("exec")),
    ("POST", "/v1/sandboxes/{id}/endpoints", Some("ports")),
    ("DELETE", "/v1/sandboxes/{id}/endpoints/{port}", Some("ports")),
    ("POST", "/v1/tokens", None),
    ("GET", "/v1/tokens", None),
    ("DELETE", "/v1/tokens/{id}", None),
];

fn at(route: &str, sandbox: &str) -> String {
    route
        .replace("{id}", sandbox)
        .replace("{exec_id}", "ex_0")
        .replace("{proc_id}", "proc_0")
        .replace("{port}", "80")
        .replace("{name}", "no-such-warm-base")
}

/// One request with `token` as the Bearer.
pub(crate) async fn with(
    e: &Env,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, b, _) = call_raw(&e.app, method, uri, body, Some(&format!("Bearer {token}"))).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

pub(crate) fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

/// Mints a token as root: `(id, token)`.
pub(crate) async fn mint(e: &Env, scopes: &[&str], extra: Value) -> (String, String) {
    let mut b = json!({"name": "test", "scopes": scopes});
    for (k, v) in extra.as_object().unwrap() {
        b[k] = v.clone();
    }
    let (s, v) = call(&e.app, "POST", "/v1/tokens", Some(b)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let get = |k: &str| v[k].as_str().unwrap().to_string();
    (get("id"), get("token"))
}

/// A running sandbox with `labels`, and a name.
pub(crate) async fn sandbox(e: &Env, name: &str, labels: Value) -> String {
    let body = json!({"image": "smoke-docker", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "name": name, "labels": labels});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    id
}

fn ids(v: &Value) -> BTreeSet<String> {
    v["sandboxes"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn every_route_declares_its_access() {
    let served: BTreeSet<_> = ROUTES.iter().copied().collect();
    let listed: BTreeSet<_> = MATRIX.iter().map(|(m, r, _)| (*m, *r)).collect();
    assert_eq!(served, listed, "MATRIX must list every route");
    for &(m, r, scope) in MATRIX {
        match (access(m, r), scope) {
            (Some(Access::Root), None) => {}
            (Some(Access::Scoped(s, on)), Some(want)) => {
                assert_eq!(s.as_str(), want, "{m} {r}");
                // A route that names a sandbox in its path is always held to the token's restriction.
                assert_eq!(on == On::Sandbox, r.starts_with("/v1/sandboxes/{id}"), "{m} {r}");
                // What other sandboxes start from or are built on, and what tells of them all, is out of a restricted
                // token's reach.
                let shared = m != "GET" && (r.starts_with("/v1/warm-bases") || r.starts_with("/v1/bases/"))
                    || r == "/metrics";
                assert_eq!(on == On::HostUnrestricted, shared, "{m} {r}");
            }
            (got, want) => panic!("{m} {r}: {got:?}, not {want:?}"),
        }
    }
    // Closed by default.
    for (m, r) in [
        ("GET", "/v1/new"),
        ("PUT", "/v1/health"),
        ("GET", "/v1/tokens/{id}"),
        ("GET", ""),
    ] {
        assert_eq!(access(m, r), None, "{m} {r}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_allows_exactly_its_scope() {
    let e = env();
    let mut single = vec![];
    for s in ALL_SCOPES {
        single.push((s, mint(&e, &[s], json!({})).await.1));
    }
    let (_, every) = mint(&e, &ALL_SCOPES, json!({})).await;
    for &(m, route, scope) in MATRIX {
        let path = at(route, NOBODY);
        let (root_status, root) = call(&e.app, m, &path, None).await;
        assert!(
            ![StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&root_status),
            "root {m} {route}: {root_status} {root}"
        );
        for (have, tok) in &single {
            let (s, v) = with(&e, tok, m, &path, None).await;
            if Some(*have) == scope {
                // The handler answered, as it answers root.
                assert_eq!(
                    (s, code(&v)),
                    (root_status, code(&root)),
                    "{have}: {m} {route}: {v}"
                );
            } else {
                assert_eq!(
                    (s, code(&v)),
                    (StatusCode::FORBIDDEN, "forbidden"),
                    "{have}: {m} {route}: {v}"
                );
            }
        }
        // Every scope there is still does not reach the token routes.
        let (s, v) = with(&e, &every, m, &path, None).await;
        match scope {
            Some(_) => assert_eq!((s, code(&v)), (root_status, code(&root)), "{m} {route}: {v}"),
            None => assert_eq!((s, code(&v)), (StatusCode::FORBIDDEN, "forbidden"), "{m} {route}"),
        }
        // No token, or one nobody minted: 401 on every route.
        let forged = format!("hsbx_tok_{}_{}", "ab".repeat(8), "cd".repeat(32));
        for auth in [None, Some(format!("Bearer {forged}"))] {
            let (s, _, _) = call_raw(&e.app, m, &path, None, auth.as_deref()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {route}");
        }
    }
    // Paths and methods the API does not have.
    let (s, v) = with(&e, &every, "GET", "/v1/nope", None).await;
    assert_eq!((s, code(&v)), (StatusCode::NOT_FOUND, "not_found"));
    let (s, v) = with(&e, &every, "PUT", "/v1/sandboxes", None).await;
    assert_eq!((s, code(&v)), (StatusCode::FORBIDDEN, "forbidden"));
    // HEAD is a GET without the body: the same scope.
    let read = &single.iter().find(|(s, _)| *s == "read").unwrap().1;
    let exec = &single.iter().find(|(s, _)| *s == "exec").unwrap().1;
    assert_eq!(
        with(&e, read, "HEAD", "/v1/sandboxes", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        with(&e, exec, "HEAD", "/v1/sandboxes", None).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_failed_authentication_reads_the_same() {
    let e = env();
    let (_, good) = mint(&e, &["read"], json!({})).await;
    let (expired_id, expired) = mint(&e, &["read"], json!({"ttl_s": 60})).await;
    let (revoked_id, revoked) = mint(&e, &["read"], json!({"never_expires": true})).await;
    for t in [&good, &expired, &revoked] {
        assert_eq!(with(&e, t, "GET", "/v1/health", None).await.0, StatusCode::OK);
    }
    // It expires at `expires_at`, not after it.
    e.mgr.db().raw(&format!(
        "UPDATE api_tokens SET expires_at = {} WHERE id = '{expired_id}'",
        crate::db::now()
    ));
    let (s, v) = call(&e.app, "DELETE", &format!("/v1/tokens/{revoked_id}"), None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("revoked")), "{v}");

    let last = if good.ends_with('0') { '1' } else { '0' };
    let wrong_secret = format!("{}{last}", &good[..good.len() - 1]);
    let unknown_id = good.replacen(&good[9..25], &"ef".repeat(8), 1);
    let cases = [
        None,
        Some(String::new()),
        Some("Bearer".into()),
        Some("Bearer ".into()),
        Some(good.clone()),
        Some(format!("bearer {good}")),
        Some(format!("Basic {good}")),
        Some(format!("Bearer  {good}")),
        Some(format!("Bearer {good}0")),
        Some(format!("Bearer {}", &good[..good.len() - 1])),
        Some(format!("Bearer {}", good.to_uppercase())),
        Some(format!("Bearer {}", &good[5..])),
        Some(format!("Bearer {wrong_secret}")),
        Some(format!("Bearer {unknown_id}")),
        Some(format!("Bearer {expired}")),
        Some(format!("Bearer {revoked}")),
        Some(format!("Bearer {TOKEN}x")),
    ];
    let want = json!({"error": {"code": "unauthorized", "message": "unauthorized"}});
    for c in &cases {
        for uri in ["/v1/health", "/v1/nope", "/v1/sandboxes/some-name", "/v1/tokens"] {
            let (s, b, _) = call_raw(&e.app, "GET", uri, None, c.as_deref()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{c:?} {uri}");
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap(), want, "{c:?} {uri}");
        }
    }
    assert_eq!(with(&e, &good, "GET", "/v1/health", None).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_bound_to_a_sandbox_sees_no_other() {
    let e = env();
    let mine = sandbox(&e, "mine", json!({"env": "ci"})).await;
    let other = sandbox(&e, "other", json!({"env": "ci"})).await;
    // The binding may be given as a name; what is stored is the id.
    let (tid, tok) = mint(&e, &ALL_SCOPES, json!({"sandbox_id": "mine"})).await;
    let (_, v) = call(&e.app, "GET", "/v1/tokens", None).await;
    let shown = v["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == tid.as_str());
    assert_eq!(shown.unwrap()["sandbox_id"], mine.as_str());

    for r in ["mine", &mine] {
        let (s, v) = with(&e, &tok, "GET", &format!("/v1/sandboxes/{r}"), None).await;
        assert_eq!(
            (s, v["id"].as_str()),
            (StatusCode::OK, Some(mine.as_str())),
            "{v}"
        );
    }
    // Lists and counts hold it alone, whatever filter or cursor is asked for.
    for q in ["", "?name=other", "?label=env=ci", "?limit=1", "?state=running"] {
        let (s, v) = with(&e, &tok, "GET", &format!("/v1/sandboxes{q}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!ids(&v).contains(&other), "{q}: {v}");
        assert!(v["next"].is_null(), "{q}: {v}");
    }
    let (_, v) = with(&e, &tok, "GET", "/v1/sandboxes", None).await;
    assert_eq!(ids(&v), BTreeSet::from([mine.clone()]));
    let (_, v) = with(&e, &tok, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(
        (v["active"].as_u64(), v["ephemeral"].as_u64()),
        (Some(1), Some(1)),
        "{v}"
    );
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(v["active"], 2, "root counts all");

    no_oracle(&e, &tok, &other, "other").await;

    // Neither a new sandbox nor anything host-wide that others depend on.
    let body = json!({"image": "smoke-docker", "labels": {"env": "ci"}});
    for (m, uri, body) in [
        ("POST", "/v1/sandboxes", Some(body)),
        ("DELETE", "/v1/bases/gc", None),
        ("DELETE", "/v1/warm-bases/w", None),
        ("GET", "/metrics", None),
        (
            "POST",
            "/v1/warm-bases",
            Some(json!({"name": "w", "sandbox_id": mine, "replace": true})),
        ),
    ] {
        let (s, v) = with(&e, &tok, m, uri, body).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{m} {uri}: {v}"
        );
    }
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes", None).await;
    assert_eq!(ids(&v), BTreeSet::from([mine.clone(), other.clone()]));

    // Its own sandbox, to the end; the other one is untouched.
    let (s, v) = with(&e, &tok, "DELETE", "/v1/sandboxes/mine", None).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("destroyed")),
        "{v}"
    );
    assert_eq!(e.mgr.get(&other).unwrap().state, "running");
}

/// On every sandbox route, a sandbox outside the token's reach (by id or by name) answers byte for byte as one that
/// never existed, whatever the body.
async fn no_oracle(e: &Env, tok: &str, hidden: &str, hidden_name: &str) {
    let auth = format!("Bearer {tok}");
    for (m, route, _) in MATRIX
        .iter()
        .filter(|(_, r, _)| r.starts_with("/v1/sandboxes/{id}"))
    {
        for body in [None, Some(json!({"cmd": ["true"], "signal": 9, "port": 80}))] {
            for (there, nowhere) in [(hidden, NOBODY), (hidden_name, "nobody")] {
                let (s1, b1, _) = call_raw(&e.app, m, &at(route, there), body.clone(), Some(&auth)).await;
                let (s2, b2, _) = call_raw(&e.app, m, &at(route, nowhere), body.clone(), Some(&auth)).await;
                assert_eq!(s1, StatusCode::NOT_FOUND, "{m} {route} {there}");
                assert_eq!(s1, s2);
                let (b1, b2) = (String::from_utf8(b1).unwrap(), String::from_utf8(b2).unwrap());
                assert!(b1.contains("\"not_found\""), "{b1}");
                assert_eq!(b1.replace(there, "X"), b2.replace(nowhere, "X"), "{m} {route}");
            }
        }
    }
    // A warm base is not saved from any sandbox, there or not.
    let mut answers = BTreeSet::new();
    for id in [hidden, NOBODY, hidden_name, "nobody"] {
        let save = json!({"name": "w", "sandbox_id": id});
        let (s, v) = with(e, tok, "POST", "/v1/warm-bases", Some(save)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        answers.insert(v.to_string());
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    // Nothing happened to it.
    assert_eq!(e.mgr.get(hidden).unwrap().state, "running");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_scope_says_nothing_about_names() {
    let e = env();
    let id = sandbox(&e, "secret-project", json!({})).await;
    for (scopes, bound) in [
        (&["ports"][..], json!({})),
        (&["ports"], json!({"sandbox_id": id})),
        (&["ports"], json!({"label_selector": {"a": "b"}})),
    ] {
        let (_, tok) = mint(&e, scopes, bound).await;
        for (m, tail) in [("GET", ""), ("DELETE", ""), ("POST", "/exec"), ("POST", "/sync")] {
            let mut answers = BTreeSet::new();
            for r in ["secret-project", "nobody", &id, NOBODY] {
                let (s, v) = with(&e, &tok, m, &format!("/v1/sandboxes/{r}{tail}"), None).await;
                assert_eq!(s, StatusCode::FORBIDDEN);
                answers.insert(v.to_string());
            }
            assert_eq!(answers.len(), 1, "{answers:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_bound_to_labels_stays_inside_them() {
    let e = env();
    let ci = sandbox(&e, "ci-1", json!({"env": "ci", "team": "core"})).await;
    let half = sandbox(&e, "half", json!({"env": "ci"})).await;
    let prod = sandbox(&e, "prod-1", json!({"env": "prod", "team": "core"})).await;
    let bare = sandbox(&e, "bare", json!({})).await;
    let sel = json!({"label_selector": {"env": "ci", "team": "core"}});
    let (_, tok) = mint(&e, &ALL_SCOPES, sel).await;

    for q in ["", "?label=env=ci", "?limit=500"] {
        let (_, v) = with(&e, &tok, "GET", &format!("/v1/sandboxes{q}"), None).await;
        assert_eq!(ids(&v), BTreeSet::from([ci.clone()]), "{q}");
    }
    for q in ["?label=env=prod", "?name=prod-1", "?label=env=prod&label=env=ci"] {
        let (_, v) = with(&e, &tok, "GET", &format!("/v1/sandboxes{q}"), None).await;
        assert!(ids(&v).is_empty(), "{q}: {v}");
    }
    let (_, v) = with(&e, &tok, "GET", "/v1/sandboxes/count", None).await;
    assert_eq!(v["active"], 1, "{v}");
    for (id, name) in [(&half, "half"), (&prod, "prod-1"), (&bare, "bare")] {
        no_oracle(&e, &tok, id, name).await;
    }

    // Create: every selector label, or nothing is made.
    let before = e.backend.launched.lock().unwrap().len();
    for labels in [
        json!({}),
        json!({"env": "ci"}),
        json!({"env": "prod", "team": "core"}),
        json!({"ENV": "ci", "team": "core"}),
    ] {
        let body = json!({"image": "smoke-docker", "labels": labels});
        let (s, v) = with(&e, &tok, "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{labels}: {v}"
        );
    }
    let (s, _) = with(
        &e,
        &tok,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no labels at all");
    assert_eq!(e.backend.launched.lock().unwrap().len(), before);
    let body = json!({"image": "smoke-docker", "mem_mib": 512, "disk_gib": 4,
        "labels": {"env": "ci", "team": "core", "more": "x"}});
    let (s, v) = with(&e, &tok, "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let made = v["id"].as_str().unwrap().to_string();
    let (_, v) = with(&e, &tok, "GET", "/v1/sandboxes", None).await;
    assert_eq!(ids(&v), BTreeSet::from([ci.clone(), made]));

    // Patch: the selector's labels stay as they are; anything else may change.
    let uri = format!("/v1/sandboxes/{ci}");
    for labels in [
        json!({}),
        json!({"env": "ci"}),
        json!({"env": "prod", "team": "core"}),
        json!({"team": "core", "x": "y"}),
    ] {
        let body = json!({"labels": labels, "name": "renamed"});
        let (s, v) = with(&e, &tok, "PATCH", &uri, Some(body)).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{labels}: {v}"
        );
    }
    let row = e.mgr.get(&ci).unwrap();
    assert_eq!(
        (row.name.as_deref(), row.labels.len()),
        (Some("ci-1"), 2),
        "nothing changed"
    );
    let body = json!({"labels": {"env": "ci", "team": "core", "x": "y"}, "name": "ci-one"});
    let (s, v) = with(&e, &tok, "PATCH", "/v1/sandboxes/ci-1", Some(body)).await;
    assert_eq!((s, v["labels"]["x"].as_str()), (StatusCode::OK, Some("y")), "{v}");
    let (s, v) = with(&e, &tok, "PATCH", &uri, Some(json!({"ttl_s": 600}))).await;
    assert_eq!((s, v["ttl_s"].as_u64()), (StatusCode::OK, Some(600)), "{v}");

    // Relabelled by root, it is gone for the token at once; under the lock too, should the two race.
    let (s, _) = call(&e.app, "PATCH", &uri, Some(json!({"labels": {"env": "prod"}}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(with(&e, &tok, "GET", &uri, None).await.0, StatusCode::NOT_FOUND);
    let back = crate::manager::PatchReq {
        labels: Some(
            [("env", "ci"), ("team", "core")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
        ),
        selector: Some(
            [("env", "ci"), ("team", "core")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
        ),
        ..Default::default()
    };
    assert!(matches!(
        e.mgr.update(&ci, back).await,
        Err(crate::manager::Fail::NotFound(_))
    ));
    // No labels in common with the selector, no way to pull a sandbox in.
    let take = json!({"labels": {"env": "ci", "team": "core"}});
    let (s, _) = with(&e, &tok, "PATCH", &format!("/v1/sandboxes/{bare}"), Some(take)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(e.mgr.get(&bare).unwrap().labels.is_empty());
    // Host-wide deletions stay out of reach, a replaced warm base included.
    for (m, uri, body) in [
        ("DELETE", "/v1/bases/gc", None),
        ("DELETE", "/v1/warm-bases/w", None),
        ("GET", "/metrics", None),
        (
            "POST",
            "/v1/warm-bases",
            Some(json!({"name": "w", "sandbox_id": ci, "replace": true})),
        ),
    ] {
        let (s, v) = with(&e, &tok, m, uri, body).await;
        assert_eq!((s, code(&v)), (StatusCode::FORBIDDEN, "forbidden"), "{m} {uri}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_restrictions_must_hold() {
    let e = env();
    let id = sandbox(&e, "one", json!({"env": "ci"})).await;
    let twin = sandbox(&e, "two", json!({"env": "ci"})).await;
    let both = json!({"sandbox_id": id, "label_selector": {"env": "ci"}});
    let (_, tok) = mint(&e, &["read"], both).await;
    let get = |r: String| {
        let (e, tok) = (&e, &tok);
        async move { with(e, tok, "GET", &format!("/v1/sandboxes/{r}"), None).await.0 }
    };
    assert_eq!(get(id.clone()).await, StatusCode::OK);
    assert_eq!(get(twin).await, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, "PATCH", "/v1/sandboxes/one", Some(json!({"labels": {}}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(get(id).await, StatusCode::NOT_FOUND);
    let (_, v) = with(&e, &tok, "GET", "/v1/sandboxes", None).await;
    assert!(ids(&v).is_empty(), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encoded_path_segments_do_not_slip_past() {
    let e = env();
    let mine = sandbox(&e, "mine", json!({})).await;
    let other = sandbox(&e, "other", json!({})).await;
    let (_, tok) = mint(&e, &ALL_SCOPES, json!({"sandbox_id": mine})).await;
    // The handler sees `sbx_...` once decoded, and so does the check.
    let enc = |id: &str| id.replacen("sbx_", "%73bx%5F", 1);
    let (s, _) = with(&e, &tok, "GET", &format!("/v1/sandboxes/{}", enc(&mine)), None).await;
    assert_eq!(s, StatusCode::OK);
    for r in [enc(&other), "%6fther".into(), format!("{mine}%2F..%2F{other}")] {
        for (m, tail) in [("GET", ""), ("DELETE", ""), ("POST", "/kill")] {
            let (s, v) = with(&e, &tok, m, &format!("/v1/sandboxes/{r}{tail}"), None).await;
            assert!(
                s == StatusCode::NOT_FOUND || s == StatusCode::BAD_REQUEST,
                "{m} {r}: {s} {v}"
            );
        }
    }
    let (s, _) = with(&e, &tok, "GET", &format!("/v1/sandboxes/{}", enc(&other)), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(e.mgr.get(&other).unwrap().state, "running");
}

/// The daemon's own labels are not a client's to give, whoever asks: a sandbox that says it builds a base is out of
/// every scoped token's reach. (That a base build still gives it: `tests_base_build::no_scoped_token_reaches_a_builder`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_labels_are_refused() {
    let e = env();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let (_, life) = mint(&e, &["lifecycle", "read"], json!({})).await;
    let uri = format!("/v1/sandboxes/{id}");
    for labels in [
        json!({"home-sandbox/role": "base-builder"}),
        json!({"env": "ci", "home-sandbox/role": ""}),
        json!({"home-sandbox/anything": "x"}),
        json!({"home-sandbox/": "x"}),
    ] {
        let new =
            json!({"image": "smoke-docker", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "labels": labels});
        for tok in [TOKEN, &*life] {
            for (m, to, body) in [
                ("POST", "/v1/sandboxes", new.clone()),
                ("PATCH", &*uri, json!({"labels": labels, "ttl_s": 600})),
            ] {
                let (s, v) = with(&e, tok, m, to, Some(body)).await;
                assert_eq!(
                    (s, code(&v)),
                    (StatusCode::BAD_REQUEST, "invalid_input"),
                    "{m} {labels}: {v}"
                );
                let why = v["error"]["message"].as_str().unwrap();
                assert!(why.contains("is reserved"), "{why}");
            }
        }
    }
    // Nothing was made or changed, and the token still gets there.
    let (s, v) = with(&e, &life, "GET", &uri, None).await;
    assert_eq!((s, &v["labels"]), (StatusCode::OK, &json!({"env": "ci"})), "{v}");
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes", None).await;
    assert_eq!(v["sandboxes"].as_array().unwrap().len(), 1, "{v}");
    // Only that prefix.
    let near = json!({"home-sandbox": "a", "home-sandboxes/x": "b", "my/home-sandbox/role": "base-builder"});
    let (s, v) = with(&e, &life, "PATCH", &uri, Some(json!({"labels": near}))).await;
    assert_eq!((s, &v["labels"]), (StatusCode::OK, &near), "{v}");
    sandbox(&e, "near", near).await;
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// An exec WebSocket to `id` with `token`, nothing sent yet; the refused handshake's status otherwise.
async fn ws_open(e: &Env, token: &str, id: &str) -> Result<Ws, u16> {
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Error};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = e.app.clone();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let mut req = format!("ws://{addr}/v1/sandboxes/{id}/exec/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

/// [`ws_open`], then a command run to its exit code.
async fn ws_exec(e: &Env, token: &str, id: &str) -> Result<i64, u16> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    let mut ws = ws_open(e, token, id).await?;
    ws.send(M::Text(json!({"cmd": ["sh", "-c", "exit 7"]}).to_string().into()))
        .await
        .unwrap();
    while let Some(Ok(m)) = ws.next().await {
        if let M::Text(t) = m {
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v["type"] == "exit" {
                return Ok(v["code"].as_i64().unwrap());
            }
        }
    }
    panic!("no exit");
}

/// Each scope really does its work on a running sandbox, for a token bound to it, and stops at the next request once
/// the token is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scoped_tokens_work_until_revoked() {
    let e = env();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let other = sandbox(&e, "other", json!({})).await;
    let bound = json!({"sandbox_id": id, "label_selector": {"env": "ci"}});
    let (exec_id, exec) = mint(&e, &["exec"], bound.clone()).await;
    let (_, files) = mint(&e, &["files"], bound.clone()).await;
    let (_, life) = mint(&e, &["lifecycle"], bound).await;

    let cmd = Some(json!({"cmd": ["sh", "-c", "echo hi"]}));
    let auth = format!("Bearer {exec}");
    let (s, b, _) = call_raw(&e.app, "POST", "/v1/sandboxes/box/exec", cmd.clone(), Some(&auth)).await;
    let out = String::from_utf8(b).unwrap();
    assert_eq!(s, StatusCode::OK, "{out}");
    let hi = base64::engine::general_purpose::STANDARD.encode("hi\n");
    assert!(out.contains(&hi) && out.contains("\"exit\""), "{out}");
    assert_eq!(ws_exec(&e, &exec, "box").await, Ok(7));
    assert_eq!(ws_exec(&e, &exec, &other).await, Err(404));
    assert_eq!(ws_exec(&e, &files, "box").await, Err(403));

    let auth = format!("Bearer {files}");
    let (s, b, h) = call_raw(&e.app, "POST", "/v1/sandboxes/box/sync", None, Some(&auth)).await;
    assert_eq!(
        (s, h["content-type"].to_str().unwrap()),
        (StatusCode::OK, "application/x-tar")
    );
    assert!(!b.is_empty());
    let (s, _, _) = call_raw(&e.app, "POST", "/v1/sandboxes/box/export", None, Some(&auth)).await;
    assert_eq!(s, StatusCode::OK);

    let (s, v) = with(&e, &life, "POST", "/v1/sandboxes/box/stop", None).await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("stopped")), "{v}");
    let (s, v) = with(&e, &life, "POST", "/v1/sandboxes/box/resume", None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_state(&e, &id, "running").await;

    let uri = format!("/v1/tokens/{exec_id}");
    let (s, first) = call(&e.app, "DELETE", &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert_eq!(
        with(&e, &exec, "POST", "/v1/sandboxes/box/exec", cmd).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(ws_exec(&e, &exec, "box").await, Err(401));
    // Again: the first time stands.
    e.mgr
        .db()
        .raw("UPDATE api_tokens SET revoked_at = 5 WHERE revoked_at IS NOT NULL");
    let (s, v) = call(&e.app, "DELETE", &uri, None).await;
    assert_eq!((s, v["revoked_at"].as_i64()), (StatusCode::OK, Some(5)), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_root_token_alone_manages_tokens() {
    let e = env();
    let id = sandbox(&e, "box", json!({})).await;
    let t0 = crate::db::now();
    let body = json!({"name": "ci runner", "scopes": ["read", "exec", "read"], "sandbox_id": id,
        "label_selector": {"env": "ci"}, "ttl_s": 3600});
    let auth = format!("Bearer {TOKEN}");
    let (s, b, h) = call_raw(&e.app, "POST", "/v1/tokens", Some(body), Some(&auth)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(v["scopes"], json!(["exec", "read"]), "canonical");
    assert_eq!(v["label_selector"], json!({"env": "ci"}));
    let created = v["created_at"].as_i64().unwrap();
    assert!(
        created >= t0 && v["expires_at"].as_i64() == Some(created + 3600),
        "{v}"
    );
    let tid = v["id"].as_str().unwrap().to_string();
    let hex = tid.strip_prefix("tok_").unwrap();
    assert!(v["token"]
        .as_str()
        .unwrap()
        .starts_with(&format!("hsbx_tok_{hex}_")));

    // Lifetimes: a day unless told otherwise, unlimited only in as many words.
    for (extra, want) in [
        (json!({}), Some(86_400)),
        (json!({"ttl_s": null}), Some(86_400)),
        (json!({"never_expires": false}), Some(86_400)),
        (json!({"ttl_s": 60}), Some(60)),
        (json!({"ttl_s": 31_536_000}), Some(31_536_000)),
        (json!({"never_expires": true}), None),
    ] {
        let mut body = json!({"name": "t", "scopes": ["read"]});
        for (k, x) in extra.as_object().unwrap() {
            body[k] = x.clone();
        }
        let (s, v) = call(&e.app, "POST", "/v1/tokens", Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let ttl = v["expires_at"]
            .as_i64()
            .map(|x| x - v["created_at"].as_i64().unwrap());
        assert_eq!(ttl, want, "{extra}");
    }

    let count = || e.mgr.db().list_tokens(true).unwrap().len();
    let before = count();
    let many: serde_json::Map<String, Value> = (0..33).map(|i| (format!("k{i}"), json!("v"))).collect();
    for (extra, status) in [
        (json!({"name": ""}), 400),
        (json!({"name": "  "}), 400),
        (json!({"name": " ci"}), 400),
        (json!({"name": "ci "}), 400),
        (json!({"name": "x".repeat(65)}), 400),
        (json!({"name": "a\nb"}), 400),
        (json!({"name": "é"}), 400),
        (json!({"name": null}), 400),
        (json!({"scopes": []}), 400),
        (json!({"scopes": ["admin"]}), 400),
        (json!({"scopes": ["read", "root"]}), 400),
        (json!({"scopes": "read"}), 400),
        (json!({"ttl_s": 0}), 400),
        (json!({"ttl_s": 59}), 400),
        (json!({"ttl_s": 31_536_001}), 400),
        (json!({"ttl_s": u64::MAX}), 400),
        (json!({"ttl_s": -1}), 400),
        (json!({"ttl_s": 60, "never_expires": true}), 400),
        (json!({"label_selector": {}}), 400),
        (json!({"label_selector": {"bad key": "v"}}), 400),
        (json!({"label_selector": {"k": 1}}), 400),
        (json!({"label_selector": many}), 400),
        (json!({"sandbox_id": "NOT/AN/ID"}), 400),
        (json!({"sandbox_id": ""}), 400),
        (json!({"sandbox_id": NOBODY}), 404),
        (json!({"sandbox_id": "nobody"}), 404),
        (json!({"surprise": 1}), 400),
    ] {
        let mut body = json!({"name": "t", "scopes": ["read"]});
        for (k, x) in extra.as_object().unwrap() {
            body[k] = x.clone();
        }
        let (s, v) = call(&e.app, "POST", "/v1/tokens", Some(body)).await;
        assert_eq!(s.as_u16(), status, "{extra}: {v}");
        assert!(v.get("token").is_none());
    }
    assert_eq!(count(), before, "a refused request mints nothing");

    // No scoped token, however broad or old, reaches these routes.
    let (own, all) = mint(&e, &ALL_SCOPES, json!({"never_expires": true})).await;
    let mint_body = json!({"name": "x", "scopes": ["read"]});
    for (m, uri, body) in [
        ("POST", "/v1/tokens".to_string(), Some(mint_body)),
        ("GET", "/v1/tokens".into(), None),
        ("GET", "/v1/tokens?include_revoked=true".into(), None),
        ("DELETE", format!("/v1/tokens/{tid}"), None),
        ("DELETE", format!("/v1/tokens/{own}"), None),
        ("DELETE", "/v1/tokens/tok_ffffffffffffffff".into(), None),
    ] {
        let (s, v) = with(&e, &all, m, &uri, body).await;
        assert_eq!((s, code(&v)), (StatusCode::FORBIDDEN, "forbidden"), "{m} {uri}");
    }

    // Revoked ones are listed only when asked for; an unknown id is 404, and never echoed.
    let listed = |v: &Value| {
        v["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == tid.as_str())
    };
    let (_, v) = call(&e.app, "GET", "/v1/tokens", None).await;
    assert!(listed(&v));
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&e.app, "GET", "/v1/tokens", None).await;
    assert!(!listed(&v));
    let (_, v) = call(&e.app, "GET", "/v1/tokens?include_revoked=true", None).await;
    assert!(listed(&v));
    for id in ["tok_ffffffffffffffff", "tok_x", &all] {
        let (s, v) = call(&e.app, "DELETE", &format!("/v1/tokens/{id}"), None).await;
        assert_eq!((s, code(&v)), (StatusCode::NOT_FOUND, "not_found"));
        assert!(!v.to_string().contains(id), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_shown_once_and_kept_nowhere() {
    let e = env();
    let (id, tok) = mint(&e, &["read"], json!({})).await;
    let secret = &tok[tok.len() - 64..];
    assert_eq!(with(&e, &tok, "GET", "/v1/health", None).await.0, StatusCode::OK);

    for q in ["", "?include_revoked=true"] {
        let (_, v) = call(&e.app, "GET", &format!("/v1/tokens{q}"), None).await;
        assert!(!v.to_string().contains(secret));
        let keys: BTreeSet<&str> = v["tokens"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let want = [
            "id",
            "name",
            "scopes",
            "sandbox_id",
            "label_selector",
            "created_at",
            "expires_at",
            "revoked_at",
            "last_used_at",
        ];
        assert_eq!(keys, BTreeSet::from(want));
    }
    // Not in any refusal either.
    for (m, uri) in [
        ("POST", "/v1/tokens"),
        ("DELETE", "/v1/bases/gc"),
        ("GET", "/v1/sandboxes/no"),
    ] {
        let (_, v) = with(&e, &tok, m, uri, None).await;
        assert!(!v["error"].is_null() && !v.to_string().contains(secret), "{v}");
    }
    let (_, v) = with(&e, &format!("{tok}0"), "GET", "/v1/health", None).await;
    assert!(!v.to_string().contains(secret));

    // Not in what the daemon could print.
    let root = Token::from_secret(TOKEN).unwrap();
    let who = authenticate(&root, &e.mgr, Some(&format!("Bearer {tok}"))).unwrap();
    let row = e.mgr.db().list_tokens(true).unwrap();
    for shown in [format!("{who:?}"), format!("{row:?}"), format!("{root:?}")] {
        assert!(!shown.contains(secret) && !shown.contains(TOKEN), "{shown}");
        assert!(!shown.contains("digest"), "{shown}");
    }
    assert!(who.has_scope(Scope::Read) && !who.is_root());

    // Nor on disk: the state DB and its WAL hold the id and a digest.
    let mut disk = vec![];
    for f in ["state.db", "state.db-wal"] {
        disk.extend(std::fs::read(e._dir.path().join(f)).unwrap_or_default());
    }
    let has = |needle: &str| disk.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(has(&id), "the row is on disk");
    assert!(!has(secret) && !has(&tok));
}

fn last_use(e: &Env, id: &str) -> Option<i64> {
    let rows = e.mgr.db().list_tokens(true).unwrap();
    rows.iter().find(|t| t.id == id).unwrap().last_used_at
}

/// The last use of `id` once it is not `was` (it is written in the background).
async fn new_use(e: &Env, id: &str, was: Option<i64>) -> i64 {
    let t = Instant::now();
    loop {
        match last_use(e, id) {
            now if now != was => return now.unwrap(),
            _ => assert!(t.elapsed() < Duration::from_secs(20), "never recorded"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn use_is_recorded_without_ever_holding_a_request() {
    let e = env();
    let (id, tok) = mint(&e, &["read"], json!({})).await;
    assert_eq!(last_use(&e, &id), None);
    let t0 = crate::db::now();
    // Another process holds the state DB's write lock: requests go through, root's and other readers' too, while the
    // write waits on a connection of its own.
    let other = rusqlite::Connection::open(&e.cfg.db_path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let t = Instant::now();
    for _ in 0..20 {
        assert_eq!(with(&e, &tok, "GET", "/v1/bases", None).await.0, StatusCode::OK);
        assert_eq!(with(&e, TOKEN, "GET", "/v1/tokens", None).await.0, StatusCode::OK);
    }
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert_eq!(last_use(&e, &id), None);
    other.execute_batch("ROLLBACK").unwrap();
    // The queued use, or (had its write given up) this one. A refused request is a use too: the token was good.
    assert_eq!(
        with(&e, &tok, "DELETE", "/v1/bases/gc", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(new_use(&e, &id, None).await >= t0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn use_is_written_at_most_once_a_minute() {
    let e = env();
    let (id, tok) = mint(&e, &["read"], json!({})).await;
    // Uses are written in order: once a later one of another token is there, an earlier one would be.
    let settled = || async {
        let (other, t) = mint(&e, &["read"], json!({})).await;
        assert_eq!(with(&e, &t, "GET", "/v1/health", None).await.0, StatusCode::OK);
        new_use(&e, &other, None).await;
    };
    assert_eq!(with(&e, &tok, "GET", "/v1/health", None).await.0, StatusCode::OK);
    new_use(&e, &id, None).await;
    settled().await;
    let set = |at: i64| {
        e.mgr.db().raw(&format!(
            "UPDATE api_tokens SET last_used_at = {at} WHERE id = '{id}'"
        ))
    };
    let recent = crate::db::now() - 20;
    set(recent);
    assert_eq!(with(&e, &tok, "GET", "/v1/health", None).await.0, StatusCode::OK);
    settled().await;
    assert_eq!(last_use(&e, &id), Some(recent), "not a minute old: not written");
    // A wrong secret for the same id is no use of it, however old the last one.
    set(1);
    let wrong = format!("{}{}", &tok[..tok.len() - 64], "0".repeat(64));
    assert_eq!(
        with(&e, &wrong, "GET", "/v1/health", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    settled().await;
    assert_eq!(last_use(&e, &id), Some(1));
    assert_eq!(with(&e, &tok, "GET", "/v1/health", None).await.0, StatusCode::OK);
    assert!(new_use(&e, &id, Some(1)).await > recent);
}

/// A stored restriction that does not read back must never become no restriction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_token_authenticates_nobody() {
    let e = env();
    for damage in [
        "scopes = '[]'",
        "scopes = 'read'",
        "scopes = '[\"read\",\"later\"]'",
        "label_selector = ''",
        "label_selector = '{}'",
        "label_selector = '{\"env\":1}'",
        "digest = x'00'",
        "digest = zeroblob(32)",
    ] {
        let (id, tok) = mint(&e, &["read"], json!({"label_selector": {"env": "ci"}})).await;
        assert_eq!(with(&e, &tok, "GET", "/v1/health", None).await.0, StatusCode::OK);
        e.mgr
            .db()
            .raw(&format!("UPDATE api_tokens SET {damage} WHERE id = '{id}'"));
        let (s, v) = with(&e, &tok, "GET", "/v1/health", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{damage}: {v}");
        assert_eq!(v["error"]["message"], "unauthorized");
        // It hides no other token from root, which can still revoke it.
        let (good, _) = mint(&e, &["read"], json!({})).await;
        let (s, v) = call(&e.app, "GET", "/v1/tokens", None).await;
        assert_eq!(s, StatusCode::OK, "{damage}: {v}");
        let listed: Vec<_> = v["tokens"].as_array().unwrap().iter().map(|t| &t["id"]).collect();
        assert!(listed.contains(&&json!(good)), "{damage}: {v}");
        assert_eq!(
            listed.contains(&&json!(id)),
            damage.starts_with("digest"),
            "{damage}: {v}"
        );
        let (s, _) = call(&e.app, "DELETE", &format!("/v1/tokens/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{damage}");
        e.mgr
            .db()
            .raw(&format!("DELETE FROM api_tokens WHERE id = '{id}'"));
    }
}

#[test]
fn the_token_table_is_added_in_place() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("state.db");
    // A database from before tokens: the table is not there, the sandboxes are.
    let db = crate::db::Db::open(&p).unwrap();
    db.raw(
        "DROP TABLE api_tokens;
         INSERT INTO sandboxes (id, thread, image, state, vcpu, mem_mib, disk_gib, created_at, updated_at)
         VALUES ('sbx_00000000000000a1', '', 'base', 'stopped', 1, 512, 4, 1, 1);",
    );
    drop(db);
    let m = crate::auth::mint().unwrap();
    let t = crate::auth::ScopedToken {
        id: m.id.clone(),
        name: "t".into(),
        scopes: vec![Scope::Exec, Scope::Read],
        sandbox_id: Some(NOBODY.into()),
        label_selector: Some([("env".to_string(), "ci".to_string())].into()),
        created_at: 10,
        expires_at: Some(20),
        revoked_at: None,
        last_used_at: None,
    };
    crate::db::Db::open(&p)
        .unwrap()
        .insert_token(&t, &m.digest)
        .unwrap();
    // Opened again and again, nothing is lost.
    for _ in 0..2 {
        let db = crate::db::Db::open(&p).unwrap();
        assert!(db.get(NOBODY).unwrap().is_some());
        assert_eq!(db.list_tokens(false).unwrap(), std::slice::from_ref(&t));
        assert_eq!(db.token_for_auth(&m.id).unwrap(), Some((t.clone(), m.digest)));
        assert!(db.insert_token(&t, &m.digest).is_err(), "an id is used once");
        assert_eq!(db.token_for_auth("tok_ffffffffffffffff").unwrap(), None);
    }
    assert!(t.active(19) && !t.active(20) && !t.active(21));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn base_pins_name_only_visible_sandboxes() {
    let e = env();
    let mine = sandbox(&e, "mine", json!({"env": "ci"})).await;
    let other = sandbox(&e, "other", json!({"env": "prod"})).await;
    for id in [&mine, &other] {
        let (s, v) = call(
            &e.app,
            "PATCH",
            &format!("/v1/sandboxes/{id}"),
            Some(json!({"persistent": true})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (_, open) = mint(&e, &["read"], json!({})).await;
    let (_, by_id) = mint(&e, &["read"], json!({"sandbox_id": mine})).await;
    let (_, by_label) = mint(&e, &["read"], json!({"label_selector": {"env": "ci"}})).await;
    for (tok, sees_other) in [(TOKEN, true), (&open, true), (&by_id, false), (&by_label, false)] {
        let (s, v) = with(&e, tok, "GET", "/v1/bases", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["bases"].as_array().is_some_and(|b| !b.is_empty()));
        let t = v.to_string();
        assert!(t.contains(&mine), "{t}");
        assert_eq!(t.contains(&other), sees_other, "{t}");
    }
}

/// Two `Authorization` headers authenticate nobody, whatever they hold: which one counts is anyone's guess.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_authorization_headers_are_refused() {
    let e = env();
    let (_, tok) = mint(&e, &["read"], json!({})).await;
    let send = |auth: Vec<String>| {
        let mut b = Request::builder().uri("/v1/health");
        for a in auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        let app = e.app.clone();
        async move {
            app.oneshot(b.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    let (root, tok) = (format!("Bearer {TOKEN}"), format!("Bearer {tok}"));
    for one in [&root, &tok] {
        assert_eq!(send(vec![one.clone()]).await, StatusCode::OK);
        for two in [&root, &tok, &"Basic eA==".to_string(), &String::new()] {
            for pair in [[one, two], [two, one]] {
                let pair = pair.map(String::clone).to_vec();
                assert_eq!(send(pair.clone()).await, StatusCode::UNAUTHORIZED, "{pair:?}");
            }
        }
    }
}

/// What is neither an id nor a name is the same `400` for every token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_sandbox_reference_reads_the_same_for_every_token() {
    let e = env();
    let (_, open) = mint(&e, &ALL_SCOPES, json!({})).await;
    let (_, bound) = mint(&e, &ALL_SCOPES, json!({"label_selector": {"env": "ci"}})).await;
    for bad in ["-rf", "UPPER", "sbx_short", "a%20b"] {
        for (m, tail) in [
            ("GET", ""),
            ("DELETE", ""),
            ("PATCH", ""),
            ("POST", "/stop"),
            ("POST", "/kill"),
            ("POST", "/resume"),
            ("POST", "/sync"),
            ("POST", "/export"),
        ] {
            let uri = format!("/v1/sandboxes/{bad}{tail}");
            let (s, root) = call(&e.app, m, &uri, None).await;
            assert_eq!(
                (s, code(&root)),
                (StatusCode::BAD_REQUEST, "bad_request"),
                "{m} {uri}"
            );
            for tok in [&open, &bound] {
                assert_eq!(with(&e, tok, m, &uri, None).await, (s, root.clone()), "{m} {uri}");
            }
        }
    }
    let body = json!({"name": "t", "scopes": ["read"], "sandbox_id": "-rf"});
    let (s, v) = call(&e.app, "POST", "/v1/tokens", Some(body)).await;
    assert_eq!((s, code(&v)), (StatusCode::BAD_REQUEST, "bad_request"), "{v}");
}

/// Saving a warm base can evict any other (the store has a budget) and takes a name others start from, so a token bound
/// to a sandbox or to labels may not, whatever it asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restricted_token_cannot_touch_the_warm_bases_of_others() {
    // ~2.5 MiB of compressed snapshots, as in `snapshot_budget_507_and_lru_eviction_keep_live_vms_running`.
    let e = env_with(|c| c.snap_budget_pct = 0.00006);
    let prod = sandbox(&e, "prod", json!({"env": "prod"})).await;
    let mine = sandbox(&e, "mine", json!({"env": "ci"})).await;
    scribble(&e, &prod, &[(0, noise(3 << 19, 1))]);
    scribble(&e, &mine, &[(0, noise(3 << 19, 2))]);
    assert_eq!(save(&e, "shared", &prod).await.0, StatusCode::CREATED);
    let kept = || e.mgr.store.get("shared").unwrap().map(|m| m.saved_at);
    let before = kept();
    assert!(before.is_some());
    for bound in [
        json!({"sandbox_id": mine}),
        json!({"label_selector": {"env": "ci"}}),
    ] {
        let (_, tok) = mint(&e, &["lifecycle"], bound.clone()).await;
        for (name, replace) in [
            ("shared", false),
            ("shared", true),
            ("junk", false),
            ("junk", true),
        ] {
            let body = json!({"name": name, "sandbox_id": mine, "replace": replace});
            let (s, v) = with(&e, &tok, "POST", "/v1/warm-bases", Some(body)).await;
            assert_eq!(
                (s, code(&v)),
                (StatusCode::FORBIDDEN, "forbidden"),
                "{bound} {name} {replace}: {v}"
            );
        }
        let (s, _) = with(&e, &tok, "DELETE", "/v1/warm-bases/shared", None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(kept(), before, "{bound}");
        assert!(e.mgr.store.get("junk").unwrap().is_none());
    }
    // An unrestricted token may, and that save does evict the other one.
    let (_, tok) = mint(&e, &["lifecycle"], json!({})).await;
    let body = json!({"name": "junk", "sandbox_id": "mine"});
    let (s, v) = with(&e, &tok, "POST", "/v1/warm-bases", Some(body)).await;
    assert_eq!(
        (s, &v["evicted"]),
        (StatusCode::CREATED, &json!(["shared"])),
        "{v}"
    );
}

/// A request whose headers are in and whose body is not.
struct Held {
    body: tokio::sync::oneshot::Sender<Value>,
    answer: tokio::task::JoinHandle<(StatusCode, Value)>,
}

impl Held {
    /// Returns once the daemon has checked the headers and waits for the body.
    async fn send(e: &Env, token: &str, method: &str, uri: &str) -> Held {
        let (body, rx) = tokio::sync::oneshot::channel::<Value>();
        let (asked_tx, asked) = tokio::sync::oneshot::channel::<()>();
        let stream = futures_util::stream::once(async move {
            let _ = asked_tx.send(());
            rx.await
                .map(|v| Bytes::from(v.to_string()))
                .map_err(std::io::Error::other)
        });
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from_stream(stream))
            .unwrap();
        let app = e.app.clone();
        let answer = tokio::spawn(async move {
            let r = app.oneshot(req).await.unwrap();
            let s = r.status();
            let b = r.into_body().collect().await.unwrap().to_bytes();
            (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
        });
        tokio::time::timeout(Duration::from_secs(20), asked)
            .await
            .expect("the body was never asked for")
            .unwrap();
        Held { body, answer }
    }

    async fn finish(self, body: Value) -> (StatusCode, Value) {
        self.body.send(body).unwrap();
        self.answer.await.unwrap()
    }
}

/// Every route with a body, on the sandbox `id`, and a body it takes; `marker` is a file the exec would make.
fn body_routes(id: &str, marker: &str) -> Vec<(&'static str, String, Value)> {
    let at = |tail: &str| format!("/v1/sandboxes/{id}{tail}");
    vec![
        ("POST", at("/exec"), json!({"cmd": ["touch", marker]})),
        ("POST", at("/exec/ex_0/signal"), json!({"signal": 9})),
        ("POST", at("/sync"), json!({})),
        ("POST", at("/export"), json!({})),
        ("POST", at("/rebase"), json!({"target_base": "smoke-docker"})),
        ("POST", at("/endpoints"), json!({"port": 80})),
        ("PATCH", at(""), json!({"ttl_s": 600})),
        // Any JSON is a file's content.
        ("PUT", at("/files/content?path=late-write"), json!({})),
        ("POST", at("/files/mkdir"), json!({"path": "late-dir"})),
        (
            "POST",
            at("/files/move"),
            json!({"from": "keep", "to": "late-move"}),
        ),
        ("POST", at("/processes"), json!({"cmd": ["touch", marker]})),
        ("POST", at("/processes/proc_0/stdin"), json!({"text": "x"})),
        ("POST", at("/processes/proc_0/signal"), json!({"signal": 9})),
    ]
}

/// The token and the sandbox are checked when the headers arrive, and again once the body has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_body_does_not_outlive_the_token_or_its_reach() {
    let e = env();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let marker = e._dir.path().join("ran");
    let marker = marker.to_str().unwrap();
    for f in std::fs::read_dir(&e.backend.workspace).unwrap().flatten() {
        let _ = std::fs::remove_file(f.path()).or_else(|_| std::fs::remove_dir_all(f.path()));
    }
    std::fs::write(e.backend.workspace.join("keep"), "x").unwrap();
    let ci = json!({"label_selector": {"env": "ci"}});
    let relabel = |env: &'static str| {
        let (e, id) = (&e, &id);
        async move {
            let body = json!({"labels": {"env": env}});
            let (s, _) = call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), Some(body)).await;
            assert_eq!(s, StatusCode::OK);
        }
    };

    // Relabelled out of the selector meanwhile.
    let (_, tok) = mint(&e, &ALL_SCOPES, ci.clone()).await;
    let mut held = vec![];
    for (m, uri, body) in body_routes(&id, marker) {
        held.push((Held::send(&e, &tok, m, &uri).await, uri, body));
    }
    relabel("prod").await;
    for (h, uri, body) in held {
        let (s, v) = h.finish(body).await;
        assert_eq!((s, code(&v)), (StatusCode::NOT_FOUND, "not_found"), "{uri}: {v}");
    }
    relabel("ci").await;

    // Revoked, or expired, meanwhile: bound to labels or not.
    for (bound, expire) in [(ci.clone(), false), (json!({}), false), (ci.clone(), true)] {
        let (tid, tok) = mint(&e, &ALL_SCOPES, bound.clone()).await;
        let mut routes = body_routes(&id, marker);
        let new = json!({"image": "smoke-docker", "name": "late", "labels": {"env": "ci"}});
        routes.push(("POST", "/v1/sandboxes".into(), new));
        if bound == json!({}) {
            // Without a body that lasts, a build would answer something else than `401`.
            let base = json!({"name": "late", "from_image": "python:3.13"});
            routes.push(("POST", "/v1/bases/build".into(), base));
        }
        let mut held = vec![];
        for (m, uri, body) in routes {
            held.push((Held::send(&e, &tok, m, &uri).await, uri, body));
        }
        if expire {
            e.mgr.db().raw(&format!(
                "UPDATE api_tokens SET expires_at = {} WHERE id = '{tid}'",
                crate::db::now()
            ));
        } else {
            let (s, _) = call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await;
            assert_eq!(s, StatusCode::OK);
        }
        for (h, uri, body) in held {
            let (s, v) = h.finish(body).await;
            assert_eq!(
                (s, code(&v)),
                (StatusCode::UNAUTHORIZED, "unauthorized"),
                "{uri}: {v}"
            );
        }
    }
    assert!(!std::path::Path::new(marker).exists(), "no command ran");
    let mut left = std::fs::read_dir(&e.backend.workspace).unwrap();
    assert!(
        left.all(|f| f.unwrap().file_name() == "keep"),
        "nothing was written"
    );
    assert!(e.backend.workspace.join("keep").exists());
    let row = e.mgr.get(&id).unwrap();
    assert_eq!((row.state.as_str(), row.ttl_s == Some(600)), ("running", false));
    let (_, v) = call(&e.app, "GET", "/v1/sandboxes", None).await;
    assert_eq!(ids(&v), BTreeSet::from([id.clone()]));

    // Nothing changed meanwhile: the late body does its work.
    let (_, tok) = mint(&e, &ALL_SCOPES, ci).await;
    let h = Held::send(&e, &tok, "POST", "/v1/sandboxes/box/exec").await;
    assert_eq!(
        h.finish(json!({"cmd": ["touch", marker]})).await.0,
        StatusCode::OK
    );
    assert!(std::path::Path::new(marker).exists());
}

#[tokio::test]
async fn a_scoped_body_is_bounded_in_time_and_size() {
    use crate::api::read_body;
    let answer = |e: crate::api::ApiErr| async move {
        let r = axum::response::IntoResponse::into_response(e);
        let s = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (s, serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null))
    };
    let long = Duration::from_secs(20);
    // A client that sends a little and then nothing.
    let stuck = futures_util::StreamExt::chain(
        futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"{"))]),
        futures_util::stream::pending(),
    );
    let limit = 2 << 20;
    let r = read_body(Body::from_stream(stuck), limit, Duration::from_millis(50)).await;
    let (s, v) = answer(r.unwrap_err()).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::REQUEST_TIMEOUT, "request_timeout"),
        "{v}"
    );
    // Too long, whether it says so at once or only by coming.
    let over = || vec![b' '; limit + 1];
    let came = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(over()))]);
    for body in [Body::from(over()), Body::from_stream(came)] {
        let r = read_body(body, limit, long).await;
        let (s, v) = answer(r.unwrap_err()).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
            "{v}"
        );
    }
    let max = Body::from(vec![b' '; limit]);
    assert_eq!(read_body(max, limit, long).await.unwrap().len(), limit);
}

/// A WebSocket opened with a good token runs no command once that token is gone or the sandbox out of its reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_websocket_starts_nothing_for_a_token_that_is_gone() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    let e = env();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let marker = e._dir.path().join("ran");
    let run = json!({"cmd": ["touch", marker.to_str().unwrap()]}).to_string();
    for (revoke, want) in [(true, "unauthorized"), (false, "not_found")] {
        let bound = json!({"label_selector": {"env": "ci"}});
        let (tid, tok) = mint(&e, &["exec"], bound).await;
        let mut ws = ws_open(&e, &tok, "box").await.unwrap();
        let (m, uri, body) = if revoke {
            ("DELETE", format!("/v1/tokens/{tid}"), None)
        } else {
            let out = json!({"labels": {"env": "prod"}});
            ("PATCH", format!("/v1/sandboxes/{id}"), Some(out))
        };
        assert_eq!(call(&e.app, m, &uri, body).await.0, StatusCode::OK);
        ws.send(M::Text(run.clone().into())).await.unwrap();
        let first = ws.next().await.unwrap().unwrap();
        let v: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(
            (v["type"].as_str(), v["code"].as_str()),
            (Some("error"), Some(want)),
            "{v}"
        );
        match ws.next().await.unwrap().unwrap() {
            M::Close(Some(c)) => {
                assert_eq!(u16::from(c.code), 1008);
                assert!(c.reason.starts_with(want), "{}", c.reason);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(e.execs.len(), 0);
    }
    assert!(!marker.exists(), "no command ran");
}

/// Waits until `n` operations queue for the sandbox lock of `id`, which the caller holds (`base`: how often the lock
/// was referenced before they came).
async fn queued(lock: &Arc<tokio::sync::Mutex<()>>, base: usize, n: usize) {
    let t = Instant::now();
    while Arc::strong_count(lock) < base + n {
        assert!(t.elapsed() < Duration::from_secs(20), "never queued");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// An operation that saw the sandbox and then waits for its lock behind a relabel finds it gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_queued_behind_a_relabel_does_not_act() {
    let e = env();
    let ci = json!({"env": "ci"});
    let bound = json!({"label_selector": ci});
    let (_, tok) = mint(&e, &ALL_SCOPES, bound).await;
    let sel = Some(crate::auth::Selector::from([("env".into(), "ci".into())]));
    let on_running = [
        ("POST", "/stop", None),
        ("POST", "/kill", None),
        ("DELETE", "?force=true", None),
        ("POST", "/endpoints", Some(json!({"port": 80}))),
        ("DELETE", "/endpoints/80", None),
        ("DELETE", "/endpoints/80?public=true", None),
        ("PATCH", "", Some(json!({"ttl_s": 600}))),
    ];
    let mut on_stopped = on_running.to_vec();
    on_stopped.push(("POST", "/resume", None));
    on_stopped.push(("POST", "/export", None));
    on_stopped.push(("POST", "/rebase", Some(json!({"target_base": "smoke-docker"}))));
    for (name, state, ops) in [
        ("runs", "running", on_running.to_vec()),
        ("sleeps", "stopped", on_stopped),
    ] {
        let id = sandbox(&e, name, ci.clone()).await;
        let uri = format!("/v1/sandboxes/{id}");
        if state == "stopped" {
            let (s, v) = call(&e.app, "POST", &format!("{uri}/stop"), None).await;
            assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some(state)), "{v}");
        }
        let guard = e.mgr.hold_lock(&id).await;
        let lock = e.mgr.lock_for(&id);
        let base = Arc::strong_count(&lock);
        // First in the queue (it is fair): root's relabel. Then, while the labels still match, the token's operations.
        let send = |auth: String, m: &'static str, uri: String, body: Option<Value>| {
            let app = e.app.clone();
            tokio::spawn(async move { call_raw(&app, m, &uri, body, Some(&auth)).await })
        };
        let out = Some(json!({"labels": {"env": "prod"}}));
        let relabel = send(format!("Bearer {TOKEN}"), "PATCH", uri.clone(), out);
        queued(&lock, base, 1).await;
        let mut waiting = vec![];
        for (m, tail, body) in ops {
            let h = send(format!("Bearer {tok}"), m, format!("{uri}{tail}"), body);
            waiting.push((h, m, tail));
            queued(&lock, base, 1 + waiting.len()).await;
        }
        let req = crate::manager::SaveReq {
            selector: sel.clone(),
            name: "late".into(),
            sandbox_id: id.clone(),
            replace: false,
            allow_slow_freeze: true,
        };
        let mgr = e.mgr.clone();
        let saving = tokio::spawn(async move { mgr.save_warm(req).await });
        queued(&lock, base, 2 + waiting.len()).await;
        drop(guard);
        assert_eq!(relabel.await.unwrap().0, StatusCode::OK);
        for (h, m, tail) in waiting {
            let (s, b, _) = h.await.unwrap();
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            assert_eq!(
                (s, code(&v)),
                (StatusCode::NOT_FOUND, "not_found"),
                "{state}: {m} {tail}: {v}"
            );
        }
        let saved = saving.await.unwrap();
        assert!(
            matches!(saved, Err(crate::manager::Fail::NotFound(_))),
            "{state}: {saved:?}"
        );
        let row = e.mgr.get(&id).unwrap();
        assert_eq!((row.state.as_str(), row.ttl_s == Some(600)), (state, false));
        assert!(e.mgr.store.get("late").unwrap().is_none());
    }
}

/// `DELETE .../endpoints/{port}` with a scoped token: `ports`, and only on a sandbox in its reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scoped_token_revokes_only_the_endpoints_it_sees() {
    let ep = crate::tests_p4::ep_env();
    let e = &ep.e;
    let mine = sandbox(e, "mine", json!({"env": "ci"})).await;
    let other = sandbox(e, "other", json!({"env": "prod"})).await;
    let root_opens = |id: &str| {
        let uri = format!("/v1/sandboxes/{id}/endpoints");
        async move { call(&e.app, "POST", &uri, Some(json!({"port": 8931}))).await }
    };
    for id in [&mine, &other] {
        assert_eq!(root_opens(id).await.0, StatusCode::OK);
    }
    assert_eq!(e.mgr.endpoints.counts().0, 2);
    let theirs = format!("/v1/sandboxes/{other}/endpoints/8931");
    for bound in [
        json!({"sandbox_id": mine}),
        json!({"label_selector": {"env": "ci"}}),
        json!({"sandbox_id": mine, "label_selector": {"env": "ci"}}),
    ] {
        // Every scope but `ports`: refused before the sandbox is looked at.
        let rest: Vec<&str> = ALL_SCOPES.into_iter().filter(|s| *s != "ports").collect();
        let (_, tok) = mint(e, &rest, bound.clone()).await;
        for id in [mine.as_str(), &other, NOBODY] {
            let (s, v) = with(
                e,
                &tok,
                "DELETE",
                &format!("/v1/sandboxes/{id}/endpoints/8931"),
                None,
            )
            .await;
            assert_eq!(
                (s, code(&v)),
                (StatusCode::FORBIDDEN, "forbidden"),
                "{bound}: {v}"
            );
        }
        let (tid, tok) = mint(e, &["ports"], bound.clone()).await;
        // Another's sandbox, by id and by name, reads as one that is not there; its endpoint stays open.
        let (s, v) = with(e, &tok, "DELETE", &theirs, None).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::NOT_FOUND, "not_found"),
            "{bound}: {v}"
        );
        let (_, gone) = with(e, &tok, "DELETE", &theirs.replace(&other, NOBODY), None).await;
        let same = |v: &Value, id: &str| v.to_string().replace(id, "ID");
        assert_eq!(same(&v, &other), same(&gone, NOBODY));
        let (s, _) = with(e, &tok, "DELETE", "/v1/sandboxes/other/endpoints/8931", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(e.mgr.endpoints.counts().0, 2, "nothing was revoked");
        // Its own, by name; and again.
        for was_open in [true, false] {
            let (s, v) = with(e, &tok, "DELETE", "/v1/sandboxes/mine/endpoints/8931", None).await;
            assert_eq!(
                (s, &v["revoked"], &v["was_open"]),
                (StatusCode::OK, &json!(true), &json!(was_open)),
                "{bound}: {v}"
            );
        }
        assert_eq!(e.mgr.endpoints.counts().0, 1);
        // It may open it again, and once revoked it may do neither.
        let open = Some(json!({"port": 8931}));
        let (s, _) = with(e, &tok, "POST", "/v1/sandboxes/mine/endpoints", open).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = with(e, &tok, "DELETE", "/v1/sandboxes/mine/endpoints/8931", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(e.mgr.endpoints.counts().0, 2);
    }
}
