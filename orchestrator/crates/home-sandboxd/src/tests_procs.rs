//! Detached processes over the API, against the real guest agent.

use crate::tests::*;
use crate::tests_files::Sse;
use crate::tests_openapi::{check_event, check_request, check_response, doc};
use crate::tests_tokens::{code, sandbox};
use axum::http::StatusCode;
use base64::Engine;
use serde_json::{json, Value};

const OUTPUT: &str = "/v1/sandboxes/{id}/processes/{proc_id}/output";

fn b64(v: &Value) -> Vec<u8> {
    let s = v["b64"].as_str().unwrap();
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

/// What `stream` said, put together from the events.
fn text(all: &[Value], stream: &str) -> String {
    let said = all.iter().filter(|v| v["stream"] == stream).flat_map(b64);
    String::from_utf8(said.collect()).unwrap()
}

async fn start(e: &Env, body: Value) -> String {
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/box/processes", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn attach(e: &Env, id: &str, query: &str) -> Sse {
    Sse::open(
        e,
        TOKEN,
        &format!("/v1/sandboxes/box/processes/{id}/output{query}"),
    )
    .await
    .unwrap_or_else(|x| panic!("{x:?}"))
}

fn is(ty: &'static str) -> impl Fn(&Value) -> bool {
    move |v| v["type"] == ty
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_from_start_to_delete() {
    let (e, d) = (env(), doc());
    let sbx = sandbox(&e, "box", json!({})).await;
    let route = |tail: &str| format!("/v1/sandboxes/{{id}}/processes{tail}");
    let req = json!({"cmd": ["sh", "-c", "echo $A >&2; cat; exit 5"], "env": {"A": "b"}, "cwd": "/"});
    check_request(&d, "POST", &route(""), &req);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/box/processes", Some(req)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    check_response(&d, "POST", &route(""), s, &v, &[]);
    let id = v["id"].as_str().unwrap().to_string();
    assert!(id.len() == 37 && id.starts_with("proc_"), "{id}");
    assert_eq!(
        (v["stdin_open"].as_bool(), v["exit_code"].is_null()),
        (Some(true), true)
    );
    let at = |tail: &str| format!("/v1/sandboxes/box/processes/{id}{tail}");

    // Attached before it has read anything; then gone, and back at the cursor.
    let mut a = attach(&e, &id, "").await;
    let first = a.until(|v| v["stream"] == "stderr").await;
    let cursor = first.last().unwrap()["next_offset"].as_u64().unwrap();
    drop(a);
    for body in [json!({"text": "one "}), json!({"b64": "dHdv", "eof": true})] {
        check_request(&d, "POST", &route("/{proc_id}/stdin"), &body);
        let (s, v) = call(&e.app, "POST", &at("/stdin"), Some(body.clone())).await;
        assert_eq!(
            (s, &v["eof"]),
            (StatusCode::OK, &json!(body["eof"] == true)),
            "{v}"
        );
        check_response(&d, "POST", &route("/{proc_id}/stdin"), s, &v, &[]);
    }
    let rest = attach(&e, &id, &format!("?cursor={cursor}"))
        .await
        .until(is("exit"))
        .await;
    assert_eq!(
        (text(&first, "stderr"), text(&rest, "stdout")),
        ("b\n".into(), "one two".into())
    );
    assert_eq!(
        rest.last().unwrap(),
        &json!({"type": "exit", "exit_code": 5, "next_cursor": 9})
    );
    for v in first.iter().chain(&rest) {
        check_event(&d, OUTPUT, v);
    }

    let (s, v) = call(&e.app, "GET", &at(""), None).await;
    check_response(&d, "GET", &route("/{proc_id}"), s, &v, &[]);
    assert_eq!(
        (v["state"].as_str(), v["exit_code"].as_i64()),
        (Some("exited"), Some(5))
    );
    let list = |q: &'static str| call(&e.app, "GET", q, None);
    let (s, v) = list("/v1/sandboxes/box/processes").await;
    check_response(&d, "GET", &route(""), s, &v, &[]);
    assert_eq!(v["processes"][0]["id"], *id);
    let (_, v) = list("/v1/sandboxes/box/processes?include_exited=false").await;
    assert_eq!(v, json!({"processes": []}));
    let (s, v) = call(&e.app, "DELETE", &at(""), None).await;
    assert_eq!(
        (s, &v),
        (
            StatusCode::OK,
            &json!({"id": sbx, "proc_id": id, "killed": false})
        )
    );
    check_response(&d, "DELETE", &route("/{proc_id}"), s, &v, &[]);
    let (s, v) = call(&e.app, "GET", &at(""), None).await;
    assert_eq!((s, code(&v)), (StatusCode::NOT_FOUND, "process_not_found"));
    check_response(&d, "GET", &route("/{proc_id}"), s, &v, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signals_deletes_and_refusals() {
    let (e, d) = (env(), doc());
    sandbox(&e, "box", json!({})).await;
    let id = start(&e, json!({"cmd": ["sleep", "600"], "stdin_open": false})).await;
    let at = |tail: &str| format!("/v1/sandboxes/box/processes/{id}{tail}");
    let huge = "x".repeat(300_000);
    let nope = |tail: &str| format!("/v1/sandboxes/box/processes/proc_0{tail}");
    let new = "/v1/sandboxes/box/processes".to_string();
    for (m, uri, body, status, want) in [
        ("POST", new.clone(), Some(json!({"cmd": []})), 400, "bad_request"),
        (
            "POST",
            new.clone(),
            Some(json!({"cmd": ["no-such-program"]})),
            400,
            "bad_request",
        ),
        (
            "POST",
            new.clone(),
            Some(json!({"cmd": ["true"], "buffer_bytes": 1})),
            400,
            "bad_request",
        ),
        (
            "POST",
            new.clone(),
            Some(json!({"cmd": ["true"], "retain_s": 3601})),
            400,
            "bad_request",
        ),
        (
            "POST",
            new.clone(),
            Some(json!({"cmd": ["echo", "x".repeat(1 << 20)]})),
            400,
            "bad_request",
        ),
        ("GET", at("/output?cursor=1"), None, 400, "bad_request"),
        ("GET", at("/output?cursor=-1"), None, 400, "bad_request"),
        ("GET", nope("/output"), None, 404, "process_not_found"),
        ("GET", nope("%20x"), None, 400, "bad_request"),
        (
            "POST",
            nope("/signal"),
            Some(json!({"signal": 9})),
            404,
            "process_not_found",
        ),
        (
            "POST",
            at("/signal"),
            Some(json!({"signal": 65})),
            400,
            "bad_request",
        ),
        ("POST", at("/stdin"), Some(json!({"text": "x"})), 409, "conflict"),
        ("POST", at("/stdin"), Some(json!({})), 400, "bad_request"),
        (
            "POST",
            at("/stdin"),
            Some(json!({"text": "x", "b64": "eA=="})),
            400,
            "bad_request",
        ),
        (
            "POST",
            at("/stdin"),
            Some(json!({"b64": "?"})),
            400,
            "bad_request",
        ),
        (
            "POST",
            at("/stdin"),
            Some(json!({"text": huge})),
            413,
            "payload_too_large",
        ),
        (
            "POST",
            at("/stdin"),
            Some(json!({"text": huge.repeat(9)})),
            413,
            "payload_too_large",
        ),
        ("DELETE", at(""), None, 409, "conflict"),
    ] {
        let (s, v) = call(&e.app, m, &uri, body).await;
        assert_eq!((s.as_u16(), code(&v)), (status, want), "{m} {uri}: {v}");
    }
    let (s, v) = call(&e.app, "POST", &at("/signal"), Some(json!({"signal": 15}))).await;
    assert_eq!((s, v["delivered"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
    check_response(
        &d,
        "POST",
        "/v1/sandboxes/{id}/processes/{proc_id}/signal",
        s,
        &v,
        &[],
    );
    let all = attach(&e, &id, "").await.until(is("exit")).await;
    assert_eq!(all.last().unwrap()["exit_code"], 143);

    // Nobody reads its stdin: what the pipe takes is counted, then `429`.
    let deaf = start(&e, json!({"cmd": ["sleep", "600"]})).await;
    let stdin = format!("/v1/sandboxes/box/processes/{deaf}/stdin");
    let full = json!({"text": "x".repeat(256 * 1024), "eof": true});
    let (s, v) = call(&e.app, "POST", &stdin, Some(full)).await;
    let n = v["written"].as_u64().unwrap();
    assert!(
        s == StatusCode::OK && n > 0 && n < 256 * 1024 && v["eof"] == false,
        "{v}"
    );
    let (s, v) = call(&e.app, "POST", &stdin, Some(json!({"text": "x"}))).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
        "{v}"
    );
    let (s, v) = call(
        &e.app,
        "DELETE",
        &format!("/v1/sandboxes/box/processes/{deaf}?force=true"),
        None,
    )
    .await;
    assert_eq!((s, v["killed"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_that_is_gone_is_told_and_no_follow_ends() {
    let (e, d) = (env(), doc());
    sandbox(&e, "box", json!({})).await;
    let script = "head -c 10000 /dev/zero | tr '\\0' a; sleep 600";
    let id = start(&e, json!({"cmd": ["sh", "-c", script], "buffer_bytes": 4096})).await;
    let uri = format!("/v1/sandboxes/box/processes/{id}");
    while call(&e.app, "GET", &uri, None).await.1["head_cursor"] != 10_000 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut s = attach(&e, &id, "?cursor=4&follow=false").await;
    let all = s.until(is("end")).await;
    assert!(s.next().await.is_none());
    let h = &all[0];
    assert_eq!(
        (
            h["truncated"].as_bool(),
            h["dropped_bytes"].as_u64(),
            h["start_cursor"].as_u64()
        ),
        (Some(true), Some(5900), Some(5904))
    );
    assert_eq!(text(&all, "stdout").len(), 4096);
    assert_eq!(
        all.last().unwrap(),
        &json!({"type": "end", "next_cursor": 10_000})
    );
    let gap = json!({"type": "truncated", "from_cursor": 1, "to_cursor": 3, "dropped_bytes": 2});
    for v in all.iter().chain([&gap]) {
        check_event(&d, OUTPUT, v);
    }
}

/// A command that cannot run is the caller's mistake, and the answer says what is wrong with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_that_cannot_run_is_a_bad_request() {
    let e = env();
    sandbox(&e, "box", json!({})).await;
    // One argument may have 128 KiB.
    for cmd in [json!(["no-such-program"]), json!(["true", "x".repeat(200_000)])] {
        let body = Some(json!({ "cmd": cmd }));
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes/box/processes", body).await;
        assert_eq!((s, code(&v)), (StatusCode::BAD_REQUEST, "bad_request"), "{v}");
        let m = v["error"]["message"].as_str().unwrap();
        assert!(m.starts_with("cannot start ") && m.contains("os error"), "{m}");
    }
}
