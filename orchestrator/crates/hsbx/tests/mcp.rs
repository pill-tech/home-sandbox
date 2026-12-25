//! `hsbx mcp`, the built binary, against an in-process mock home-sandboxd (axum on 127.0.0.1:0): the protocol, the
//! policy flags (enforced on every call, not only in `tools/list`), the sandbox pin, output caps and the token.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use axum::Router;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hsbx");
const TOKEN: &str = "hsbx-mcp-\"test\\token-0123456789"; // secret-scan: allow
const PROC: &str = "proc_0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";

const READ_ONLY: [&str; 12] = [
    "health",
    "sandbox_list",
    "sandbox_count",
    "sandbox_get",
    "bases_list",
    "warm_bases_list",
    "files_stat",
    "files_list",
    "files_read",
    "process_list",
    "process_get",
    "process_output",
];
const MUTATING: [&str; 17] = [
    "sandbox_create",
    "sandbox_update",
    "sandbox_stop",
    "sandbox_kill",
    "sandbox_resume",
    "sandbox_delete",
    "sandbox_exec",
    "files_write",
    "files_mkdir",
    "files_move",
    "files_remove",
    "process_start",
    "process_stdin",
    "process_signal",
    "process_delete",
    "endpoint_open",
    "endpoint_revoke",
];

// ---------------------------------------------------------------------------------------------------------------
// The mock daemon.
// ---------------------------------------------------------------------------------------------------------------

/// `(method path?query, body)` of every request.
type Log = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct Mock {
    url: String,
    log: Log,
}

fn mock() -> Mock {
    let log: Log = Arc::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let state = log.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            let app = Router::new().fallback(answer).with_state(state);
            axum::serve(l, app).await.unwrap();
        });
    });
    Mock {
        url: format!("http://{}", rx.recv().unwrap()),
        log,
    }
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn with(status: u16, ctype: &str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .body(body.into())
        .unwrap()
}

fn js(status: u16, v: Value) -> Response {
    with(status, "application/json", v.to_string())
}

async fn answer(State(log): State<Log>, m: Method, uri: Uri, h: HeaderMap, body: Bytes) -> Response {
    let pq = uri.path_and_query().unwrap().as_str().to_owned();
    log.lock().unwrap().push((format!("{m} {pq}"), body.to_vec()));
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    if auth != format!("Bearer {TOKEN}") {
        return js(401, json!({"error": {"code": "unauthorized", "message": "no"}}));
    }
    let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let path = uri.path();
    let query = uri.query().unwrap_or("");
    if path.ends_with("/exec") {
        let cmd = b["cmd"][0].as_str().unwrap_or("");
        let out = |s: &str, d: &[u8]| json!({"type": s, "b64": b64(d)}).to_string() + "\n";
        let exit = |c: i64| json!({"type": "exit", "code": c, "timed_out": false}).to_string() + "\n";
        let frames = match cmd {
            "big" => out("stdout", &[b'x'; 3000]).repeat(2) + &out("stderr", b"why it failed") + &exit(2),
            "both" => out("stdout", &[b'o'; 3000]) + &out("stderr", &[b'e'; 3000]) + &exit(0),
            "accents" => out("stdout", "é".repeat(2000).as_bytes()) + &exit(0),
            "binary" => out("stdout", b"\xff\x00") + &exit(0),
            "token" => out("stdout", format!("env: {TOKEN}").as_bytes()) + &exit(0),
            "lost" => {
                out("stderr", b"last words")
                    + &json!({"type": "error", "code": "agent_lost", "message": "gone"}).to_string()
                    + "\n"
            }
            _ => out("stdout", b"ok\n") + &exit(0),
        };
        return with(200, "application/x-ndjson", frames);
    }
    if path.ends_with("/files/content") && m == Method::GET {
        let number = |k: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(&format!("{k}=")))
                .and_then(|v| v.parse::<usize>().ok())
        };
        let file = "é".repeat(5000).into_bytes();
        let from = number("offset").unwrap_or(0).min(file.len());
        let to = (from + number("limit").unwrap_or(usize::MAX / 2)).min(file.len());
        return Response::builder()
            .header("content-type", "application/octet-stream")
            .header("x-file-size", file.len())
            .header("x-file-offset", from)
            .header("x-file-truncated", (to < file.len()).to_string())
            .header("x-file-mtime-ms", 1767323045678i64)
            .body(Body::from(file[from..to].to_vec()))
            .unwrap();
    }
    if path.ends_with("/output") {
        let cursor: usize = query
            .split('&')
            .find_map(|p| p.strip_prefix("cursor="))
            .map_or(0, |v| v.parse().unwrap());
        let all = "é".repeat(1000).into_bytes();
        let mut s = String::from(": keepalive\n\n");
        let mut event = |v: Value| {
            s += &format!(
                "event: {}\r\ndata: {v}\r\n\r\n: keepalive\n\n",
                v["type"].as_str().unwrap()
            )
        };
        event(
            json!({"type": "attached", "proc_id": PROC, "state": "running", "requested_cursor": cursor,
            "start_cursor": cursor, "head_cursor": all.len(), "truncated": false, "dropped_bytes": 0, "exit_code": null}),
        );
        for (i, part) in all[cursor..].chunks(333).enumerate() {
            let at = cursor + i * 333;
            event(
                json!({"type": "output", "stream": "stdout", "offset": at, "next_offset": at + part.len(),
                "b64": b64(part)}),
            );
        }
        event(json!({"type": "end", "next_cursor": all.len()}));
        return with(200, "text/event-stream", s);
    }
    match path {
        "/v1/sandboxes/leaky" => js(
            500,
            json!({"error": {"code": "internal", "message": format!("bad header {auth}"), "seen": auth}}),
        ),
        "/v1/bases" => js(
            200,
            json!({"bases": [{"name": "dev", "bytes": 1, "sha256": "a1", "pinned_by": ["sbx_00000000000000ff"]}],
                "pinned_store": [{"sha256": "a1", "size_bytes": 1, "aliases": ["dev"],
                    "pinned_by": ["sbx_00000000000000ff"]}]}),
        ),
        "/v1/sandboxes" if m == Method::POST => {
            js(201, json!({"id": "sbx_00000000000000c1", "state": "starting"}))
        }
        _ => js(
            200,
            json!({"id": "sbx_00000000000000aa", "state": "running", "path": pq}),
        ),
    }
}

impl Mock {
    fn seen(&self) -> Vec<String> {
        self.log.lock().unwrap().iter().map(|(r, _)| r.clone()).collect()
    }

    fn bodies(&self) -> Vec<Value> {
        let log = self.log.lock().unwrap();
        log.iter()
            .map(|(_, b)| serde_json::from_slice(b).unwrap_or(Value::Null))
            .collect()
    }

    fn command(&self, flags: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.env_clear()
            .env("HSBX_TOKEN", TOKEN)
            .env("HOME", "/nonexistent")
            .args(["--url", &self.url, "mcp"])
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// One session: everything in `input`, then the end of stdin.
    fn raw(&self, flags: &[&str], input: &[u8]) -> Output {
        let mut p = self.command(flags).spawn().unwrap();
        let mut stdin = p.stdin.take().unwrap();
        let input = input.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let out = p.wait_with_output().unwrap();
        let _ = writer.join().unwrap();
        out
    }

    /// The answers to `messages`, one per line.
    fn session(&self, flags: &[&str], messages: &[Value]) -> Vec<Value> {
        let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
        let out = self.raw(flags, input.as_bytes());
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        lines(&out)
    }

    /// The result of each call; `Err((code, message))` for a JSON-RPC error.
    fn calls(&self, flags: &[&str], calls: &[(&str, Value)]) -> Vec<Result<(Value, bool), (i64, String)>> {
        let messages: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, (name, args))| {
                request(json!(i), "tools/call", json!({"name": name, "arguments": args}))
            })
            .collect();
        let answers = self.session(flags, &messages);
        assert_eq!(answers.len(), calls.len());
        answers
            .into_iter()
            .enumerate()
            .map(|(i, a)| {
                assert_eq!((&a["jsonrpc"], &a["id"]), (&json!("2.0"), &json!(i)));
                if let Some(code) = a["error"]["code"].as_i64() {
                    return Err((code, a["error"]["message"].as_str().unwrap().to_owned()));
                }
                let r = &a["result"];
                assert_eq!(r["content"][0]["type"], "text");
                let text = r["content"][0]["text"].as_str().unwrap();
                Ok((
                    serde_json::from_str(text).unwrap(),
                    r["isError"].as_bool().unwrap(),
                ))
            })
            .collect()
    }

    fn call(&self, flags: &[&str], name: &str, args: Value) -> Result<(Value, bool), (i64, String)> {
        self.calls(flags, &[(name, args)]).remove(0)
    }

    fn tools(&self, flags: &[&str]) -> Vec<Value> {
        let a = self.session(flags, &[request(json!(1), "tools/list", json!({}))]);
        a[0]["result"]["tools"].as_array().unwrap().clone()
    }
}

fn lines(out: &Output) -> Vec<Value> {
    // Every line of stdout is one JSON document: nothing else may ever be there.
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn request(id: Value, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn names(tools: &[Value]) -> BTreeSet<String> {
    tools
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

/// Arguments every tool accepts.
fn arguments(tool: &str) -> Value {
    let mut a = json!({"sandbox": "work"});
    match tool {
        "health" | "sandbox_count" | "sandbox_list" | "bases_list" | "warm_bases_list" => a = json!({}),
        "sandbox_create" => a = json!({"wait": false}),
        "sandbox_update" => a["persistent"] = json!(true),
        "sandbox_resume" => a["wait"] = json!(false),
        "sandbox_exec" | "process_start" => a["cmd"] = json!(["true"]),
        "files_move" => {
            a["from"] = json!("a");
            a["to"] = json!("b");
        }
        "files_write" => {
            a["path"] = json!("a");
            a["text"] = json!("x");
        }
        "endpoint_open" | "endpoint_revoke" => a["port"] = json!(80),
        t if t.starts_with("files_") => a["path"] = json!("a"),
        "process_list" => {}
        t if t.starts_with("process_") => {
            a["proc_id"] = json!(PROC);
            if t == "process_signal" {
                a["signal"] = json!(15);
            }
            if t == "process_stdin" {
                a["text"] = json!("x");
            }
        }
        _ => {}
    }
    a
}

// ---------------------------------------------------------------------------------------------------------------
// The protocol.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn handshake_versions_and_notifications() {
    let m = mock();
    let init = |id: i64, v: &str| {
        request(
            json!(id),
            "initialize",
            json!({"protocolVersion": v, "capabilities": {}}),
        )
    };
    let a = m.session(
        &[],
        &[
            init(1, "2025-03-26"),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            init(2, "2024-11-05"),
            init(3, "2099-01-01"),
            request(json!("p"), "ping", json!({})),
            // A call without an id is a notification: nobody would see its answer, so it is not made.
            json!({"jsonrpc": "2.0", "method": "tools/call",
                "params": {"name": "sandbox_delete", "arguments": {"sandbox": "work"}}}),
            json!({"jsonrpc": "2.0", "id": 9, "result": {}}),
            request(json!(4), "initialize", json!({})),
        ],
    );
    let versions: Vec<&Value> = a[..3].iter().map(|x| &x["result"]["protocolVersion"]).collect();
    assert_eq!(versions, ["2025-03-26", "2024-11-05", "2025-03-26"]);
    assert_eq!(a[0]["result"]["serverInfo"]["name"], "hsbx");
    assert_eq!(a[0]["result"]["capabilities"], json!({"tools": {}}));
    assert_eq!(a[3], json!({"jsonrpc": "2.0", "id": "p", "result": {}}));
    assert_eq!(a[4]["error"]["code"], -32602);
    assert_eq!(a.len(), 5);
    assert!(m.seen().is_empty(), "{:?}", m.seen());
}

#[test]
fn malformed_messages_are_answered_and_survived() {
    let m = mock();
    let ping = |id: i64| request(json!(id), "ping", json!({})).to_string();
    let mut input = Vec::new();
    for l in [
        "{not json",
        "",
        "  ",
        "[]",
        "3",
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":5}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"ping","params":[1]}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}"#,
    ] {
        input.extend_from_slice(l.as_bytes());
        input.push(b'\n');
    }
    input.extend_from_slice(b"\xff\xfe\n");
    // Over 4 MiB: refused, and the rest of that line is not read as another message.
    input.extend_from_slice(b"{\"x\":\"");
    input.resize(input.len() + 5 * 1024 * 1024, b'a');
    input.extend_from_slice(b"\"}\n");
    input.extend_from_slice(ping(6).as_bytes()); // the last line lacks its line feed
    let out = m.raw(&[], &input);
    assert_eq!(out.status.code(), Some(0));
    let got: Vec<(Value, Value)> = lines(&out)
        .iter()
        .map(|a| (a["id"].clone(), a["error"]["code"].clone()))
        .collect();
    let n = Value::Null;
    let want = [
        (n.clone(), json!(-32700)),
        (n.clone(), json!(-32600)),
        (n.clone(), json!(-32600)),
        (json!(1), json!(-32600)),
        (n.clone(), json!(-32600)),
        (json!(2), json!(-32600)),
        (json!(3), json!(-32601)),
        (json!(4), json!(-32602)),
        (json!(5), json!(-32602)),
        (n.clone(), json!(-32700)),
        (n.clone(), json!(-32600)),
        (json!(6), n),
    ];
    assert_eq!(got, want);
}

#[test]
fn batches_are_answered_as_one() {
    let m = mock();
    let a = m.session(
        &[],
        &[
            json!([
                request(json!(1), "ping", json!({})),
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                request(json!(2), "initialize", json!({"protocolVersion": "2025-03-26"})),
                7
            ]),
            json!([{"jsonrpc": "2.0", "method": "notifications/initialized"}]),
        ],
    );
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].as_array().unwrap().len(), 3);
    assert_eq!(a[0][0]["result"], json!({}));
    assert_eq!(a[0][1]["error"]["code"], -32600);
    assert_eq!(a[0][2]["id"], Value::Null);
}

// ---------------------------------------------------------------------------------------------------------------
// The tools and the policy.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn every_tool_is_listed_and_works() {
    let m = mock();
    let tools = m.tools(&[]);
    let all: Vec<&str> = READ_ONLY.iter().chain(&MUTATING).copied().collect();
    assert_eq!(names(&tools), set(&all));
    for t in &tools {
        let name = t["name"].as_str().unwrap();
        assert_eq!(
            t["annotations"]["readOnlyHint"],
            READ_ONLY.contains(&name),
            "{name}"
        );
        let s = &t["inputSchema"];
        assert_eq!(
            (&s["type"], &s["additionalProperties"]),
            (&json!("object"), &json!(false))
        );
        assert!(!t["description"].as_str().unwrap().is_empty());
        for r in s["required"].as_array().unwrap() {
            assert!(s["properties"].get(r.as_str().unwrap()).is_some(), "{name}: {r}");
        }
    }
    let calls: Vec<(&str, Value)> = all.iter().map(|t| (*t, arguments(t))).collect();
    for (t, r) in all.iter().zip(m.calls(&[], &calls)) {
        let (v, failed) = r.unwrap_or_else(|e| panic!("{t}: {e:?}"));
        assert!(!failed, "{t}: {v}");
    }
    // One request each: what a read-only tool sends is a GET.
    let seen = m.seen();
    assert_eq!(seen.len(), all.len());
    for (t, r) in all.iter().zip(&seen) {
        assert_eq!(r.starts_with("GET "), READ_ONLY.contains(t), "{t}: {r}");
    }
    assert!(
        seen.contains(&format!(
            "GET /v1/sandboxes/work/processes/{PROC}/output?follow=false"
        )),
        "{seen:?}"
    );
}

#[test]
fn what_is_no_tool_cannot_be_called() {
    let m = mock();
    let absent = [
        "token_create",
        "tokens_create",
        "token_revoke",
        "bases_build",
        "base_build",
        "bulk_kill",
        "sandbox_bulk_kill",
        "bases_gc",
        "",
    ];
    let calls: Vec<(&str, Value)> = absent.iter().map(|t| (*t, json!({}))).collect();
    for r in m.calls(&[], &calls) {
        assert_eq!(r.unwrap_err().0, -32602);
    }
    assert!(m.seen().is_empty());
}

#[test]
fn read_only_holds_on_every_call() {
    let m = mock();
    assert_eq!(names(&m.tools(&["--read-only"])), set(&READ_ONLY));
    let calls: Vec<(&str, Value)> = MUTATING.iter().map(|t| (*t, arguments(t))).collect();
    for (t, r) in MUTATING.iter().zip(m.calls(&["--read-only"], &calls)) {
        assert_eq!(
            r.unwrap_err(),
            (
                -32602,
                format!("tool '{t}' is not enabled in this MCP server policy")
            )
        );
    }
    assert!(m.seen().is_empty(), "{:?}", m.seen());
    assert!(!m.call(&["--read-only"], "health", json!({})).unwrap().1);
}

#[test]
fn allow_and_deny_lists() {
    let m = mock();
    let flags = [
        "--allow-tools",
        "health,sandbox_exec, sandbox_get",
        "--allow-tools=files_read",
        "--deny-tools",
        "sandbox_get",
    ];
    assert_eq!(
        names(&m.tools(&flags)),
        set(&["health", "sandbox_exec", "files_read"])
    );
    for t in ["sandbox_get", "sandbox_delete", "files_list"] {
        let (code, why) = m.call(&flags, t, arguments(t)).unwrap_err();
        assert_eq!(code, -32602);
        assert!(why.contains("not enabled"), "{why}");
    }
    assert!(m.seen().is_empty());
    let left = names(&m.tools(&["--deny-tools", "sandbox_exec", "--deny-tools", "process_start"]));
    assert_eq!(left.len(), 27);
    assert!(!left.contains("sandbox_exec") && !left.contains("process_start"));
}

/// A policy that cannot be meant ends the server at once, with exit 2, while its stdin is still open.
#[test]
fn a_bad_policy_never_starts() {
    let m = mock();
    let reads = READ_ONLY.join(",");
    let cases: Vec<Vec<&str>> = vec![
        vec!["--allow-tools", "health,nope"],
        vec!["--deny-tools", "nope"],
        vec!["--allow-tools", ""],
        vec!["--allow-tools", "health,,sandbox_get"],
        vec!["--deny-tools", ""],
        vec!["--allow-tools", "Health"],
        vec!["--read-only", "--allow-tools", "health,sandbox_exec"],
        vec!["--read-only", "--deny-tools", &reads],
        vec!["--allow-tools", "health", "--deny-tools", "health"],
        vec!["--max-output-bytes", "1023"],
        vec!["--max-output-bytes", "1048577"],
        vec!["--max-output-bytes", "-1"],
        vec!["--max-output-bytes", "many"],
        vec!["--sandbox", ""],
        vec!["--sandbox", ".."],
        vec!["--sandbox", "a/b"],
        vec!["--sandbox", "count"],
        vec!["--sandbox", "work", "--allow-tools", "sandbox_create"],
        vec!["--unknown"],
        vec!["extra"],
    ];
    for flags in cases {
        let mut p = m.command(&flags).spawn().unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(s) = p.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < end, "{flags:?}: still serving");
            std::thread::sleep(Duration::from_millis(5));
        };
        let (mut out, mut err) = (String::new(), String::new());
        p.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        p.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert_eq!((status.code(), out.as_str()), (Some(2), ""), "{flags:?}: {err}");
        assert!(err.starts_with("error: "), "{flags:?}: {err}");
    }
    assert!(m.seen().is_empty());
}

#[test]
fn a_pinned_server_knows_one_sandbox() {
    let m = mock();
    let pin = ["--sandbox", "work"];
    let tools = m.tools(&pin);
    let left = names(&tools);
    assert_eq!(left.len(), 26);
    for t in ["sandbox_create", "sandbox_list", "sandbox_count"] {
        assert!(!left.contains(t), "{t}");
        assert!(m.call(&pin, t, json!({})).unwrap_err().1.contains("not enabled"));
    }
    for t in &tools {
        let required = t["inputSchema"]["required"].as_array().unwrap();
        assert!(!required.contains(&json!("sandbox")), "{t}");
    }
    let r = m.calls(
        &pin,
        &[
            ("sandbox_get", json!({})),
            ("sandbox_get", json!({"sandbox": "work"})),
            ("sandbox_get", json!({"sandbox": "other"})),
            ("sandbox_delete", json!({"sandbox": "sbx_00000000000000ff"})),
            ("sandbox_exec", json!({"sandbox": "", "cmd": ["id"]})),
            ("sandbox_update", json!({"name": "other"})),
            ("bases_list", json!({})),
        ],
    );
    assert!(r[0].is_ok() && r[1].is_ok());
    for x in &r[2..6] {
        assert_eq!(x.as_ref().unwrap_err().0, -32602);
    }
    let (bases, _) = r[6].as_ref().unwrap();
    assert_eq!(bases["bases"][0]["name"], "dev");
    assert!(!bases.to_string().contains("sbx_"), "{bases}");
    assert_eq!(
        m.seen(),
        [
            "GET /v1/sandboxes/work",
            "GET /v1/sandboxes/work",
            "GET /v1/bases"
        ]
    );
}

#[test]
fn a_page_is_as_long_as_the_api_allows() {
    let m = mock();
    let tools = m.tools(&[]);
    let max: Vec<_> = tools
        .iter()
        .filter(|t| {
            t["inputSchema"]["properties"]["cursor"]["description"]
                .as_str()
                .is_some_and(|d| d.contains("page"))
        })
        .map(|t| {
            (
                t["name"].as_str().unwrap(),
                t["inputSchema"]["properties"]["limit"]["maximum"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        max,
        [
            ("sandbox_list", Some(500)),
            ("warm_bases_list", Some(500)),
            ("files_list", Some(2000))
        ]
    );
    let calls = [
        ("sandbox_list", json!({"limit": 501})),
        ("warm_bases_list", json!({"limit": 501})),
        (
            "files_list",
            json!({"sandbox": "work", "path": ".", "limit": 2001}),
        ),
    ];
    for ((t, a), r) in calls.iter().zip(m.calls(&[], &calls)) {
        assert_eq!(r.expect_err(&format!("{t} {a}")).0, -32602, "{t} {a}");
    }
    assert!(m.seen().is_empty(), "{:?}", m.seen());
}

#[test]
fn wrong_arguments_never_reach_the_daemon() {
    let m = mock();
    let s = |v: Value| {
        let mut v = v;
        v["sandbox"] = json!("work");
        v
    };
    let calls = [
        ("sandbox_get", json!({})),
        ("sandbox_get", json!({"sandbox": 5})),
        ("sandbox_get", json!({"sandbox": ".."})),
        ("sandbox_get", json!({"sandbox": "a/../../v1/tokens"})),
        ("sandbox_get", s(json!({"verbose": true}))),
        ("sandbox_exec", s(json!({"cmd": "id"}))),
        ("sandbox_exec", s(json!({"cmd": []}))),
        ("sandbox_exec", s(json!({"cmd": ["id"], "timeout_s": 0}))),
        ("sandbox_update", s(json!({}))),
        ("sandbox_create", json!({"base": "a", "from_warm": "b"})),
        ("sandbox_create", json!({"disk_gib": 1})),
        ("files_read", s(json!({}))),
        ("files_read", s(json!({"path": "a", "offset": -1}))),
        ("files_write", s(json!({"path": "a"}))),
        ("files_write", s(json!({"path": "a", "text": "x", "b64": "eA=="}))),
        ("files_write", s(json!({"path": "a", "b64": "?"}))),
        ("process_get", s(json!({"proc_id": ".."}))),
        ("process_stdin", s(json!({"proc_id": PROC}))),
        ("process_signal", s(json!({"proc_id": PROC, "signal": 65}))),
        ("endpoint_open", s(json!({"port": 65536}))),
        ("endpoint_open", s(json!({"port": "80"}))),
    ];
    for ((t, a), r) in calls.iter().zip(m.calls(&[], &calls)) {
        assert_eq!(r.expect_err(&format!("{t} {a}")).0, -32602, "{t} {a}");
    }
    let odd = m.session(
        &[],
        &[request(
            json!(1),
            "tools/call",
            json!({"name": "health", "arguments": [1]}),
        )],
    );
    assert_eq!(odd[0]["error"]["code"], -32602);
    assert!(m.seen().is_empty(), "{:?}", m.seen());
}

#[test]
fn requests_carry_what_was_given() {
    let m = mock();
    let r = m.calls(
        &[],
        &[
            (
                "sandbox_exec",
                json!({"sandbox": "work", "cmd": ["sh", "-c", "id"]}),
            ),
            (
                "sandbox_create",
                json!({"from_warm": "deps", "ttl_s": 60, "wait": true}),
            ),
            (
                "files_write",
                json!({"sandbox": "work", "path": "a b/ü", "b64": "/w==", "append": true}),
            ),
            (
                "sandbox_list",
                json!({"labels": {"k": "v&w=x"}, "persistent": false}),
            ),
            ("endpoint_revoke", json!({"sandbox": "work", "port": 80})),
        ],
    );
    assert!(r.iter().all(|x| !x.as_ref().unwrap().1));
    assert_eq!(
        m.seen(),
        [
            "POST /v1/sandboxes/work/exec",
            "POST /v1/sandboxes",
            "GET /v1/sandboxes/sbx_00000000000000c1",
            "PUT /v1/sandboxes/work/files/content?path=a%20b%2F%C3%BC&append=true",
            "GET /v1/sandboxes?persistent=false&label=k%3Dv%26w%3Dx",
            "DELETE /v1/sandboxes/work/endpoints/80",
        ]
    );
    let b = m.bodies();
    assert_eq!(
        b[0],
        json!({"cmd": ["sh", "-c", "id"], "env": {}, "timeout_s": 300})
    );
    assert_eq!(b[1], json!({"image": "deps", "warm_only": true, "ttl_s": 60}));
    assert_eq!(m.log.lock().unwrap()[3].1, b"\xff");
}

// ---------------------------------------------------------------------------------------------------------------
// Output and secrets.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn exec_output_is_capped_and_says_so() {
    let m = mock();
    let run = |flags: &[&str], cmd: &str| {
        let (v, failed) = m
            .call(flags, "sandbox_exec", json!({"sandbox": "work", "cmd": [cmd]}))
            .unwrap();
        assert!(!failed, "{v}");
        v
    };
    let cap = ["--max-output-bytes", "1024"];
    let v = run(&[], "big");
    assert_eq!(
        (v["stdout"].as_str().unwrap().len(), &v["stdout_truncated"]),
        (6000, &json!(false))
    );
    // The exit code and the short stderr survive a stdout that is far too long.
    let v = run(&cap, "big");
    assert_eq!(
        (&v["exit_code"], &v["stderr"]),
        (&json!(2), &json!("why it failed"))
    );
    assert_eq!(
        (v["stdout"].as_str().unwrap().len(), &v["stdout_truncated"]),
        (1024 - 13, &json!(true))
    );
    assert_eq!(v["stderr_truncated"], false);
    let v = run(&cap, "both");
    assert_eq!(
        (
            v["stdout"].as_str().unwrap().len(),
            v["stderr"].as_str().unwrap().len()
        ),
        (512, 512)
    );
    assert_eq!(
        (&v["stdout_truncated"], &v["stderr_truncated"]),
        (&json!(true), &json!(true))
    );
    let v = run(&["--max-output-bytes", "1025"], "accents");
    assert_eq!(v["stdout"], "é".repeat(512));
    let v = run(&[], "binary");
    assert_eq!((&v["stdout_b64"], v.get("stdout")), (&json!("/wA="), None));
    // What a lost command said comes with the error.
    let (v, failed) = m
        .call(&[], "sandbox_exec", json!({"sandbox": "work", "cmd": ["lost"]}))
        .unwrap();
    assert!(failed);
    assert_eq!(
        (&v["error"]["code"], &v["error"]["stderr"]),
        (&json!("agent_lost"), &json!("last words"))
    );
}

#[test]
fn a_long_file_is_read_in_pieces() {
    let m = mock();
    let flags = ["--max-output-bytes", "4097"];
    let (mut at, mut text, mut pieces) = (0, String::new(), 0);
    loop {
        let args = json!({"sandbox": "work", "path": "f", "offset": at, "limit": 1000000});
        let (v, _) = m.call(&flags, "files_read", args).unwrap();
        text += v["text"].as_str().unwrap();
        assert_eq!((&v["size"], &v["offset"]), (&json!(10000), &json!(at)));
        pieces += 1;
        if v["truncated"] == false {
            break;
        }
        at = v["next_offset"].as_i64().unwrap();
    }
    assert_eq!((text, pieces), ("é".repeat(5000), 3));
    assert!(m.seen().iter().all(|r| r.contains("limit=4097")));
}

#[test]
fn process_output_goes_on_where_it_was_cut() {
    let m = mock();
    let (mut at, mut text, mut pieces) = (0, String::new(), 0);
    loop {
        let args = json!({"sandbox": "work", "proc_id": PROC, "cursor": at});
        let (v, _) = m
            .call(&["--max-output-bytes", "1025"], "process_output", args)
            .unwrap();
        assert_eq!(v["state"], "running");
        for c in v["chunks"].as_array().unwrap() {
            assert_eq!(c["stream"], "stdout");
            text += c["text"].as_str().unwrap();
        }
        at = v["next_cursor"].as_i64().unwrap();
        pieces += 1;
        if v["truncated"] == false {
            break;
        }
    }
    assert_eq!((text, at, pieces), ("é".repeat(1000), 2000, 2));
}

#[test]
fn the_token_never_comes_out() {
    let m = mock();
    let call =
        |name: &str, args: Value| request(json!(1), "tools/call", json!({"name": name, "arguments": args}));
    let input: String = [
        call("sandbox_get", json!({"sandbox": "leaky"})),
        call("sandbox_exec", json!({"sandbox": "work", "cmd": ["token"]})),
        call(TOKEN, json!({})),
        call("health", json!({TOKEN: 1})),
        request(json!(2), TOKEN, json!({})),
    ]
    .iter()
    .map(|m| format!("{m}\n"))
    .collect();
    let out = m.raw(&[], input.as_bytes());
    let all = [&out.stdout[..], &out.stderr[..]].concat();
    let all = String::from_utf8(all).unwrap();
    // As it is, and as JSON writes it, once and twice over.
    let once = json!(TOKEN).to_string();
    let twice = json!(once).to_string();
    for form in [TOKEN, once.trim_matches('"'), twice.trim_matches(['"', '\\'])] {
        assert!(!all.contains(form), "{form}: {all}");
    }
    assert!(!all.contains("test"), "{all}");
    assert_eq!(lines(&out).len(), 5);
    assert_eq!(all.matches("<redacted>").count(), 5, "{all}");
}

#[test]
fn a_daemon_that_is_not_there_is_a_failed_tool() {
    let m = Mock {
        url: "http://127.0.0.1:1".into(),
        log: Log::default(),
    };
    let (v, failed) = m.call(&[], "health", json!({})).unwrap();
    assert!(failed);
    assert_eq!(v["error"]["code"], "daemon_unreachable");
}
