//! Files over the API, against the real guest agent; and what file watches and process output streams have in common:
//! they end when their caller may no longer have them.

use crate::files::{MAX_READS, MAX_UPLOADS, SANDBOX_READS, SANDBOX_UPLOADS};
use crate::guest::{guest_err, Slots};
use crate::tests::*;
use crate::tests_openapi::{check_event, check_response, doc};
use crate::tests_tokens::{code, mint, sandbox, with};
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use sbx_proto::asyncio::{read_msg, write_msg};
use sbx_proto::{FsReadHead, FsWatchReady, Message, ProcAttachHead, ProcState, CHUNK};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UnixStream;
use tower::ServiceExt;

const MIB: usize = 1 << 20;

/// A Server-Sent Events response, read event by event.
pub(crate) struct Sse {
    body: Body,
    buf: String,
}

impl Sse {
    pub(crate) async fn open(e: &Env, token: &str, uri: &str) -> Result<Sse, (StatusCode, Value)> {
        let req = Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let r = e.app.clone().oneshot(req).await.unwrap();
        let s = r.status();
        if s != StatusCode::OK {
            let b = r.into_body().collect().await.unwrap().to_bytes();
            return Err((s, serde_json::from_slice(&b).unwrap_or(Value::Null)));
        }
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/event-stream");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        Ok(Sse {
            body: r.into_body(),
            buf: String::new(),
        })
    }

    /// The next event, its name checked against its `type`; `None` at the end of the stream.
    pub(crate) async fn next(&mut self) -> Option<Value> {
        loop {
            if let Some((ev, rest)) = self.buf.split_once("\n\n") {
                let (ev, rest) = (ev.to_string(), rest.to_string());
                self.buf = rest;
                if ev.starts_with(':') {
                    continue;
                }
                let (name, data) = ev.split_once('\n').unwrap();
                let v: Value = serde_json::from_str(data.strip_prefix("data: ").unwrap()).unwrap();
                assert_eq!(name.strip_prefix("event: "), v["type"].as_str());
                return Some(v);
            }
            let f = tokio::time::timeout(Duration::from_secs(20), self.body.frame())
                .await
                .expect("the stream went silent");
            match f {
                Some(f) => self
                    .buf
                    .push_str(std::str::from_utf8(&f.unwrap().into_data().unwrap()).unwrap()),
                None => {
                    assert_eq!(self.buf, "");
                    return None;
                }
            }
        }
    }

    /// Reads up to and including the first event `done` accepts.
    pub(crate) async fn until(&mut self, done: impl Fn(&Value) -> bool) -> Vec<Value> {
        let mut all = vec![];
        loop {
            let v = self.next().await.unwrap_or_else(|| panic!("ended after {all:?}"));
            all.push(v);
            if done(all.last().unwrap()) {
                return all;
            }
        }
    }
}

/// One request with a raw body.
async fn raw(e: &Env, token: &str, method: &str, uri: &str, body: Body) -> (StatusCode, HeaderMap, Bytes) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(body)
        .unwrap();
    let r = e.app.clone().oneshot(req).await.unwrap();
    let (s, h) = (r.status(), r.headers().clone());
    (s, h, r.into_body().collect().await.unwrap().to_bytes())
}

fn json_of(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or_else(|_| panic!("not JSON: {:?}", String::from_utf8_lossy(b)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_over_the_api() {
    let (e, d) = (env(), doc());
    let id = sandbox(&e, "box", json!({})).await;
    let route = |tail: &str| format!("/v1/sandboxes/{{id}}{tail}");
    let at = |tail: &str| format!("/v1/sandboxes/box{tail}");

    // Any bytes, there and back, by a name that needs encoding.
    let body: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    let put = at("/files/content?path=a%20b/%C3%A9.bin&parents=true&mode=0640");
    let (s, _, b) = raw(&e, TOKEN, "PUT", &put, Body::from(body.clone())).await;
    let v = json_of(&b);
    assert_eq!(s, StatusCode::OK, "{v}");
    check_response(&d, "PUT", &route("/files/content"), s, &v, &[]);
    assert_eq!(
        (v["path"].as_str(), v["size"].as_u64(), v["mode"].as_u64()),
        (Some("a b/é.bin"), Some(200_000), Some(0o640))
    );
    let get = at("/files/content?path=/a%20b/../x");
    assert_eq!(
        raw(&e, TOKEN, "GET", &get, Body::empty()).await.0,
        StatusCode::BAD_REQUEST
    );
    let get = at("/files/content?path=a%20b/%C3%A9.bin");
    let (s, h, b) = raw(&e, TOKEN, "GET", &get, Body::empty()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b == body);
    assert_eq!(h[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(h[header::CONTENT_LENGTH], "200000");
    assert_eq!(h["x-file-size"], "200000");
    assert_eq!(h["x-file-offset"], "0");
    assert_eq!(h["x-file-truncated"], "false");
    assert_eq!(h["x-file-mtime-ms"].to_str().unwrap(), v["mtime_ms"].to_string());
    let part = format!("{get}&offset=5&limit=3");
    let (_, h, b) = raw(&e, TOKEN, "GET", &part, Body::empty()).await;
    assert_eq!(&*b, &[5u8, 6, 7]);
    assert_eq!(h["x-file-truncated"], "true");

    let (s, v) = call(
        &e.app,
        "POST",
        &at("/files/mkdir"),
        Some(json!({"path": "d/e", "parents": true, "mode": "700"})),
    )
    .await;
    assert_eq!((s, v["mode"].as_u64()), (StatusCode::CREATED, Some(0o700)), "{v}");
    check_response(&d, "POST", &route("/files/mkdir"), s, &v, &[]);
    std::os::unix::fs::symlink("../src/main.rs", e.backend.workspace.join("d/link")).unwrap();
    let (s, v) = call(&e.app, "GET", &at("/files/stat?path=d/link"), None).await;
    assert_eq!(
        (s, v["kind"].as_str(), v["link_target"].as_str()),
        (StatusCode::OK, Some("symlink"), Some("../src/main.rs"))
    );
    check_response(&d, "GET", &route("/files/stat"), s, &v, &[]);
    let (_, v) = call(
        &e.app,
        "GET",
        &at("/files/stat?path=d/link&follow_symlinks=true"),
        None,
    )
    .await;
    assert_eq!(
        (v["kind"].as_str(), v["path"].as_str()),
        (Some("file"), Some("src/main.rs"))
    );

    let (s, v) = call(&e.app, "GET", &at("/files/list"), None).await;
    check_response(&d, "GET", &route("/files/list"), s, &v, &[]);
    let paths = |v: &Value| -> Vec<String> {
        let all = v["entries"].as_array().unwrap().iter();
        all.map(|x| x["path"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(paths(&v), ["a b", "d", "src"]);
    let (_, v) = call(
        &e.app,
        "GET",
        &at("/files/list?recursive=true&limit=2&cursor=a%20b"),
        None,
    )
    .await;
    assert_eq!(
        (paths(&v), v["next_cursor"].as_str()),
        (vec!["a b/é.bin".into(), "d".into()], Some("d"))
    );

    let mv = json!({"from": "src/main.rs", "to": "d/e/main.rs"});
    let (s, v) = call(&e.app, "POST", &at("/files/move"), Some(mv)).await;
    assert_eq!(
        (s, v["path"].as_str()),
        (StatusCode::OK, Some("d/e/main.rs")),
        "{v}"
    );
    check_response(&d, "POST", &route("/files/move"), s, &v, &[]);
    let (s, v) = call(&e.app, "DELETE", &at("/files?path=d&recursive=true"), None).await;
    assert_eq!((s, &v), (StatusCode::OK, &json!({"path": "d", "removed": true})));
    check_response(&d, "DELETE", &route("/files"), s, &v, &[]);

    // The guest's refusals, each with its status and code; all of them documented.
    let mk = |p: &str| Some(json!({"path": p}));
    for (m, tail, body, status, want) in [
        ("GET", "/files/stat?path=nope", None, 404, "file_not_found"),
        ("GET", "/files/content?path=src", None, 409, "is_a_directory"),
        (
            "GET",
            "/files/list?path=a%20b/%C3%A9.bin",
            None,
            409,
            "not_a_directory",
        ),
        ("POST", "/files/mkdir", mk("src"), 409, "already_exists"),
        ("DELETE", "/files?path=a%20b", None, 409, "not_empty"),
        ("DELETE", "/files?path=.&recursive=true", None, 400, "bad_request"),
        ("GET", "/files/stat?path=../x", None, 400, "bad_request"),
        ("GET", "/files/stat", None, 400, "bad_request"),
        ("GET", "/files/list?limit=many", None, 400, "bad_request"),
        ("PUT", "/files/content?path=x&mode=rw", None, 400, "bad_request"),
        (
            "PUT",
            "/files/content?path=x&mode=77777",
            None,
            400,
            "bad_request",
        ),
        (
            "PUT",
            "/files/content?path=x&append=true&exclusive=true",
            None,
            400,
            "bad_request",
        ),
        (
            "POST",
            "/files/mkdir",
            Some(json!({"path": "x", "mode": 755})),
            400,
            "bad_request",
        ),
        ("POST", "/files/move", mk("x"), 400, "bad_request"),
        ("GET", "/files/watch?path=nope", None, 404, "file_not_found"),
    ] {
        let (s, v) = call(&e.app, m, &at(tail), body).await;
        assert_eq!((s.as_u16(), code(&v)), (status, want), "{m} {tail}: {v}");
        check_response(&d, m, &route(tail.split('?').next().unwrap()), s, &v, &[]);
    }
    // Below the pool's floor nothing is written.
    let disk = |pct_100| e.probe.disk.store(pct_100, std::sync::atomic::Ordering::SeqCst);
    disk(100);
    let (s, _, b) = raw(&e, TOKEN, "PUT", &at("/files/content?path=x"), Body::from("x")).await;
    assert_eq!(
        (s, code(&json_of(&b))),
        (StatusCode::INSUFFICIENT_STORAGE, "insufficient_storage")
    );
    disk(5000);
    // Not running: a conflict, on every route alike.
    assert_eq!(call(&e.app, "POST", &at("/stop"), None).await.0, StatusCode::OK);
    let (s, v) = call(&e.app, "GET", &format!("/v1/sandboxes/{id}/files/list"), None).await;
    assert_eq!((s, code(&v)), (StatusCode::CONFLICT, "conflict"));
}

/// 16 MiB for either kind of token, and not one byte more: in the API's own JSON, with nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_may_be_16_mib_for_any_token() {
    let (e, d) = (env(), doc());
    sandbox(&e, "box", json!({})).await;
    let (_, scoped) = mint(&e, &["files", "exec"], json!({})).await;
    let uri = "/v1/sandboxes/box/files/content?path=big";
    let file = e.backend.workspace.join("big");
    for token in [TOKEN, &scoped] {
        let body = noise(16 * MIB, 7);
        let (s, _, b) = raw(&e, token, "PUT", uri, Body::from(body.clone())).await;
        assert_eq!(s, StatusCode::OK, "{}", json_of(&b));
        assert!(std::fs::read(&file).unwrap() == body);
        let (s, _, b) = raw(&e, token, "GET", uri, Body::empty()).await;
        assert!(s == StatusCode::OK && b == body);
        std::fs::remove_file(&file).unwrap();
        // With its length known at once, and without.
        let over = || vec![0u8; 16 * MIB + 1];
        let came = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(over()))]);
        for body in [Body::from(over()), Body::from_stream(came)] {
            let (s, _, b) = raw(&e, token, "PUT", uri, body).await;
            let v = json_of(&b);
            assert_eq!(
                (s, code(&v)),
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
                "{v}"
            );
        }
        assert!(!file.exists());
        // Every other body stays at 2 MiB, and is refused in the same words.
        for route in [
            "files/mkdir",
            "files/move",
            "processes",
            "processes/proc_0/signal",
        ] {
            let body = Body::from(vec![b' '; 2 * MIB + 1]);
            let (s, _, b) = raw(&e, token, "POST", &format!("/v1/sandboxes/box/{route}"), body).await;
            let v = json_of(&b);
            assert_eq!(
                (s, code(&v)),
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
                "{route}"
            );
            let route = format!("/v1/sandboxes/{{id}}/{}", route.replace("proc_0", "{proc_id}"));
            check_response(&d, "POST", &route, s, &v, &[]);
        }
    }
    assert_eq!(e.mgr.uploads.free(), MAX_UPLOADS);
}

/// On a paused clock: a scoped token's content that never comes, and a write that never gets its turn.
#[tokio::test]
async fn a_stalled_upload_ends_and_gives_its_place_back() {
    let e = env();
    sandbox(&e, "box", json!({})).await;
    let (_, scoped) = mint(&e, &["files"], json!({})).await;
    tokio::time::pause();
    let uri = "/v1/sandboxes/box/files/content?path=never";
    let never = || {
        let first = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"x"))]);
        Body::from_stream(futures_util::StreamExt::chain(
            first,
            futures_util::stream::pending(),
        ))
    };
    for token in [&*scoped, TOKEN] {
        let (s, _, b) = raw(&e, token, "PUT", uri, never()).await;
        assert_eq!(
            (s, code(&json_of(&b))),
            (StatusCode::REQUEST_TIMEOUT, "request_timeout")
        );
        assert_eq!(e.mgr.uploads.free(), MAX_UPLOADS);
    }
    let all = every_upload(&e).await;
    for token in [&*scoped, TOKEN] {
        let (s, _, b) = raw(&e, token, "PUT", uri, Body::from("x")).await;
        assert_eq!(
            (s, code(&json_of(&b))),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests")
        );
    }
    drop(all);
    assert!(!e.backend.workspace.join("never").exists());
}

/// All the writes the host has room for, of sandboxes other than those of the test.
async fn every_upload(e: &Env) -> Vec<crate::guest::Turn> {
    let mut all = vec![];
    for i in 0..MAX_UPLOADS {
        let turn = e.mgr.uploads.take(&format!("busy{}", i / SANDBOX_UPLOADS)).await;
        all.push(turn.expect("a turn"));
    }
    all
}

/// The sandboxes made from now on have a guest that does `f` with a connection and its first message.
fn scripted<F: Future<Output = ()> + Send + 'static>(
    e: &Env,
    f: impl Fn(Message, UnixStream) -> F + Send + Sync + 'static,
) {
    *e.backend.script.lock().unwrap() = Some(Arc::new(move |m, s| Box::pin(f(m, s))));
}

/// The response to a `GET`, its body not read.
async fn get(e: &Env, token: &str, uri: &str) -> axum::response::Response {
    let req = Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    e.app.clone().oneshot(req).await.unwrap()
}

/// What is wrong with a write before its body is read is said at once, even when no write gets its turn.
#[tokio::test]
async fn a_write_that_is_refused_anyway_waits_for_nothing() {
    let e = env();
    sandbox(&e, "box", json!({})).await;
    sandbox(&e, "off", json!({})).await;
    assert_eq!(
        call(&e.app, "POST", "/v1/sandboxes/off/stop", None).await.0,
        StatusCode::OK
    );
    let (_, scoped) = mint(&e, &["files"], json!({})).await;
    let _all = every_upload(&e).await;
    tokio::time::pause();
    let t = tokio::time::Instant::now();
    for token in [&*scoped, TOKEN] {
        for (uri, size, want) in [
            ("box/files/content?path=x&mode=rw", 1, (400, "bad_request")),
            ("box/files/content?mode=644", 1, (400, "bad_request")),
            (
                "box/files/content?path=x",
                16 * MIB + 1,
                (413, "payload_too_large"),
            ),
            ("off/files/content?path=x", 1, (409, "conflict")),
        ] {
            let body = Body::from(vec![0u8; size]);
            let (s, _, b) = raw(&e, token, "PUT", &format!("/v1/sandboxes/{uri}"), body).await;
            assert_eq!((s.as_u16(), code(&json_of(&b))), want, "{uri}");
        }
    }
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

/// A sandbox whose guest takes a write as slowly as each step allows, and a token that sends it one after the other:
/// it has its few places, each for a bounded time, and the others' writes go on.
#[tokio::test]
async fn one_sandbox_does_not_hold_up_the_writes_of_another() {
    let e = env();
    scripted(&e, |m, mut s| async move {
        assert!(matches!(m, Message::FsWriteStart(_)), "{m:?}");
        let _ = write_msg(&mut s, &Message::FsWriteReady).await;
        // All that has come, every 29 seconds: the host's next step is never quite too late.
        let mut buf = vec![0; MIB];
        while s.readable().await.is_ok() {
            loop {
                match s.try_read(&mut buf) {
                    Ok(0) => return,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            tokio::time::sleep(Duration::from_secs(29)).await;
        }
    });
    let id = sandbox(&e, "slow", json!({})).await;
    *e.backend.script.lock().unwrap() = None;
    sandbox(&e, "other", json!({})).await;
    let (_, tok) = mint(&e, &["files"], json!({"sandbox_id": id})).await;
    let big = Bytes::from(vec![0u8; 16 * MIB]);
    tokio::time::pause();
    let t = tokio::time::Instant::now();
    let slow = (0..40).map(|_| {
        let uri = "/v1/sandboxes/slow/files/content?path=x";
        raw(&e, &tok, "PUT", uri, Body::from(big.clone()))
    });
    let others = async {
        for i in 0..50 {
            let t = tokio::time::Instant::now();
            let uri = format!("/v1/sandboxes/other/files/content?path=f{i}");
            let (s, _, b) = raw(&e, TOKEN, "PUT", &uri, Body::from("x")).await;
            assert_eq!(s, StatusCode::OK, "{}", json_of(&b));
            assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let (slow, ()) = tokio::join!(futures_util::future::join_all(slow), others);
    let mut seen = std::collections::BTreeMap::new();
    for (s, _, b) in slow {
        if s == StatusCode::GATEWAY_TIMEOUT {
            let v = json_of(&b);
            let why = v["error"]["message"].as_str().unwrap();
            assert!(
                why.contains("did not take the file"),
                "not for the whole of it: {why}"
            );
        }
        *seen
            .entry((s.as_u16(), code(&json_of(&b)).to_string()))
            .or_insert(0) += 1;
    }
    let want = [
        ((429, "too_many_requests".to_string()), 40 - SANDBOX_UPLOADS),
        ((504, "agent_timeout".to_string()), SANDBOX_UPLOADS),
    ];
    assert_eq!(seen, want.into());
    assert!(t.elapsed() < Duration::from_secs(65), "{:?}", t.elapsed());
    assert_eq!(e.mgr.uploads.free(), MAX_UPLOADS);
}

/// A guest with a file of 16 MiB, for any path, `after` a while.
async fn big_file(after: Duration, mut s: UnixStream) {
    tokio::time::sleep(after).await;
    let size = 16 * MIB as u64;
    let head = Message::FsReadHead(FsReadHead {
        path: "big".into(),
        size,
        offset: 0,
        length: size,
        truncated: false,
        mtime_ms: 0,
    });
    let _ = write_msg(&mut s, &head).await;
    while write_msg(&mut s, &Message::FsChunk(vec![0; CHUNK])).await.is_ok() {}
}

/// Reads whose client does not read: few at once, so that the agent has connections left, and gone soon after their
/// token is.
#[tokio::test]
async fn unread_files_are_few_and_end_with_their_token() {
    let e = env();
    scripted(&e, |_, s| big_file(Duration::ZERO, s));
    sandbox(&e, "slow", json!({})).await;
    *e.backend.script.lock().unwrap() = None;
    sandbox(&e, "other", json!({})).await;
    let (tid, tok) = mint(&e, &["files"], json!({})).await;
    tokio::time::pause();
    let uri = "/v1/sandboxes/slow/files/content?path=big";
    let mut open = vec![];
    for _ in 0..SANDBOX_READS {
        let r = get(&e, &tok, uri).await;
        assert_eq!(r.status(), StatusCode::OK);
        open.push(r.into_body());
    }
    let (s, _, b) = raw(&e, TOKEN, "GET", uri, Body::empty()).await;
    let v = json_of(&b);
    assert_eq!(
        (s, code(&v)),
        (StatusCode::TOO_MANY_REQUESTS, "too_many_requests")
    );
    check_response(&doc(), "GET", "/v1/sandboxes/{id}/files/content", s, &v, &[]);
    let there = "/v1/sandboxes/other/files/content?path=src/main.rs";
    assert_eq!(
        raw(&e, TOKEN, "GET", there, Body::empty()).await.0,
        StatusCode::OK
    );
    assert_eq!(e.mgr.reads.free(), MAX_READS - SANDBOX_READS);
    call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(e.mgr.reads.free(), MAX_READS);
    assert_eq!(get(&e, TOKEN, uri).await.status(), StatusCode::OK);
    for body in open {
        assert!(body.collect().await.is_err(), "a cut response looks whole");
    }
}

/// A client that takes just enough for each step does not keep a read for ever, whoever it is.
#[tokio::test]
async fn a_read_ends_after_its_deadline() {
    let e = env();
    scripted(&e, |_, s| big_file(Duration::ZERO, s));
    sandbox(&e, "slow", json!({})).await;
    tokio::time::pause();
    let r = get(&e, TOKEN, "/v1/sandboxes/slow/files/content?path=big").await;
    let mut body = r.into_body();
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(body.frame().await.unwrap().is_ok());
    }
    tokio::time::sleep(Duration::from_secs(95)).await;
    assert_eq!(e.mgr.reads.free(), MAX_READS - 1);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(e.mgr.reads.free(), MAX_READS);
    assert!(body.collect().await.is_err());
}

/// The guest may take its time for the first answer. If the token was revoked meanwhile, nothing of it is passed on.
#[tokio::test]
async fn a_late_answer_is_not_for_a_revoked_token() {
    let e = env();
    scripted(&e, |m, mut s| async move {
        let late = Duration::from_secs(10);
        let answer = match m {
            Message::FsRead(_) => return big_file(late, s).await,
            Message::FsWatchStart(_) => Message::FsWatchReady(FsWatchReady {
                watch_id: 1,
                root: ".".into(),
                watched_dirs: 1,
                overflow: false,
            }),
            Message::ProcAttach(r) => Message::ProcAttachHead(ProcAttachHead {
                proc_id: r.proc_id,
                state: ProcState::Running,
                requested_cursor: 0,
                start_cursor: 0,
                head_cursor: 0,
                truncated: false,
                dropped_bytes: 0,
                exit_code: None,
            }),
            m => panic!("{m:?}"),
        };
        tokio::time::sleep(late).await;
        let _ = write_msg(&mut s, &answer).await;
        let _ = read_msg(&mut s).await;
    });
    sandbox(&e, "box", json!({})).await;
    tokio::time::pause();
    for tail in ["files/watch", "files/content?path=x", "processes/proc_0/output"] {
        let uri = format!("/v1/sandboxes/box/{tail}");
        let (tid, tok) = mint(&e, &["files", "exec"], json!({})).await;
        let revoke = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await
        };
        let (r, (s, _)) = tokio::join!(get(&e, &tok, &uri), revoke);
        assert_eq!(s, StatusCode::OK);
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{tail}");
        // Whoever still may gets it.
        assert_eq!(get(&e, TOKEN, &uri).await.status(), StatusCode::OK, "{tail}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_streams_changes_until_its_directory_goes() {
    let (e, d) = (env(), doc());
    sandbox(&e, "box", json!({})).await;
    let route = "/v1/sandboxes/{id}/files/watch";
    let mut w = Sse::open(&e, TOKEN, "/v1/sandboxes/box/files/watch?path=src&recursive=true")
        .await
        .unwrap_or_else(|x| panic!("{x:?}"));
    let ready = w.next().await.unwrap();
    assert_eq!(
        (ready["type"].as_str(), ready["root"].as_str()),
        (Some("ready"), Some("src"))
    );
    let src = e.backend.workspace.join("src");
    std::fs::create_dir(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/f"), "x").unwrap();
    let mut all = vec![ready];
    all.extend(w.until(|v| v["path"] == "src/sub/f").await);
    std::fs::remove_dir_all(&src).unwrap();
    all.extend(w.until(|v| v["type"] == "root_removed").await);
    assert!(w.next().await.is_none());
    for v in &all {
        check_event(&d, route, v);
    }
    let seqs: Vec<u64> = all[1..].iter().map(|v| v["seq"].as_u64().unwrap()).collect();
    assert!(seqs.iter().copied().eq(1..=seqs.len() as u64), "{seqs:?}");
}

/// Both live streams of sandbox `box`, open for `token`, past their first event. The process says nothing.
async fn live_streams(e: &Env, token: &str) -> Vec<Sse> {
    let start = json!({"cmd": ["sleep", "600"]});
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes/box/processes", Some(start)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let output = format!("processes/{}/output", v["id"].as_str().unwrap());
    let mut open = vec![];
    for tail in ["files/watch", &output] {
        let mut s = Sse::open(e, token, &format!("/v1/sandboxes/box/{tail}"))
            .await
            .unwrap_or_else(|x| panic!("{x:?}"));
        s.next().await.unwrap();
        open.push(s);
    }
    open
}

/// Connections the guest agent serves for files and processes: watches and attaches end with them.
async fn no_streams_in_the_guest(e: &Env) {
    let t = Instant::now();
    let fds = |what: &str| {
        let all = std::fs::read_dir("/proc/self/fd").unwrap().flatten();
        all.filter_map(|f| std::fs::read_link(f.path()).ok())
            .filter(|l| l.starts_with(what))
            .count()
    };
    // The watch holds its directory open.
    let ws = e.backend.workspace.to_str().unwrap().to_string();
    while fds(&ws) > 0 {
        assert!(t.elapsed() < Duration::from_secs(10), "the guest still watches");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A live stream ends with an `error` event, promptly, once its token is revoked or expires, the sandbox is relabelled
/// out of its reach, or (whoever asked) the sandbox is gone; and the guest stops working for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_streams_end_with_the_right_to_them() {
    let e = env_with(|c| c.live_recheck = Duration::from_millis(50));
    let d = doc();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let bound = json!({"label_selector": {"env": "ci"}});
    for how in ["revoke", "expire", "relabel", "destroy"] {
        let (tid, tok) = mint(&e, &["files", "exec"], bound.clone()).await;
        let mut open = live_streams(&e, &tok).await;
        let mut roots = live_streams(&e, TOKEN).await;
        // Good for many checks.
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::fs::write(e.backend.workspace.join(how), "x").unwrap();
        assert_eq!(open[0].next().await.unwrap()["path"], how);
        let (s, _) = match how {
            "revoke" => call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await,
            "expire" => {
                e.mgr.db().raw(&format!(
                    "UPDATE api_tokens SET expires_at = {} WHERE id = '{tid}'",
                    crate::db::now()
                ));
                (StatusCode::OK, Value::Null)
            }
            "relabel" => {
                let out = json!({"labels": {"env": "prod"}});
                call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), Some(out)).await
            }
            _ => call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await,
        };
        assert_eq!(s, StatusCode::OK);
        let t = Instant::now();
        let want: &[&str] = match how {
            "revoke" | "expire" => &["unauthorized"],
            "relabel" => &["not_found"],
            // Whichever is noticed first: the sandbox's end, or its agent's.
            _ => &["not_found", "agent_lost"],
        };
        for (s, route) in open.iter_mut().zip(["files/watch", "processes/{proc_id}/output"]) {
            let last = s.until(|v| v["type"] == "error").await.pop().unwrap();
            assert!(want.contains(&last["code"].as_str().unwrap()), "{how}: {last}");
            check_event(&d, &format!("/v1/sandboxes/{{id}}/{route}"), &last);
            assert!(s.next().await.is_none(), "{how}: nothing after the error");
        }
        assert!(t.elapsed() < Duration::from_secs(2), "{how}: {:?}", t.elapsed());
        // Root's streams are not touched by any of it, but for the sandbox's end.
        if how == "destroy" {
            for s in &mut roots {
                s.until(|v| v["type"] == "error").await;
                assert!(s.next().await.is_none());
            }
        } else {
            std::fs::write(e.backend.workspace.join(format!("{how}-root")), "x").unwrap();
            roots[0].until(|v| v["path"] == format!("{how}-root")).await;
        }
        drop(roots);
        no_streams_in_the_guest(&e).await;
        if how == "relabel" {
            let back = json!({"labels": {"env": "ci"}});
            call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), Some(back)).await;
        }
    }
}

/// A client that does not read is cut off all the same: after the revocation it gets the few events already on their
/// way, not the flood behind them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_is_cut_off_too() {
    let e = env_with(|c| c.live_recheck = Duration::from_millis(50));
    sandbox(&e, "box", json!({})).await;
    let (tid, tok) = mint(&e, &["exec"], json!({})).await;
    let start =
        json!({"cmd": ["sh", "-c", "while :; do head -c 60000 /dev/zero; done"], "buffer_bytes": 4_194_304});
    let (_, v) = call(&e.app, "POST", "/v1/sandboxes/box/processes", Some(start)).await;
    let proc = format!("/v1/sandboxes/box/processes/{}", v["id"].as_str().unwrap());
    let mut s = Sse::open(&e, &tok, &format!("{proc}/output"))
        .await
        .unwrap_or_else(|x| panic!("{x:?}"));
    s.next().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rest = s.until(|v| v["type"] == "error").await;
    assert_eq!(rest.last().unwrap()["code"], "unauthorized");
    assert!(rest.len() <= 6, "{} events after the revocation", rest.len());
    assert!(s.next().await.is_none());
    let (s, _) = call(&e.app, "DELETE", &format!("{proc}?force=true"), None).await;
    assert_eq!(s, StatusCode::OK);
}

/// Connecting to the guest takes a while. A caller let in before it, whose token or reach is gone after it, gets the
/// answer of a new request, and the guest hears nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_is_checked_again_once_the_guest_is_reached() {
    let e = env();
    let id = sandbox(&e, "box", json!({"env": "ci"})).await;
    let s = crate::api::AppState {
        mgr: e.mgr.clone(),
        token: crate::auth::Token::from_secret(TOKEN).unwrap(),
    };
    let bound = json!({"label_selector": {"env": "ci"}});
    for (how, want) in [
        ("still good", None),
        ("revoke", Some("unauthorized")),
        ("relabel", Some("not_found")),
    ] {
        let (tid, tok) = mint(&e, &["files"], bound.clone()).await;
        let bearer = format!("Bearer {tok}");
        let who = crate::auth::authenticate(&s.token, &e.mgr, Some(&bearer)).unwrap();
        match how {
            "revoke" => drop(call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await),
            "relabel" => {
                let out = Some(json!({"labels": {"env": "prod"}}));
                call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), out).await;
            }
            _ => {}
        }
        let m = sbx_proto::Message::FsMkdir(sbx_proto::FsMkdirReq {
            path: how.into(),
            ..Default::default()
        });
        let r = crate::guest::ask(&s, who, &id, m, Duration::from_secs(10)).await;
        assert_eq!(r.err().map(|e| e.1), want, "{how}");
        assert_eq!(e.backend.workspace.join(how).exists(), want.is_none(), "{how}");
    }
}

/// A command and a sync have their own way to the guest. Theirs is slow to answer the connect, and meanwhile the token
/// is revoked, or the sandbox leaves its labels: neither is ever asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_command_or_sync_starts_for_a_caller_gone_during_the_connect() {
    for (tail, body) in [("exec", json!({"cmd": ["true"]})), ("sync", json!({}))] {
        for (how, want) in [
            ("still good", None),
            ("revoke", Some((401, "unauthorized"))),
            ("relabel", Some((404, "not_found"))),
        ] {
            let e = env();
            let id = sandbox(&e, "box", json!({"env": "ci"})).await;
            let bound = json!({"label_selector": {"env": "ci"}});
            let (tid, tok) = mint(&e, &["exec", "files"], bound).await;
            let uds = e.mgr.agent_uds(&id).unwrap();
            std::fs::remove_file(&uds).unwrap();
            let l = tokio::net::UnixListener::bind(&uds).unwrap();
            let guest = async {
                let (mut s, _) = l.accept().await.unwrap();
                let (r, _) = match how {
                    "revoke" => call(&e.app, "DELETE", &format!("/v1/tokens/{tid}"), None).await,
                    "relabel" => {
                        let out = Some(json!({"labels": {"env": "prod"}}));
                        call(&e.app, "PATCH", &format!("/v1/sandboxes/{id}"), out).await
                    }
                    _ => (StatusCode::OK, Value::Null),
                };
                assert_eq!(r, StatusCode::OK, "{how}");
                sbx_proto::asyncio::accept_handshake(&mut s).await.unwrap();
                let heard = read_msg(&mut s).await.ok();
                let end = match heard {
                    Some(Message::ExecStart(_)) => Message::ExecExit { code: 0 },
                    _ => Message::SyncDone { bytes: 0 },
                };
                let _ = write_msg(&mut s, &end).await;
                heard
            };
            let uri = format!("/v1/sandboxes/{id}/{tail}");
            let ask = with(&e, &tok, "POST", &uri, Some(body.clone()));
            let ((s, v), heard) =
                tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(ask, guest) })
                    .await
                    .unwrap_or_else(|_| panic!("{tail}, {how}: no answer"));
            match want {
                Some((status, c)) => {
                    assert_eq!((s.as_u16(), code(&v)), (status, c), "{tail}, {how}: {v}");
                    assert_eq!(heard, None, "{tail}, {how}: the guest was asked all the same");
                }
                None => {
                    assert_eq!(s, StatusCode::OK, "{tail}, {how}: {v}");
                    let asked = match tail {
                        "exec" => matches!(heard, Some(Message::ExecStart(_))),
                        _ => matches!(heard, Some(Message::SyncStart { .. })),
                    };
                    assert!(asked, "{tail}, {how}: {heard:?}");
                }
            }
        }
    }
}

/// Eight watches and sixteen outputs a sandbox; a client's hangup gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_are_capped_per_sandbox() {
    let e = env();
    sandbox(&e, "box", json!({})).await;
    let (_, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes/box/processes",
        Some(json!({"cmd": ["sleep", "600"]})),
    )
    .await;
    let output = format!("processes/{}/output", v["id"].as_str().unwrap());
    for (tail, n) in [("files/watch", 8), (&*output, 16)] {
        let uri = format!("/v1/sandboxes/box/{tail}");
        let mut open = vec![];
        for _ in 0..n {
            open.push(
                Sse::open(&e, TOKEN, &uri)
                    .await
                    .unwrap_or_else(|x| panic!("{x:?}")),
            );
        }
        let (s, v) = Sse::open(&e, TOKEN, &uri).await.err().expect("one too many");
        assert_eq!(
            (s, code(&v)),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            "{v}"
        );
        open.pop();
        let t = Instant::now();
        while Sse::open(&e, TOKEN, &uri).await.is_err() {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "{tail}: the place is not given back"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[test]
fn slots_count_per_sandbox_and_on_the_host() {
    let s = Slots::new(2, 3);
    let refused = |id: &str| s.take(id).err().map(|e| e.1);
    let a = s.take("a").ok();
    let _a2 = s.take("a").ok();
    assert_eq!(refused("a"), Some("too_many_requests"));
    let _b = s.take("b").ok();
    assert_eq!(refused("c"), Some("too_many_requests"), "the host's");
    drop(a);
    assert_eq!((s.count(), refused("c")), (2, None));
}

/// All 15 routes against an agent from before them, and against one that never answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_and_silent_agents_have_their_own_answers() {
    let requests = [
        ("GET", "files/stat?path=x", None),
        ("GET", "files/list", None),
        ("GET", "files/content?path=x", None),
        ("PUT", "files/content?path=x", None),
        ("POST", "files/mkdir", Some(json!({"path": "x"}))),
        ("POST", "files/move", Some(json!({"from": "x", "to": "y"}))),
        ("DELETE", "files?path=x", None),
        ("GET", "files/watch", None),
        ("POST", "processes", Some(json!({"cmd": ["true"]}))),
        ("GET", "processes", None),
        ("GET", "processes/proc_0", None),
        ("GET", "processes/proc_0/output", None),
        ("POST", "processes/proc_0/stdin", Some(json!({"text": "x"}))),
        ("POST", "processes/proc_0/signal", Some(json!({"signal": 9}))),
        ("DELETE", "processes/proc_0", None),
    ];
    for (old, status, want) in [(true, 501, "unsupported"), (false, 504, "agent_timeout")] {
        let e = env_with(|c| c.sync_idle_timeout_s = 1);
        *e.backend.legacy_agent.lock().unwrap() = old;
        *e.backend.hostile.lock().unwrap() = !old;
        sandbox(&e, "box", json!({})).await;
        let answers = requests.iter().map(|(m, tail, body)| {
            let (e, uri) = (&e, format!("/v1/sandboxes/box/{tail}"));
            async move { (uri.clone(), with(e, TOKEN, m, &uri, body.clone()).await) }
        });
        for (uri, (s, v)) in futures_util::future::join_all(answers).await {
            assert_eq!((s.as_u16(), code(&v)), (status, want), "{uri}: {v}");
        }
    }
}

/// What the guest says is passed on as one bounded line for the refusals the API knows, and not at all for others.
#[test]
fn a_guests_words_are_untrusted() {
    let long = "a\nb\u{1b}[31m".repeat(500);
    let e = guest_err("file_not_found", &long);
    assert_eq!((e.0, e.1), (StatusCode::NOT_FOUND, "file_not_found"));
    assert!(e.2.len() <= 512 && !e.2.chars().any(char::is_control));
    for (c, kind) in [("weird_code", "agent:weird_code"), ("not\na code", "agent:other")] {
        let e = guest_err(c, "SECRET");
        assert_eq!((e.0, e.1), (StatusCode::BAD_GATEWAY, "agent_unavailable"));
        assert_eq!(e.2, format!("the guest agent failed (kind={kind})"));
    }
}

/// A small read is a few system calls on a local socket. The best of some rounds: other tests run meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_4_kib_read_takes_milliseconds() {
    let e = env();
    sandbox(&e, "box", json!({})).await;
    std::fs::write(e.backend.workspace.join("small"), noise(4096, 3)).unwrap();
    let mut best = Duration::MAX;
    for _ in 0..10 {
        let mut took = vec![];
        for _ in 0..40 {
            let t = Instant::now();
            let uri = "/v1/sandboxes/box/files/content?path=small";
            let (s, _, b) = raw(&e, TOKEN, "GET", uri, Body::empty()).await;
            assert_eq!((s, b.len()), (StatusCode::OK, 4096));
            took.push(t.elapsed());
        }
        took.sort();
        best = best.min(took[took.len() / 2]);
    }
    println!("4 KiB read: p50 {best:?}");
    assert!(best <= Duration::from_millis(5), "p50 {best:?}");
}
