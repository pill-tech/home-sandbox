//! The proxy end to end on loopback: a mock upstream (hyper) behind `serve`, raw HTTP/1.1 clients in front.

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::HeaderName;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sbx_http_bridge::{serve, Config, RouteTable};
use std::convert::Infallible;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

type B = UnsyncBoxBody<Bytes, Infallible>;

/// A body fed by a channel (the mock's SSE stream).
struct Chan(mpsc::Receiver<Bytes>);
impl Body for Chan {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

/// One request as the mock saw it: method, path and query, headers.
type Seen1 = (String, String, Vec<(String, String)>);

#[derive(Default)]
struct Seen {
    conns: AtomicUsize,
    requests: Mutex<Vec<Seen1>>,
    /// The slow request (`?slow`): when hyper dropped it unanswered (its connection closed), and whether it finished.
    slow_dropped: Mutex<Option<Instant>>,
    slow_done: AtomicUsize,
}

/// Records when the slow request is dropped before it is answered.
struct SlowGuard(Arc<Seen>, bool);
impl Drop for SlowGuard {
    fn drop(&mut self) {
        if !self.1 {
            *self.0.slow_dropped.lock().unwrap() = Some(Instant::now());
        }
    }
}

fn full(status: u16, body: impl Into<Bytes>) -> Response<B> {
    let mut r = Response::new(Full::new(body.into()).boxed_unsync());
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r
}

/// The mock upstream: answers 421 unless Host is its own address (a DNS-rebinding guard).
async fn mock(req: Request<Incoming>, me: SocketAddr, seen: Arc<Seen>) -> Response<B> {
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_string()))
        .collect();
    seen.requests
        .lock()
        .unwrap()
        .push((req.method().to_string(), pq, headers));
    if req.headers().get("host").and_then(|h| h.to_str().ok()) != Some(me.to_string().as_str()) {
        return full(421, "{\"error\":\"invalid_host\"}");
    }
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    match (req.method().as_str(), path.as_str()) {
        ("GET", "/healthz") => {
            // An upstream that ends the connection after this answer: it must not go back to the pool.
            let mut r = full(200, "ok");
            r.headers_mut().insert("connection", "close".parse().unwrap());
            r
        }
        ("POST", "/v1/chat/completions") if query == "slow" => {
            // A non-streaming completion that takes 8 s (a model thinking): dropped early if the proxy hangs up.
            let mut g = SlowGuard(seen.clone(), false);
            tokio::time::sleep(Duration::from_secs(8)).await;
            g.1 = true;
            seen.slow_done.fetch_add(1, Ordering::SeqCst);
            full(200, "{\"slow\":true}")
        }
        ("GET", "/v1/models") => {
            let mut r = full(200, "{\"object\":\"list\",\"data\":[{\"id\":\"mock-model\"}]}");
            r.headers_mut().insert("connection", "x-hop".parse().unwrap());
            r.headers_mut().insert("x-hop", "1".parse().unwrap());
            r.headers_mut().insert("x-kept", "1".parse().unwrap());
            r
        }
        ("POST", "/v1/chat/completions") if query.starts_with("stream=") => {
            let n: usize = query["stream=".len()..].parse().unwrap();
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                for i in 0..n {
                    let _ = tx.send(Bytes::from(format!("data: chunk-{i}\n\n"))).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            });
            let mut r = Response::new(Chan(rx).boxed_unsync());
            r.headers_mut()
                .insert("content-type", "text/event-stream".parse().unwrap());
            r
        }
        ("POST", "/v1/chat/completions") if query == "stall" => {
            // Head, one event, then nothing (the proxy's idle timeout must cut it).
            let (tx, rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let _ = tx.send(Bytes::from_static(b"data: first\n\n")).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(tx);
            });
            Response::new(Chan(rx).boxed_unsync())
        }
        ("POST", _) => {
            let body = req
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            full(200, body)
        }
        // Anything else answers 200, so a leak past the allow-list would show up as one.
        _ => full(200, "{\"leaked\":true}"),
    }
}

async fn start_mock() -> (SocketAddrV4, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let me = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            s.conns.fetch_add(1, Ordering::SeqCst);
            let s = s.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |r| {
                    let s = s.clone();
                    async move { Ok::<_, Infallible>(mock(r, me, s).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    let SocketAddr::V4(v4) = me else { unreachable!() };
    (v4, seen)
}

struct Proxy {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

async fn start_proxy(cfg: Config) -> Proxy {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let done = tokio::spawn(serve(l, cfg, async move {
        let _ = rx.await;
    }));
    Proxy {
        addr,
        stop: Some(tx),
        done,
    }
}

/// Send raw bytes, read to EOF (the request says `Connection: close`). Returns (status, whole response).
async fn raw(addr: SocketAddr, req: &[u8]) -> (u16, String) {
    raw_on(TcpStream::connect(addr).await.unwrap(), req).await
}

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 100.64.0.1:8317\r\n{extra}Connection: close\r\n\r\n").into_bytes()
}

fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 100.64.0.1:8317\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn forwards_with_host_rewritten_and_headers_cleaned() {
    let (up, seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.strip_headers = vec![HeaderName::from_static("x-internal-flag")];
    let p = start_proxy(cfg).await;
    let (code, text) = raw(
        p.addr,
        &get(
            "/v1/models?limit=5&x=%2F",
            "Authorization: Bearer sk-test\r\nx-api-key: k1\r\nx-goog-api-key: k2\r\nanthropic-version: 2023-06-01\r\n\
             Cookie: portal=1\r\nOrigin: http://evil\r\nReferer: http://evil/\r\nX-Forwarded-For: 127.0.0.1\r\n\
             Forwarded: for=127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\nUser-Agent: sdk/1\r\nx-internal-flag: 1\r\n",
        ),
    )
    .await;
    assert_eq!(code, 200, "{text}");
    assert!(text.contains("mock-model"));
    assert!(text.to_ascii_lowercase().contains("x-kept: 1"));
    assert!(
        !text.to_ascii_lowercase().contains("x-hop"),
        "hop-by-hop response header relayed: {text}"
    );
    let reqs = seen.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let (m, pq, h) = &reqs[0];
    assert_eq!(
        (m.as_str(), pq.as_str()),
        ("GET", "/v1/models?limit=5&x=%2F"),
        "query passes verbatim"
    );
    let get_h = |k: &str| {
        h.iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(get_h("host"), [up.to_string().as_str()]);
    assert_eq!(get_h("authorization"), ["Bearer sk-test"]);
    assert_eq!(get_h("x-api-key"), ["k1"]);
    assert_eq!(get_h("x-goog-api-key"), ["k2"]);
    assert_eq!(get_h("anthropic-version"), ["2023-06-01"]);
    assert_eq!(get_h("user-agent"), ["sdk/1"]);
    for k in [
        "cookie",
        "origin",
        "referer",
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "connection",
        "x-internal-flag",
    ] {
        assert!(get_h(k).is_empty(), "{k} reached the upstream");
    }
}

#[tokio::test]
async fn refused_requests_never_reach_the_upstream() {
    let (up, seen) = start_mock().await;
    let p = start_proxy(Config::new(up)).await;
    let forbidden: Vec<Vec<u8>> = vec![
        get("/", ""),
        get("/api/accounts", ""),
        get("/api/auth/status", ""),
        get("/api/providers", ""),
        post("/acp", "{}"),
        post("/mcp", "{}"),
        post("/v1/grants/antigravity", "{}"),
        get("/v1/models/../../api/accounts", ""),
        get("/v1/models/%2e%2e/api/accounts", ""),
        get("/v1/models/%2E%2E%2Fapi%2Faccounts", ""),
        get("//v1/models", ""),
        get("/v1\\models", ""),
        get("/v1/models/gpt-5", ""),
        get("/v1/models", "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"),
        get("/v1/models", "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n"),
        get("http://198.51.100.10:8317/v1/models", ""),
        b"HEAD /v1/models HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
        b"DELETE /v1/models HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
        post("/v1/models", "{}"),
        post("/v1beta/models/gemini:deleteModel", "{}"),
        post("/v1beta/models/a..b:generateContent", "{}"),
        post("/v1beta/models/a%2fb:generateContent", "{}"),
    ];
    for r in &forbidden {
        let (code, text) = raw(p.addr, r).await;
        let line = String::from_utf8_lossy(r)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        assert_eq!(code, 403, "{line}: {text}");
        if !line.starts_with("HEAD") {
            assert!(text.contains("\"type\":\"forbidden\""), "{line}: {text}");
        }
    }
    // Request targets hyper itself refuses (400) never reach the upstream either.
    for r in [
        b"OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
        b"CONNECT 198.51.100.10:8317 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
        b"GET /v1/models\x01 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
    ] {
        let (code, _) = raw(p.addr, &r).await;
        assert!(code == 400 || code == 403 || code == 0, "{code}");
    }
    assert_eq!(
        seen.conns.load(Ordering::SeqCst),
        0,
        "a refused request reached the upstream"
    );
    // And an allowed one does.
    let (code, _) = raw(
        p.addr,
        &post("/v1beta/models/gemini-2.5-pro:countTokens?alt=json", "{\"a\":1}"),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn body_limits() {
    let (up, seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.max_body = 1024;
    let p = start_proxy(cfg).await;
    let ok = "x".repeat(1024);
    let (code, text) = raw(p.addr, &post("/v1/messages", &ok)).await;
    assert_eq!(code, 200);
    assert!(text.ends_with(&ok), "body echoed intact");
    let (code, _) = raw(p.addr, &post("/v1/messages", &"x".repeat(1025))).await;
    assert_eq!(code, 413);
    assert_eq!(
        seen.conns.load(Ordering::SeqCst),
        1,
        "a declared oversize body is refused before dialing"
    );
    // Chunked, no Content-Length: cut once it passes the limit.
    let mut r =
        b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            .to_vec();
    for _ in 0..4 {
        r.extend_from_slice(format!("200\r\n{}\r\n", "y".repeat(512)).as_bytes());
    }
    r.extend_from_slice(b"0\r\n\r\n");
    let (code, text) = raw(p.addr, &r).await;
    assert_eq!(code, 413, "{text}");
    let mut r =
        b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            .to_vec();
    r.extend_from_slice(format!("100\r\n{}\r\n0\r\n\r\n", "z".repeat(256)).as_bytes());
    let (code, text) = raw(p.addr, &r).await;
    assert_eq!(code, 200, "{text}");
    assert!(text.contains(&"z".repeat(256)));
}

#[tokio::test]
async fn sse_is_relayed_as_produced() {
    let (up, _seen) = start_mock().await;
    let p = start_proxy(Config::new(up)).await;
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    let t0 = Instant::now();
    s.write_all(&post("/v1/chat/completions?stream=5", "{\"stream\":true}"))
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut first = None;
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if first.is_none() && String::from_utf8_lossy(&buf).contains("chunk-0") {
            first = Some(t0.elapsed());
        }
    }
    let total = t0.elapsed();
    let text = String::from_utf8_lossy(&buf);
    for i in 0..5 {
        assert!(text.contains(&format!("data: chunk-{i}")), "{text}");
    }
    let first = first.unwrap();
    assert!(first < Duration::from_millis(350), "first event after {first:?}");
    assert!(total >= Duration::from_millis(1500), "whole stream in {total:?}");
}

/// A client that goes away (closes, or half-closes, #606 P2-2) while the upstream is still working on its request: the
/// request is dropped upstream at once (nothing generates, nothing is spent, for an answer nobody reads), and its
/// upstream connection is closed, never reused.
#[tokio::test]
async fn a_client_that_goes_away_cancels_the_upstream_request() {
    for half_close in [false, true] {
        let (up, seen) = start_mock().await;
        let p = start_proxy(Config::new(up)).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        s.write_all(&post("/v1/chat/completions?slow", "{}"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let t0 = Instant::now();
        if half_close {
            s.shutdown().await.unwrap();
        } else {
            drop(s);
        }
        let mut cut = None;
        while t0.elapsed() < Duration::from_secs(5) {
            if let Some(at) = *seen.slow_dropped.lock().unwrap() {
                cut = Some(at.saturating_duration_since(t0));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let cut =
            cut.unwrap_or_else(|| panic!("half_close={half_close}: the upstream request was not cancelled"));
        assert!(
            cut < Duration::from_secs(3),
            "half_close={half_close}: cancelled after {cut:?}"
        );
        assert_eq!(seen.slow_done.load(Ordering::SeqCst), 0);
        // The aborted connection is gone: the next request dials a new one.
        let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
        assert_eq!(code, 200);
        assert_eq!(seen.conns.load(Ordering::SeqCst), 2, "half_close={half_close}");
    }
}

/// #606 P2-1: requests share kept-alive upstream connections instead of dialing (and leaving in TIME_WAIT) one each.
#[tokio::test]
async fn upstream_connections_are_pooled() {
    let (up, seen) = start_mock().await;
    let p = start_proxy(Config::new(up)).await;
    // Known-length answers (hyper never polls those to the end of stream), each from a new client connection.
    for _ in 0..20 {
        let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
        assert_eq!(code, 200, "{text}");
    }
    assert_eq!(
        seen.conns.load(Ordering::SeqCst),
        1,
        "20 requests, one upstream connection"
    );
    // A streamed (chunked) answer read to its end: the connection goes back too.
    let (code, text) = raw(p.addr, &post("/v1/chat/completions?stream=2", "{}")).await;
    assert_eq!(code, 200);
    assert!(text.contains("chunk-1"));
    // Request bodies too (echoed).
    let (code, text) = raw(p.addr, &post("/v1/messages", "{\"m\":1}")).await;
    assert_eq!(code, 200);
    assert!(text.ends_with("{\"m\":1}"));
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
    // Several requests on one keep-alive client connection.
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    for _ in 0..5 {
        s.write_all(b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let text = read_one_response(&mut s).await;
        assert!(text.starts_with("HTTP/1.1 200") && text.ends_with("]}"), "{text}");
    }
    drop(s);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
    // An answer with Connection: close: that connection is not reused.
    let (code, text) = raw(p.addr, &get("/healthz", "")).await;
    assert_eq!(code, 200, "{text}");
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 2);
    // A refused request never touches the pool.
    let (code, _) = raw(p.addr, &get("/api/accounts", "")).await;
    assert_eq!(code, 403);
    assert_eq!(seen.conns.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pooled_connections_expire_and_the_pool_can_be_off() {
    let (up, seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.pool_idle_ttl = Duration::from_millis(300);
    let p = start_proxy(cfg).await;
    raw(p.addr, &get("/v1/models", "")).await;
    raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(seen.conns.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200);
    assert_eq!(
        seen.conns.load(Ordering::SeqCst),
        2,
        "an idle connection past its TTL is not reused"
    );

    let (up, seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.pool_max_idle = 0;
    let p = start_proxy(cfg).await;
    for _ in 0..3 {
        let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
        assert_eq!(code, 200);
    }
    assert_eq!(
        seen.conns.load(Ordering::SeqCst),
        3,
        "--pool-max-idle=0: one connection per request"
    );
}

/// A raw upstream that answers the first request on each connection (keep-alive) and closes the connection without
/// a word when a second one arrives on it: the upstream closing an idle connection just as the proxy reuses it.
async fn start_flaky() -> (SocketAddrV4, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(me) = l.local_addr().unwrap() else {
        unreachable!()
    };
    let conns = Arc::new(AtomicUsize::new(0));
    let c = conns.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = l.accept().await.unwrap();
            c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                for n in 0.. {
                    // Read one whole request (head + Content-Length body), so the close is a FIN, not an RST.
                    let mut buf = Vec::new();
                    let mut b = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        match tcp.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(k) => buf.extend_from_slice(&b[..k]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        match tcp.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(k) => buf.extend_from_slice(&b[..k]),
                        }
                    }
                    if n > 0 {
                        return; // closes
                    }
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}")
                        .await;
                }
            });
        }
    });
    (me, conns)
}

#[tokio::test]
async fn a_bodiless_get_is_resent_once_when_its_reused_connection_was_closed() {
    let (up, conns) = start_flaky().await;
    let p = start_proxy(Config::new(up)).await;
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!((code, conns.load(Ordering::SeqCst)), (200, 1));
    // Reused connection closed under it: sent again on a new one, the client never notices.
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200, "{text}");
    assert_eq!(conns.load(Ordering::SeqCst), 2);
    // A request with a body is never resent (its body is gone): 502.
    let (code, text) = raw(p.addr, &post("/v1/messages", "{}")).await;
    assert_eq!(code, 502, "{text}");
    assert_eq!(conns.load(Ordering::SeqCst), 2);
    // That connection was dropped too: the next request dials.
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200);
    assert_eq!(conns.load(Ordering::SeqCst), 3);
}

/// Upstream sockets carry SO_LINGER {1, 0}: when the proxy closes one (here after a `Connection: close` answer; also
/// a client that left, a TTL / overflow prune, an error) the close ends in a RST, so the host keeps no TIME_WAIT for
/// it and sources aborting requests cannot use up the host's ports to the upstream in aggregate (#611). hyper may
/// half-close first (EOF upstream); the reset then shows on the upstream's next write (EPIPE / ECONNRESET), where a
/// plain close would have taken that write without an error.
#[tokio::test]
async fn upstream_connections_are_closed_with_a_reset() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(up) = l.local_addr().unwrap() else {
        unreachable!()
    };
    let (tx, rx) = oneshot::channel::<String>();
    tokio::spawn(async move {
        let (mut tcp, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut b = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match tcp.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(k) => buf.extend_from_slice(&b[..k]),
            }
        }
        let _ = tcp
            .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
            .await;
        let how = match tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut b)).await {
            Ok(Err(e)) => format!("reset ({:?})", e.kind()),
            Ok(Ok(0)) => {
                // EOF: a half-close. Whether a RST follows shows on the next write.
                tokio::time::sleep(Duration::from_millis(300)).await;
                match tcp.write_all(b"x").await {
                    Err(e) => format!("reset after EOF ({:?})", e.kind()),
                    Ok(()) => "EOF, no reset (plain close: TIME_WAIT on the proxy side)".to_string(),
                }
            }
            Ok(Ok(_)) => "more data".to_string(),
            Err(_) => "still open".to_string(),
        };
        let _ = tx.send(how);
    });
    let p = start_proxy(Config::new(up)).await;
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200, "{text}");
    let how = rx.await.unwrap();
    assert!(how.starts_with("reset"), "upstream saw: {how}");
}

#[tokio::test]
async fn request_rate_per_source() {
    let (up, seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.max_rps_per_ip = 1;
    cfg.max_burst_per_ip = 3;
    let p = start_proxy(cfg).await;
    for _ in 0..3 {
        let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
        assert_eq!(code, 200);
    }
    let n = seen.requests.lock().unwrap().len();
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 429, "{text}");
    assert!(text.contains("\"type\":\"rate_limited\""), "{text}");
    assert!(text.to_ascii_lowercase().contains("retry-after: 1"), "{text}");
    assert_eq!(
        seen.requests.lock().unwrap().len(),
        n,
        "a rate-limited request never reaches the upstream"
    );
    // Refusals do not use tokens (nothing goes upstream), and another source has its own bucket.
    if let Some(o) = connect_from("127.0.0.2", p.addr).await {
        let (code, text) = raw_on(o, &get("/v1/models", "")).await;
        assert_eq!(code, 200, "{text}");
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200, "refilled at 1/s");
}

/// #618 Minor 1: a request body the client itself botches (here a bad chunk-size line) is the client's fault: `400
/// bad_body` with the bridge's JSON (its log line goes through the per-source refusal log, not one line per request),
/// never a `502`; the upstream connection it was sent on is not reused, and the source keeps working.
#[tokio::test]
async fn a_malformed_request_body_is_400_not_502() {
    let (up, seen) = start_mock().await;
    let p = start_proxy(Config::new(up)).await;
    let bad = b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\n{}\r\n0\r\n\r\n";
    for _ in 0..5 {
        let (code, text) = raw(p.addr, bad).await;
        assert_eq!(code, 400, "{text}");
        assert!(
            text.contains("\"type\":\"bad_body\"") && text.contains("http-bridge:"),
            "the bridge's own JSON: {text}"
        );
    }
    // A chunk without the CRLF after its data: the same.
    let nocrlf = b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}XX0\r\n\r\n";
    let (code, text) = raw(p.addr, nocrlf).await;
    assert_eq!(code, 400, "{text}");
    // Nothing failed upstream: the same source still gets through, and well-formed chunked bodies still pass.
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200);
    let ok = b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    let (code, text) = raw(p.addr, ok).await;
    assert_eq!(code, 200, "{text}");
    assert!(text.ends_with("{}"), "{text}");
    // Each failed exchange closed its upstream connection (an error never goes back to the pool).
    let conns = seen.conns.load(Ordering::SeqCst);
    assert!(
        conns >= 6,
        "6 failed exchanges, each on its own connection: {conns}"
    );
}

#[tokio::test]
async fn idle_streams_are_cut() {
    let (up, _seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.idle_timeout = Duration::from_millis(500);
    let p = start_proxy(cfg).await;
    let t0 = Instant::now();
    let (code, text) = raw(p.addr, &post("/v1/chat/completions?stall", "{}")).await;
    assert_eq!(code, 200);
    assert!(text.contains("data: first"));
    assert!(
        !text.ends_with("0\r\n\r\n"),
        "a cut stream must not look complete: {text:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "cut after {:?}",
        t0.elapsed()
    );
}

#[tokio::test]
async fn per_source_and_global_connection_caps() {
    let (up, _seen) = start_mock().await;
    let mut cfg = Config::new(up);
    cfg.max_conns = 3;
    cfg.max_conns_per_ip = 2;
    let p = start_proxy(cfg).await;
    // Two idle connections from 127.0.0.1 take its budget.
    let h1 = TcpStream::connect(p.addr).await.unwrap();
    let h2 = TcpStream::connect(p.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 429, "{text}");
    assert!(text.contains("too_many_connections"));
    // Another source still gets through, and fills the global budget.
    let other = connect_from("127.0.0.2", p.addr).await;
    if let Some(mut o) = other {
        o.write_all(&get("/v1/models", "")).await.unwrap();
        let mut out = Vec::new();
        o.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
        let _o3 = connect_from("127.0.0.3", p.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let o4 = connect_from("127.0.0.4", p.addr).await.unwrap();
        let (code, text) = raw_on(o4, &get("/v1/models", "")).await;
        assert_eq!(code, 503, "{text}");
    }
    drop((h1, h2));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (code, _) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 200, "budget returns when connections close");
}

/// One Content-Length response from a keep-alive connection (head and body, nothing more).
async fn read_one_response(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("a content-length");
            if buf.len() >= i + 4 + len {
                return String::from_utf8_lossy(&buf).to_string();
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed mid-response");
        buf.extend_from_slice(&b[..n]);
    }
}

async fn raw_on(mut s: TcpStream, req: &[u8]) -> (u16, String) {
    s.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

/// A loopback connection from another 127/8 source address (None when the OS refuses the bind).
async fn connect_from(src: &str, to: SocketAddr) -> Option<TcpStream> {
    let sock = tokio::net::TcpSocket::new_v4().ok()?;
    sock.bind(format!("{src}:0").parse().ok()?).ok()?;
    sock.connect(to).await.ok()
}

#[tokio::test]
async fn upstream_down_is_502() {
    // A port nothing listens on.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(dead) = l.local_addr().unwrap() else {
        unreachable!()
    };
    drop(l);
    let p = start_proxy(Config::new(dead)).await;
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 502, "{text}");
    assert!(text.contains("upstream_unavailable"));
}

#[tokio::test]
async fn shutdown_finishes_open_streams_and_stops_accepting() {
    let (up, _seen) = start_mock().await;
    let mut p = start_proxy(Config::new(up)).await;
    let addr = p.addr;
    let stream = tokio::spawn(async move { raw(addr, &post("/v1/chat/completions?stream=4", "{}")).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = p.stop.take().unwrap().send(());
    let (code, text) = stream.await.unwrap();
    assert_eq!(code, 200);
    assert!(
        text.contains("data: chunk-3"),
        "the stream in flight completes: {text}"
    );
    tokio::time::timeout(Duration::from_secs(5), &mut p.done)
        .await
        .expect("serve returns once drained")
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err(), "listener closed");
}

// ---------------------------------------------------------------------------------------------------------------
// The configurable policy (route tables, extra stripped headers, error prefix) end to end.

#[tokio::test]
async fn the_default_policy_is_the_inference_profile_with_generic_errors() {
    let (up, seen) = start_mock().await;
    let p = start_proxy(Config::new(up)).await;
    let (code, text) = raw(p.addr, &get("/api/accounts", "")).await;
    assert_eq!(code, 403, "{text}");
    assert!(
        text.contains("\"message\":\"http-bridge: this endpoint is not available to sandboxes\""),
        "{text}"
    );
    // Without configured extras, a private-looking header passes: only the built-in list is dropped.
    let (code, _) = raw(
        p.addr,
        &get("/v1/models", "x-internal-flag: 1\r\nCookie: c=1\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let reqs = seen.requests.lock().unwrap();
    let h = &reqs.last().unwrap().2;
    assert!(h.iter().any(|(k, v)| k == "x-internal-flag" && v == "1"));
    assert!(!h.iter().any(|(k, _)| k == "cookie"));
}

#[tokio::test]
async fn a_route_table_replaces_the_allow_list() {
    let (up, seen) = start_mock().await;
    let t = RouteTable::from_json(
        r#"{"allow": [
              {"method": "GET", "path_exact": "/api/accounts"},
              {"method": "POST", "path_regex_model_action": "^/v2/(engines|models)/<model>/run$"}
            ],
            "strip_headers": ["X-Tenant-Override"]}"#,
    )
    .unwrap();
    let mut cfg = Config::new(up);
    cfg.routes = Arc::new(t.routes);
    cfg.strip_headers = t.strip_headers;
    let p = start_proxy(cfg).await;
    // Allowed by the table (the mock answers 200 to anything that reaches it).
    let (code, text) = raw(p.addr, &get("/api/accounts", "X-Tenant-Override: 7\r\n")).await;
    assert_eq!(code, 200, "{text}");
    for path in ["/v2/engines/m-1/run", "/v2/models/x.y_z/run?alt=sse"] {
        let (code, text) = raw(p.addr, &post(path, "{}")).await;
        assert_eq!(code, 200, "{path}: {text}");
    }
    let n_allowed = seen.requests.lock().unwrap().len();
    assert_eq!(n_allowed, 3);
    {
        let reqs = seen.requests.lock().unwrap();
        assert!(
            !reqs[0].2.iter().any(|(k, _)| k == "x-tenant-override"),
            "the table's strip_headers are dropped"
        );
    }
    // Not in the table: the inference endpoints, other methods, other shapes; and the path checks still apply.
    for r in [
        get("/v1/models", ""),
        post("/v1/chat/completions", "{}"),
        post("/api/accounts", "{}"),
        get("/v2/models/m/run", ""),
        post("/v2/models/a..b/run", "{}"),
        post("/v2/models/a/b/run", "{}"),
        post("/v2/models//run", "{}"),
        post("/v2/other/m/run", "{}"),
        post("/v2/models/m/run/", "{}"),
        get("/api/accounts/", ""),
        get("/api/../api/accounts", ""),
    ] {
        let (code, text) = raw(p.addr, &r).await;
        let line = String::from_utf8_lossy(&r)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        assert_eq!(code, 403, "{line}: {text}");
    }
    assert_eq!(
        seen.requests.lock().unwrap().len(),
        n_allowed,
        "a refused request reached the upstream"
    );
}

#[tokio::test]
async fn error_prefix_and_upstream_label_are_configurable() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(dead) = l.local_addr().unwrap() else {
        unreachable!()
    };
    drop(l);
    let mut cfg = Config::new(dead);
    cfg.error_prefix = "example \"bridge\"".into();
    cfg.upstream_label = "the model gateway".into();
    let p = start_proxy(cfg).await;
    let (code, text) = raw(p.addr, &get("/v1/models", "")).await;
    assert_eq!(code, 502, "{text}");
    let body = &text[text.find("\r\n\r\n").unwrap() + 4..];
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["error"]["type"], "upstream_unavailable");
    assert_eq!(
        v["error"]["message"],
        "example \"bridge\": the model gateway is not reachable"
    );
    let (code, text) = raw(p.addr, &get("/", "")).await;
    assert_eq!(code, 403);
    assert!(text.contains("example \\\"bridge\\\": this endpoint"), "{text}");
}

/// The binary refuses to start on a bad route table (exit 2, the reason on stderr), before it listens anywhere.
#[test]
fn the_binary_fails_closed_on_a_bad_route_table() {
    let dir = std::env::temp_dir().join(format!("sbx-http-bridge-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = env!("CARGO_BIN_EXE_home-sandbox-http-bridge-proxy");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(bin)
            .args(args)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    for (name, body, why) in [
        ("syntax.json", "{\"allow\": [", "invalid route table"),
        (
            "unknown.json",
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"deny":[]}"#,
            "unknown field",
        ),
        (
            "relative.json",
            r#"{"allow":[{"method":"GET","path_exact":"a/b"}]}"#,
            "path_exact",
        ),
        (
            "absolute.json",
            r#"{"allow":[{"method":"GET","path_exact":"http://198.51.100.10/a"}]}"#,
            "path_exact",
        ),
        (
            "regex.json",
            r#"{"allow":[{"method":"POST","path_regex_model_action":"^/v1/.*/<model>$"}]}"#,
            "path_regex_model_action",
        ),
        ("empty.json", r#"{"allow":[]}"#, "no route"),
        (
            "header.json",
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"strip_headers":["a b"]}"#,
            "strip_headers",
        ),
    ] {
        let f = dir.join(name);
        std::fs::write(&f, body).unwrap();
        let (code, err) = run(&[
            "--upstream",
            "198.51.100.10:8317",
            "--listen",
            "127.0.0.1:0",
            "--routes",
            f.to_str().unwrap(),
        ]);
        assert_eq!(code, Some(2), "{name}: {err}");
        assert!(
            err.contains("home-sandbox-http-bridge-proxy: --routes ") && err.contains(why),
            "{name}: {err}"
        );
        assert!(!err.contains("serving"), "{name}: {err}");
    }
    let (code, err) = run(&[
        "--upstream",
        "198.51.100.10:8317",
        "--listen",
        "127.0.0.1:0",
        "--routes",
        dir.join("missing.json").to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2), "{err}");
    let (code, err) = run(&[
        "--upstream",
        "198.51.100.10:8317",
        "--listen",
        "127.0.0.1:0",
        "--strip-header",
        "bad:name",
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("--strip-header"), "{err}");
    let (code, out) = run(&["--help"]);
    assert_eq!(code, Some(0), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// With a valid table the binary starts, logs its policy and serves it; SIGTERM stops it cleanly.
#[tokio::test]
async fn the_binary_serves_a_route_table() {
    use std::io::Read;
    let (up, seen) = start_mock().await;
    let dir = std::env::temp_dir().join(format!("sbx-http-bridge-run-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("routes.json");
    std::fs::write(&f, r#"{"allow":[{"method":"POST","path_exact":"/v1/run"}]}"#).unwrap();
    /// Kills the child if an assertion fails first.
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // A free port: bound, then let go for the child (another process could take it meanwhile: then retried).
    let mut started = None;
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut child = Child(
            std::process::Command::new(env!("CARGO_BIN_EXE_home-sandbox-http-bridge-proxy"))
                .args(["--upstream", &up.to_string(), "--listen", &port.to_string()])
                .args(["--routes", f.to_str().unwrap()])
                .args([
                    "--strip-header",
                    "X-Internal-Flag",
                    "--error-prefix",
                    "example-bridge",
                ])
                .env_remove("LISTEN_PID")
                .env_remove("LISTEN_FDS")
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && child.0.try_wait().unwrap().is_none() {
            if TcpStream::connect(port).await.is_ok() {
                started = Some((child, port));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if started.is_some() {
            break;
        }
    }
    let (mut child, addr) = started.expect("the binary listens");
    let (code, text) = raw(addr, &post("/v1/run", "{}")).await;
    assert_eq!(code, 200, "{text}");
    let (code, text) = raw(addr, &get("/v1/models", "x-internal-flag: 1\r\n")).await;
    assert_eq!(code, 403, "{text}");
    assert!(text.contains("\"message\":\"example-bridge: "), "{text}");
    let (code, text) = raw(
        addr,
        b"POST /v1/run HTTP/1.1\r\nHost: x\r\nX-Internal-Flag: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200, "{text}");
    {
        let reqs = seen.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2, "the refused request never reached the upstream");
        assert!(!reqs[1].2.iter().any(|(k, _)| k == "x-internal-flag"));
    }
    // SAFETY: signalling our own child process.
    unsafe { libc::kill(child.0.id() as libc::pid_t, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.0.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "no exit after SIGTERM");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(status.code(), Some(0));
    let mut err = String::new();
    child.0.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(
        err.contains("route policy: route table, 1 route(s); extra headers stripped: [x-internal-flag]"),
        "{err}"
    );
    assert!(err.contains("stopping (finishing open responses)"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
