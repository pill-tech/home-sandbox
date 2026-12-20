//! A hardened HTTP/1.1 allow-list reverse proxy ("HTTP bridge") for Home Sandbox VMs: it accepts sandbox connections
//! on a host-side address (socket-activated by systemd, or `--listen`) and forwards an allow-listed set of requests to
//! one pinned numeric IPv4 upstream. The route policy is configurable ([`policy`]): the built-in inference profile
//! (OpenAI / Anthropic / Gemini endpoints, the default) or a strictly validated JSON route table.
//!
//! * **Allow-list** ([`check_request`]): the configured `(method, path)` pairs ([`Routes`]). Anything else, a URI
//!   that is not origin-form, a path with `..`, `//`, `\`, control bytes or a percent-encoded `/` `\` `.` NUL, and
//!   every `Upgrade` / WebSocket / h2c request is answered `403` here and never reaches the upstream.
//! * **Headers** ([`sanitize_request`]): `Host` is rewritten to the upstream (an upstream with a DNS-rebinding guard
//!   answers `421` to any other host); `Origin`, `Referer`, `Cookie`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`,
//!   `Expect`, the configured extra headers ([`Config::strip_headers`]: e.g. an upstream's private control switches a
//!   sandbox must not flip) and the hop-by-hop headers (with whatever `Connection` names) are dropped. Credentials
//!   (`Authorization`, `x-api-key`, `x-goog-api-key`) and the API headers (`anthropic-*`, `openai-*`, `Accept`,
//!   `Content-Type`, `User-Agent`) pass unchanged. The query string passes verbatim.
//! * **Streaming**: both bodies are relayed frame by frame (SSE arrives as produced), each guarded by an idle timeout.
//!   hyper's default `half_close(false)`: a client that closes (or half-closes) its side before the answer is treated
//!   as gone, so the request in flight is dropped and its upstream connection is closed at once (the upstream stops
//!   working; nothing is spent on an abandoned call).
//! * **Upstream keep-alive pool** ([`UpstreamPool`]): requests reuse idle HTTP/1.1 connections to the upstream (at
//!   most `pool_max_idle`, LIFO, each idle for at most `pool_idle_ttl`), so the proxy does not dial, and later leave in
//!   TIME_WAIT, one connection per request (a source looping on a fast endpoint would otherwise use up the host's
//!   ephemeral ports to the upstream). A connection goes back to the pool only after a complete HTTP/1.1 exchange
//!   without `Connection: close` ([`PoolReturn`]); a cancelled, failed or cut exchange closes it. Upstream sockets
//!   carry `SO_LINGER {1, 0}`: the proxy's own closes (client gone, TTL / overflow prune, `Connection: close`, error;
//!   never a live exchange) end in a RST (after hyper's FIN), so they leave no TIME_WAIT on the host, however many
//!   sources abort at once.
//! * **Limits**: at most `max_conns` client connections, `max_conns_per_ip` from one source (over either: a canned
//!   `503` / `429`, then close), `max_rps_per_ip` forwarded requests per second from one source with bursts of
//!   `max_burst_per_ip` ([`RateLimiter`], over it: `429 rate_limited`), `max_body` request bytes (`413`), the
//!   request-header deadline, the upstream connect deadline, TCP keepalive on both sockets. A relayed request holds
//!   two sockets; up to `pool_max_idle` more sit idle in the pool.
//! * **Refusal log** ([`RefusalLog`]): `403`, `429`, the connection refusals and `400 bad_body` (the client's own
//!   request body failed: malformed chunked framing, cut short, or stalled past the idle timeout) are logged at most
//!   once per source and kind per `REFUSAL_LOG_WINDOW` (30 s), the next line carrying `(+N suppressed)`; one
//!   hammering sandbox cannot use up the unit's journald burst and hide everyone else's lines. The remaining
//!   per-request lines (`502` / `504`: the upstream unreachable, failing or silent) name the source too; they follow
//!   the upstream's failures, which a sandbox cannot produce at will.
//! * **Shutdown**: on the future given to [`serve`] the listener is dropped (systemd keeps the socket), open
//!   connections finish their current response and close, and [`serve`] returns once they are gone or after
//!   `drain_timeout`.
//!
//! Error bodies are `{"error":{"type":..,"message":"<error_prefix>: .."}}`; the prefix, the upstream's name in those
//! messages and the log-line name are part of [`Config`], so a deployment that predates this crate keeps its exact
//! wire behaviour by setting them.

pub mod cli;
pub mod policy;

pub use policy::{inference_allowed as allowed, valid_model, Route, RouteTable, Routes};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{
    HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER, UPGRADE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = UnsyncBoxBody<Bytes, BoxError>;
/// The request body sent upstream: the client's (guarded), or empty for the one retry of a bodiless `GET`.
pub type UpBody = UnsyncBoxBody<Bytes, BoxError>;
/// One HTTP/1.1 connection to the upstream.
pub type Upstream = SendRequest<UpBody>;

/// This binary's name: the default [`Config::log_name`].
pub const NAME: &str = "home-sandbox-http-bridge-proxy";
/// The default [`Config::error_prefix`].
pub const DEFAULT_ERROR_PREFIX: &str = "http-bridge";
/// The default [`Config::upstream_label`].
pub const DEFAULT_UPSTREAM_LABEL: &str = "the upstream";
/// hyper's read buffer per connection (headers must fit): bounds memory at 512 connections.
const MAX_BUF: usize = 64 * 1024;
/// Over-limit connections being answered (429 / 503) at once; beyond that they are closed without a word.
const MAX_REFUSALS: usize = 64;
/// How long an over-limit connection may take to receive its canned answer.
const REFUSE_TIMEOUT: Duration = Duration::from_secs(2);
/// TCP keepalive of both sockets: first probe after 60 s idle, then every 15 s, dropped after 4 misses.
const KEEPALIVE_IDLE_S: libc::c_int = 60;
const KEEPALIVE_INTVL_S: libc::c_int = 15;
const KEEPALIVE_CNT: libc::c_int = 4;
/// How long a pooled connection may take to report ready (it normally is at once); then it is dropped.
const POOL_READY_TIMEOUT: Duration = Duration::from_secs(1);
/// How often idle pooled connections past their TTL are closed, full rate buckets forgotten and stale refusal-log
/// entries swept.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(5);
/// At most one refusal line per source and kind in this window ([`RefusalLog`]).
pub const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(30);
/// Sources x kinds the refusal log tracks at once; refusals beyond it are counted, not logged, until the next sweep.
pub const REFUSAL_LOG_MAX: usize = 4096;

#[derive(Debug, Clone)]
pub struct Config {
    /// The upstream, a numeric IPv4 literal (never a name: no DNS).
    pub upstream: SocketAddrV4,
    pub max_conns: usize,
    pub max_conns_per_ip: usize,
    /// Request body bytes (Content-Length or streamed).
    pub max_body: u64,
    pub header_timeout: Duration,
    pub connect_timeout: Duration,
    /// No byte either way for this long (waiting for the response head included): the exchange is cut.
    pub idle_timeout: Duration,
    pub drain_timeout: Duration,
    /// Idle keep-alive connections to the upstream kept for reuse (0: no pool, one connection per request).
    pub pool_max_idle: usize,
    /// An idle pooled connection older than this is closed, never reused.
    pub pool_idle_ttl: Duration,
    /// Forwarded requests per second from one source IP, sustained (0: no rate limit).
    pub max_rps_per_ip: u32,
    /// Requests one source IP may send at once above the sustained rate (the token bucket's size).
    pub max_burst_per_ip: u32,
    /// What is forwarded (default: the inference profile).
    pub routes: Arc<Routes>,
    /// Request headers dropped besides the built-in list (lowercase names; see [`policy::parse_header_name`]).
    pub strip_headers: Vec<HeaderName>,
    /// Starts every error body's message (`"<prefix>: <message>"`).
    pub error_prefix: String,
    /// How error bodies name the upstream ("`<label>` is not reachable").
    pub upstream_label: String,
    /// Starts every log line.
    pub log_name: String,
}

impl Config {
    /// The defaults a unit file gets when its `ExecStart` names only the upstream and the connection caps.
    pub fn new(upstream: SocketAddrV4) -> Config {
        Config {
            upstream,
            max_conns: 512,
            max_conns_per_ip: 32,
            max_body: 32 * 1024 * 1024,
            header_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(900),
            drain_timeout: Duration::from_secs(30),
            pool_max_idle: 64,
            pool_idle_ttl: Duration::from_secs(30),
            max_rps_per_ip: 50,
            max_burst_per_ip: 100,
            routes: Arc::new(Routes::Inference),
            strip_headers: Vec::new(),
            error_prefix: DEFAULT_ERROR_PREFIX.to_string(),
            upstream_label: DEFAULT_UPSTREAM_LABEL.to_string(),
            log_name: NAME.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Request checks

/// Path shapes refused before the allow-list (so the log says why). Route tables are held to the same rule
/// ([`policy`]): a table cannot allow a shape this refuses.
pub fn check_path(p: &str) -> Result<(), &'static str> {
    if !p.starts_with('/') {
        return Err("not an origin-form path");
    }
    if p.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err("control or non-ASCII byte in the path");
    }
    if p.contains("//") {
        return Err("empty path segment (//)");
    }
    if p.contains('\\') {
        return Err("backslash in the path");
    }
    if p.contains("..") {
        return Err("dot-dot in the path");
    }
    // A lone `.` segment (`/./` or a trailing `/.`): it names the same resource as the path without it, so an
    // upstream that normalizes it would serve a path the allow-list never saw (`/v2/models/./run` matching a
    // `<model>` route), and no allowed endpoint ever needs one.
    if p.split('/').any(|s| s == ".") {
        return Err("dot path segment (/./)");
    }
    let lower = p.to_ascii_lowercase();
    if ["%2f", "%5c", "%2e", "%00"].iter().any(|e| lower.contains(e)) {
        return Err("percent-encoded / \\ . or NUL in the path");
    }
    Ok(())
}

fn connection_tokens(h: &HeaderMap) -> Vec<String> {
    h.get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// `Ok` when the request may be forwarded under `routes`; else why it is refused (`403`).
pub fn check_request<B>(req: &Request<B>, routes: &Routes) -> Result<(), &'static str> {
    let uri = req.uri();
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err("not an origin-form request target");
    }
    check_path(uri.path())?;
    if let Some(q) = uri.query() {
        if q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("control byte in the query");
        }
    }
    let h = req.headers();
    if h.contains_key(UPGRADE)
        || h.contains_key("http2-settings")
        || h.keys().any(|k| k.as_str().starts_with("sec-websocket-"))
        || connection_tokens(h).iter().any(|t| t == "upgrade")
    {
        return Err("protocol upgrade (WebSocket / h2c)");
    }
    if !routes.allows(req.method(), uri.path()) {
        return Err("not on the allow-list");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Headers

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// Dropped from requests besides the hop-by-hop ones, every `x-forwarded-*` and the configured extras.
const STRIP_REQUEST: &[&str] = &[
    "origin",
    "referer",
    "cookie",
    "forwarded",
    "x-real-ip",
    "expect",
    "host",
];

/// Remove the hop-by-hop headers and every header `Connection` names. hyper frames bodies itself.
pub fn strip_hop_by_hop(h: &mut HeaderMap) {
    for t in connection_tokens(h) {
        if let Ok(n) = HeaderName::from_bytes(t.as_bytes()) {
            h.remove(n);
        }
    }
    for n in HOP_BY_HOP {
        h.remove(*n);
    }
}

/// The request headers the upstream gets: no browser/proxy context, none of `extra`, `Host` = the upstream.
pub fn sanitize_request(h: &mut HeaderMap, upstream: SocketAddrV4, extra: &[HeaderName]) {
    strip_hop_by_hop(h);
    for n in STRIP_REQUEST {
        h.remove(*n);
    }
    for n in extra {
        h.remove(n);
    }
    let xf: Vec<HeaderName> = h
        .keys()
        .filter(|k| k.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect();
    for n in xf {
        h.remove(n);
    }
    let host =
        HeaderValue::from_str(&upstream.to_string()).expect("an IPv4 socket address is a header value");
    h.insert(HOST, host);
}

// ---------------------------------------------------------------------------------------------------------------
// Bodies

/// A body that fails when no frame comes for `idle`, and (optionally) once more than `limit` data bytes went by
/// (then `too_large` is set, so the caller can answer `413`).
pub struct Guarded<B> {
    inner: Pin<Box<B>>,
    idle: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    limit: Option<(u64, Arc<AtomicBool>)>,
    /// Set once this body fails (the inner body's error, the idle timeout or the limit).
    failed: Option<Arc<AtomicBool>>,
    seen: u64,
}

impl<B> Guarded<B> {
    pub fn new(inner: B, idle: Duration) -> Guarded<B> {
        Guarded {
            inner: Box::pin(inner),
            idle,
            sleep: Box::pin(tokio::time::sleep(idle)),
            limit: None,
            failed: None,
            seen: 0,
        }
    }

    pub fn limited(mut self, max: u64, too_large: Arc<AtomicBool>) -> Guarded<B> {
        self.limit = Some((max, too_large));
        self
    }

    /// Set `failed` when this body fails, whatever the reason: for the request body, it tells the caller that an
    /// upstream send error is the client's own body (`400`), not the upstream's (`502`).
    pub fn on_error(mut self, failed: Arc<AtomicBool>) -> Guarded<B> {
        self.failed = Some(failed);
        self
    }

    fn fail(&self, why: BoxError) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(f) = &self.failed {
            f.store(true, Ordering::SeqCst);
        }
        Poll::Ready(Some(Err(why)))
    }
}

impl<B> Body for Guarded<B>
where
    B: Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                if let (Some(d), Some((max, flag))) = (f.data_ref(), &this.limit) {
                    this.seen += d.len() as u64;
                    if this.seen > *max {
                        flag.store(true, Ordering::SeqCst);
                        return this.fail("request body over the limit".into());
                    }
                }
                let at = tokio::time::Instant::now() + this.idle;
                this.sleep.as_mut().reset(at);
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(e))) => this.fail(e.into()),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    this.fail("idle timeout".into())
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// An error body: `{"error":{"type":"<kind>","message":"<prefix>: <msg>"}}`. `kind` is a fixed string of this crate
/// (never request bytes); the message is JSON-escaped, since the prefix and the upstream label are configuration.
pub fn json_error(prefix: &str, kind: &str, msg: &str) -> String {
    let message =
        serde_json::to_string(&format!("{prefix}: {msg}")).expect("serializing a string cannot fail");
    format!("{{\"error\":{{\"type\":\"{kind}\",\"message\":{message}}}}}")
}

fn error_response(prefix: &str, status: StatusCode, kind: &str, msg: &str) -> Response<RespBody> {
    let body = json_error(prefix, kind, msg);
    let len = body.len();
    let mut r = Response::new(
        Full::new(Bytes::from(body))
            .map_err(|e: Infallible| -> BoxError { match e {} })
            .boxed_unsync(),
    );
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from(len));
    r
}

// ---------------------------------------------------------------------------------------------------------------
// Connection limits

/// Global and per-source connection budgets.
pub struct Limits {
    global: Arc<Semaphore>,
    max: usize,
    per_ip_max: usize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Over {
    PerIp,
    Global,
}

/// One admitted client connection; frees its budget when dropped.
pub struct ConnGuard {
    limits: Arc<Limits>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut m = self.limits.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

impl Limits {
    pub fn new(max: usize, per_ip_max: usize) -> Arc<Limits> {
        Arc::new(Limits {
            global: Arc::new(Semaphore::new(max)),
            max,
            per_ip_max,
            per_ip: Mutex::new(HashMap::new()),
        })
    }

    /// The per-source budget first (one source is told it is the one over), then the global one.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<ConnGuard, Over> {
        let mut m = self.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.get(&ip).copied().unwrap_or(0);
        if n >= self.per_ip_max {
            return Err(Over::PerIp);
        }
        let permit = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Over::Global)?;
        m.insert(ip, n + 1);
        Ok(ConnGuard {
            limits: self.clone(),
            ip,
            _permit: permit,
        })
    }

    /// Client connections open now.
    pub fn active(&self) -> usize {
        self.max - self.global.available_permits()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Request rate per source

/// A token bucket per source IP: `burst` requests at once, refilled at `rate` per second. Full buckets are forgotten
/// (a full bucket and no bucket behave the same), so memory follows the sources that are actually busy; sources are
/// sandbox addresses only (the socket unit's `IPAddressAllow=`).
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rate {
    Ok,
    /// Over the rate (logging is the [`RefusalLog`]'s call).
    Limited,
}

impl RateLimiter {
    /// `rate == 0`: no limit.
    pub fn new(rate: u32, burst: u32) -> RateLimiter {
        RateLimiter {
            rate: f64::from(rate),
            burst: f64::from(burst.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.rate > 0.0
    }

    fn refill(&self, b: &Bucket, now: Instant) -> f64 {
        let dt = now.saturating_duration_since(b.at).as_secs_f64();
        (b.tokens + dt * self.rate).min(self.burst)
    }

    /// Take one token for `ip` at `now`.
    pub fn check(&self, ip: IpAddr, now: Instant) -> Rate {
        if !self.enabled() {
            return Rate::Ok;
        }
        let mut m = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let b = m.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            at: now,
        });
        b.tokens = self.refill(b, now);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Rate::Ok
        } else {
            Rate::Limited
        }
    }

    /// Forget the buckets that are full again.
    pub fn sweep(&self, now: Instant) {
        let mut m = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, b| self.refill(b, now) < self.burst);
    }

    /// Sources with a bucket now.
    pub fn tracked(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Refusal log suppression

/// The kinds of refusal whose log lines are rate-limited per source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// `403`: not on the allow-list.
    Forbidden,
    /// `429 rate_limited`: over the per-source request rate.
    RateLimited,
    /// `429 too_many_connections`: over the per-source connection cap.
    TooManyConnections,
    /// `503 overloaded`: over the global connection cap.
    Overloaded,
    /// `400 bad_body`: the client's own request body failed while it was relayed (malformed chunked framing, cut
    /// short, stalled past the idle timeout).
    BadBody,
}

impl Refusal {
    pub fn status(self) -> u16 {
        match self {
            Refusal::BadBody => 400,
            Refusal::Forbidden => 403,
            Refusal::RateLimited | Refusal::TooManyConnections => 429,
            Refusal::Overloaded => 503,
        }
    }
}

/// At most one log line per `(source, kind)` per `window`; the refusals in between are counted and reported on the
/// next line for that pair (`(+N suppressed)`). Bounded: at most `max` pairs are tracked (beyond that, refusals are
/// only counted), and [`RefusalLog::sweep`] forgets pairs whose window is over (reporting what they still held once
/// the source has gone quiet).
pub struct RefusalLog {
    window: Duration,
    max: usize,
    inner: Mutex<RefusalLogInner>,
}

#[derive(Default)]
struct RefusalLogInner {
    seen: HashMap<(IpAddr, Refusal), Seen>,
    /// Refusals not logged because `seen` was full.
    untracked: u64,
}

struct Seen {
    /// When the last line for this pair was logged (its window starts here).
    since: Instant,
    /// The latest refusal of this pair.
    last: Instant,
    /// Refusals since that line, not logged.
    suppressed: u64,
}

/// What [`RefusalLog::sweep`] has to report.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Pairs forgotten with refusals still unreported: `(source, kind, suppressed)`.
    pub flushed: Vec<(IpAddr, Refusal, u64)>,
    /// Refusals not logged because too many pairs were tracked.
    pub untracked: u64,
}

impl RefusalLog {
    pub fn new(window: Duration, max: usize) -> RefusalLog {
        RefusalLog {
            window,
            max: max.max(1),
            inner: Mutex::new(RefusalLogInner::default()),
        }
    }

    /// A refusal of `kind` to `ip` at `now`: `Some(n)` when it is to be logged now (`n` refusals of this pair were
    /// suppressed since its previous line), `None` when it is suppressed.
    pub fn note(&self, ip: IpAddr, kind: Refusal, now: Instant) -> Option<u64> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *g;
        let full = inner.seen.len() >= self.max;
        match inner.seen.get_mut(&(ip, kind)) {
            Some(s) => {
                s.last = now;
                if now.saturating_duration_since(s.since) < self.window {
                    s.suppressed += 1;
                    None
                } else {
                    s.since = now;
                    Some(std::mem::take(&mut s.suppressed))
                }
            }
            None if full => {
                inner.untracked += 1;
                None
            }
            None => {
                inner.seen.insert(
                    (ip, kind),
                    Seen {
                        since: now,
                        last: now,
                        suppressed: 0,
                    },
                );
                Some(0)
            }
        }
    }

    /// Forget the pairs whose window is over: at once when nothing is pending; with refusals pending, only once the
    /// source has been quiet for a window (a source still refused reports them on its next line instead).
    pub fn sweep(&self, now: Instant) -> Swept {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *g;
        let mut flushed = Vec::new();
        let window = self.window;
        inner.seen.retain(|&(ip, kind), s| {
            if now.saturating_duration_since(s.since) < window {
                return true;
            }
            if s.suppressed == 0 {
                return false;
            }
            if now.saturating_duration_since(s.last) < window {
                return true;
            }
            flushed.push((ip, kind, s.suppressed));
            false
        });
        flushed.sort_by_key(|&(ip, kind, _)| (ip, kind.status()));
        Swept {
            flushed,
            untracked: std::mem::take(&mut inner.untracked),
        }
    }

    /// Pairs tracked now.
    pub fn tracked(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).seen.len()
    }
}

/// ` (+N suppressed)` after a refusal line, when there were any.
fn suppressed_note(n: u64) -> String {
    if n == 0 {
        String::new()
    } else {
        format!(" (+{n} suppressed)")
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Upstream keep-alive pool

/// Why no upstream connection could be had.
pub enum DialError {
    Connect(std::io::Error),
    Timeout,
    Handshake(hyper::Error),
}

/// Idle HTTP/1.1 connections to the upstream, reused last-in first-out (the most recently used one is the least
/// likely to have been closed meanwhile). Bounded: at most `max_idle` idle ones; each idle at most `idle_ttl`, then
/// closed. Connections in use are not counted here (the client connection caps bound them).
pub struct UpstreamPool {
    upstream: SocketAddrV4,
    connect_timeout: Duration,
    max_idle: usize,
    idle_ttl: Duration,
    idle: Mutex<Vec<(Upstream, Instant)>>,
}

impl UpstreamPool {
    pub fn new(cfg: &Config) -> Arc<UpstreamPool> {
        Arc::new(UpstreamPool {
            upstream: cfg.upstream,
            connect_timeout: cfg.connect_timeout,
            max_idle: cfg.pool_max_idle,
            idle_ttl: cfg.pool_idle_ttl,
            idle: Mutex::new(Vec::new()),
        })
    }

    /// Idle connections now.
    pub fn idle(&self) -> usize {
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// A ready connection: the newest idle one that is still open and within its TTL (`true`: reused), else a new
    /// one (`false`).
    pub async fn checkout(&self) -> Result<(Upstream, bool), DialError> {
        loop {
            let cand = {
                let mut v = self.idle.lock().unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                loop {
                    match v.pop() {
                        None => break None,
                        Some((s, since)) => {
                            if !s.is_closed() && now.saturating_duration_since(since) < self.idle_ttl {
                                break Some(s);
                            }
                            // Expired or closed by the upstream: dropped (closes it), try the next.
                        }
                    }
                }
            };
            let Some(mut s) = cand else { break };
            if let Ok(Ok(())) = tokio::time::timeout(POOL_READY_TIMEOUT, s.ready()).await {
                return Ok((s, true));
            }
            // Stale or stuck: dropped, try the next.
        }
        self.dial().await.map(|s| (s, false))
    }

    /// A new connection to the upstream (numeric address: no DNS).
    pub async fn dial(&self) -> Result<Upstream, DialError> {
        let tcp = match tokio::time::timeout(
            self.connect_timeout,
            TcpStream::connect(SocketAddr::V4(self.upstream)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(DialError::Connect(e)),
            Err(_) => return Err(DialError::Timeout),
        };
        let _ = tcp.set_nodelay(true);
        set_keepalive(&tcp);
        // SO_LINGER {1, 0}: when the proxy closes an upstream connection (the client left, TTL / overflow prune,
        // `Connection: close`, an error; never with an exchange still being read) the close is a RST, so the host
        // keeps no TIME_WAIT for it. Without it, sources aborting requests within their own limits use up the host's
        // ephemeral ports to the upstream in aggregate (#611 P2-1). hyper half-closes first (FIN, so the upstream sees
        // EOF and cancels as before), then the drop resets the connection instead of waiting it out.
        let _ = tcp.set_zero_linger();
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_BUF)
            .handshake::<_, UpBody>(TokioIo::new(tcp))
            .await
            .map_err(DialError::Handshake)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    /// Back into the pool after a complete exchange (see [`PoolReturn`]); dropped (closed) when it is closed already,
    /// or pooling is off. Over `max_idle`, the oldest idle connection is closed.
    pub fn put(&self, s: Upstream) {
        if self.max_idle == 0 || s.is_closed() {
            return;
        }
        let mut v = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        v.push((s, Instant::now()));
        while v.len() > self.max_idle {
            v.remove(0);
        }
    }

    /// Close the idle connections past their TTL or already closed.
    pub fn prune(&self) {
        let now = Instant::now();
        let mut v = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        v.retain(|(s, since)| !s.is_closed() && now.saturating_duration_since(*since) < self.idle_ttl);
    }
}

/// The response body relayed to the client, holding its upstream connection. The connection goes back to the pool
/// only once the upstream message is complete without an error: the body ends (`Ready(None)`), or hyper reports the
/// declared length fully received (`is_end_stream()` after a clean frame, or an empty body from the start; hyper's
/// server never polls a known-length body to `Ready(None)`). Dropped earlier (client gone, idle cut) or failed, it
/// drops the connection, which hyper then closes: a half-read exchange is never reused.
pub struct PoolReturn<B> {
    inner: Pin<Box<B>>,
    back: Option<(Upstream, Arc<UpstreamPool>)>,
}

impl<B: Body> PoolReturn<B> {
    /// `back`: the connection and its pool, or `None` when it must not be reused (`Connection: close`, not
    /// HTTP/1.1).
    pub fn new(inner: B, back: Option<(Upstream, Arc<UpstreamPool>)>) -> PoolReturn<B> {
        let mut p = PoolReturn {
            inner: Box::pin(inner),
            back,
        };
        if p.inner.is_end_stream() {
            p.give_back();
        }
        p
    }

    fn give_back(&mut self) {
        if let Some((s, pool)) = self.back.take() {
            pool.put(s);
        }
    }
}

impl<B> Body for PoolReturn<B>
where
    B: Body<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                this.give_back();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(f))) => {
                if this.inner.is_end_stream() {
                    this.give_back();
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.back = None;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Whether the upstream connection may carry another request after this response.
fn reusable<B>(resp: &Response<B>) -> bool {
    resp.version() == Version::HTTP_11 && !connection_tokens(resp.headers()).iter().any(|t| t == "close")
}

/// What every connection shares.
struct Shared {
    cfg: Config,
    pool: Arc<UpstreamPool>,
    rate: RateLimiter,
    refusals: RefusalLog,
}

impl Shared {
    fn log(&self, msg: &str) {
        eprintln!("{}: {msg}", self.cfg.log_name);
    }

    fn err(&self, status: StatusCode, kind: &str, msg: &str) -> Response<RespBody> {
        error_response(&self.cfg.error_prefix, status, kind, msg)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Serving

/// A path for the log: printable ASCII only, at most 160 bytes (never the query: it may carry `?key=`).
fn loggable(p: &str) -> String {
    p.bytes()
        .take(160)
        .map(|b| if (0x21..0x7f).contains(&b) { b as char } else { '?' })
        .collect()
}

/// An error and its sources for the log, `: `-joined: printable ASCII and spaces only, at most 240 bytes.
fn loggable_err(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s.bytes()
        .take(240)
        .map(|b| if (0x20..0x7f).contains(&b) { b as char } else { '?' })
        .collect()
}

pub fn set_keepalive(tcp: &TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = tcp.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, v: libc::c_int| {
        // SAFETY: a valid socket fd and a pointer to a c_int of the size passed.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&v as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    {
        set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, KEEPALIVE_IDLE_S);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, KEEPALIVE_INTVL_S);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_CNT);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (KEEPALIVE_IDLE_S, KEEPALIVE_INTVL_S, KEEPALIVE_CNT);
}

/// Answer an over-limit connection without parsing it: a canned response, then close (bounded in time).
async fn refuse(mut tcp: TcpStream, prefix: &str, status: StatusCode, kind: &str, msg: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = json_error(prefix, kind, msg);
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        body.len()
    );
    let _ = tokio::time::timeout(REFUSE_TIMEOUT, async {
        tcp.write_all(head.as_bytes()).await?;
        tcp.write_all(body.as_bytes()).await?;
        tcp.shutdown().await?;
        // Read what the client sent until it closes, so the close is a FIN and not an RST that could discard
        // the answer before the client reads it.
        let mut buf = [0u8; 4096];
        let mut n = 0usize;
        loop {
            let r = tcp.read(&mut buf).await?;
            n += r;
            if r == 0 || n > 64 * 1024 {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
}

async fn stopped(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// Serve `listener` until `shutdown` resolves, then drain (see the module docs).
pub async fn serve<F: Future<Output = ()>>(listener: TcpListener, cfg: Config, shutdown: F) {
    let limits = Limits::new(cfg.max_conns, cfg.max_conns_per_ip);
    let shared = Arc::new(Shared {
        pool: UpstreamPool::new(&cfg),
        rate: RateLimiter::new(cfg.max_rps_per_ip, cfg.max_burst_per_ip),
        refusals: RefusalLog::new(REFUSAL_LOG_WINDOW, REFUSAL_LOG_MAX),
        cfg,
    });
    let housekeeping = {
        let sh = shared.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(HOUSEKEEPING_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let now = Instant::now();
                sh.pool.prune();
                sh.rate.sweep(now);
                let swept = sh.refusals.sweep(now);
                for (ip, kind, n) in swept.flushed {
                    sh.log(&format!(
                        "{} {ip}: {n} more {kind:?} refusal(s) suppressed (source quiet now)",
                        kind.status()
                    ));
                }
                if swept.untracked > 0 {
                    sh.log(&format!(
                        "{} refusal(s) from untracked sources suppressed (refusal log full)",
                        swept.untracked
                    ));
                }
            }
        })
    };
    let refusals = Arc::new(Semaphore::new(MAX_REFUSALS));
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => break,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning.
                    shared.log(&format!("accept: {e}"));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let ip = peer.ip();
        match limits.admit(ip) {
            Ok(guard) => {
                tokio::spawn(serve_conn(tcp, ip, guard, shared.clone(), stop_rx.clone()));
            }
            Err(over) => {
                let (status, kind, msg, refusal) = match over {
                    Over::PerIp => (
                        StatusCode::TOO_MANY_REQUESTS,
                        "too_many_connections",
                        "too many connections from this sandbox",
                        Refusal::TooManyConnections,
                    ),
                    Over::Global => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "overloaded",
                        "too many connections from all sandboxes",
                        Refusal::Overloaded,
                    ),
                };
                if let Some(n) = shared.refusals.note(ip, refusal, Instant::now()) {
                    shared.log(&format!(
                        "{} {ip}: connection refused ({msg}){}",
                        status.as_u16(),
                        suppressed_note(n)
                    ));
                }
                if let Ok(p) = refusals.clone().try_acquire_owned() {
                    let sh = shared.clone();
                    tokio::spawn(async move {
                        refuse(tcp, &sh.cfg.error_prefix, status, kind, msg).await;
                        drop(p);
                    });
                }
            }
        }
    }
    drop(listener);
    let _ = stop_tx.send(true);
    let deadline = tokio::time::Instant::now() + shared.cfg.drain_timeout;
    while limits.active() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if limits.active() > 0 {
        shared.log(&format!(
            "drain timeout: closing {} connection(s) still open",
            limits.active()
        ));
    }
    housekeeping.abort();
}

async fn serve_conn(
    tcp: TcpStream,
    peer: IpAddr,
    guard: ConnGuard,
    sh: Arc<Shared>,
    stop: watch::Receiver<bool>,
) {
    let _guard = guard;
    let _ = tcp.set_nodelay(true);
    set_keepalive(&tcp);
    let svc_sh = sh.clone();
    let svc = hyper::service::service_fn(move |req| {
        let sh = svc_sh.clone();
        async move { Ok::<_, Infallible>(handle(req, peer, sh).await) }
    });
    // hyper's default half_close(false): a client EOF while its request is in flight means the client is gone, so
    // the request (and its upstream connection) is dropped at once instead of running to the end (#606 P2-2).
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(sh.cfg.header_timeout)
        .max_buf_size(MAX_BUF)
        .serve_connection(TokioIo::new(tcp), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = stopped(stop) => {}
    }
    // Finish the response in flight, then close.
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
}

fn dial_error(e: DialError, sh: &Shared, peer: IpAddr) -> Response<RespBody> {
    let (upstream, label) = (sh.cfg.upstream, &sh.cfg.upstream_label);
    match e {
        DialError::Connect(e) => {
            sh.log(&format!("502 {peer}: upstream {upstream}: {e}"));
            sh.err(
                StatusCode::BAD_GATEWAY,
                "upstream_unavailable",
                &format!("{label} is not reachable"),
            )
        }
        DialError::Timeout => {
            sh.log(&format!("504 {peer}: upstream {upstream}: connect timeout"));
            sh.err(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                &format!("{label} did not answer"),
            )
        }
        DialError::Handshake(e) => {
            sh.log(&format!("502 {peer}: upstream {upstream} handshake: {e}"));
            sh.err(
                StatusCode::BAD_GATEWAY,
                "upstream_unavailable",
                &format!("{label} is not reachable"),
            )
        }
    }
}

/// One request: allow-list, size, rate, sanitize, a pooled upstream connection, stream the answer back.
async fn handle(mut req: Request<Incoming>, peer: IpAddr, sh: Arc<Shared>) -> Response<RespBody> {
    let cfg = &sh.cfg;
    if let Err(why) = check_request(&req, &cfg.routes) {
        if let Some(n) = sh.refusals.note(peer, Refusal::Forbidden, Instant::now()) {
            sh.log(&format!(
                "403 {peer} {} {}: {why}{}",
                loggable(req.method().as_str()),
                loggable(req.uri().path()),
                suppressed_note(n)
            ));
        }
        return sh.err(
            StatusCode::FORBIDDEN,
            "forbidden",
            "this endpoint is not available to sandboxes",
        );
    }
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > cfg.max_body) {
        return sh.err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "request body too large",
        );
    }
    // Before any upstream work: one source cannot flood the upstream (or the host's ports to it).
    let now = Instant::now();
    if sh.rate.check(peer, now) == Rate::Limited {
        if let Some(n) = sh.refusals.note(peer, Refusal::RateLimited, now) {
            sh.log(&format!(
                "429 {peer}: over {} requests/s (burst {}); refusing until it slows{}",
                cfg.max_rps_per_ip,
                cfg.max_burst_per_ip,
                suppressed_note(n)
            ));
        }
        let mut r = sh.err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests from this sandbox",
        );
        r.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return r;
    }
    sanitize_request(req.headers_mut(), cfg.upstream, &cfg.strip_headers);
    *req.version_mut() = Version::HTTP_11;
    // A bodiless GET can be sent again if a reused connection turns out closed (the upstream closed it as we sent).
    // Nothing with a body is ever resent: its body is gone.
    let resend = (req.method() == Method::GET && req.body().is_end_stream())
        .then(|| (req.uri().clone(), req.headers().clone()));
    // For the log lines below (the request is moved into the send): both clones are cheap (shared bytes).
    let (method, uri) = (req.method().clone(), req.uri().clone());
    let too_large = Arc::new(AtomicBool::new(false));
    let body_failed = Arc::new(AtomicBool::new(false));
    let (idle, max) = (cfg.idle_timeout, cfg.max_body);
    let (flag, failed) = (too_large.clone(), body_failed.clone());
    let req = req.map(move |b| {
        Guarded::new(b, idle)
            .limited(max, flag)
            .on_error(failed)
            .boxed_unsync()
    });
    let (mut sender, reused) = match sh.pool.checkout().await {
        Ok(x) => x,
        Err(e) => return dial_error(e, &sh, peer),
    };
    let mut sent = tokio::time::timeout(idle, sender.send_request(req)).await;
    let stale = matches!(&sent, Ok(Err(e)) if e.is_closed() || e.is_canceled() || e.is_incomplete_message());
    if reused && stale {
        if let Some((uri, headers)) = resend {
            sender = match sh.pool.dial().await {
                Ok(s) => s,
                Err(e) => return dial_error(e, &sh, peer),
            };
            let mut again = Request::new(
                Empty::<Bytes>::new()
                    .map_err(|e: Infallible| -> BoxError { match e {} })
                    .boxed_unsync(),
            );
            *again.method_mut() = Method::GET;
            *again.uri_mut() = uri;
            *again.version_mut() = Version::HTTP_11;
            *again.headers_mut() = headers;
            sent = tokio::time::timeout(idle, sender.send_request(again)).await;
        }
    }
    let resp = match sent {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            if too_large.load(Ordering::SeqCst) {
                return sh.err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request_too_large",
                    "request body too large",
                );
            }
            // The client's own body failed (malformed chunked framing, cut short, stalled): its fault, not
            // the upstream's, and one sandbox can cause it at will, so it is a refusal with a suppressed log line
            // (#618 Minor 1). Classified by the body's own guard, not `hyper::Error::is_user()`, which also covers
            // kinds that are not about the body (a dispatch task gone).
            if body_failed.load(Ordering::SeqCst) {
                if let Some(n) = sh.refusals.note(peer, Refusal::BadBody, Instant::now()) {
                    sh.log(&format!(
                        "400 {peer} {} {}: request body failed: {}{}",
                        loggable(method.as_str()),
                        loggable(uri.path()),
                        loggable_err(&e),
                        suppressed_note(n)
                    ));
                }
                return sh.err(
                    StatusCode::BAD_REQUEST,
                    "bad_body",
                    "the request body could not be read (malformed, cut short or stalled)",
                );
            }
            sh.log(&format!(
                "502 {peer} {} {}: upstream request: {}",
                loggable(method.as_str()),
                loggable(uri.path()),
                loggable_err(&e)
            ));
            return sh.err(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                &format!("{} request failed", cfg.upstream_label),
            );
        }
        Err(_) => {
            sh.log(&format!(
                "504 {peer} {} {}: upstream: no response head within the idle timeout",
                loggable(method.as_str()),
                loggable(uri.path())
            ));
            return sh.err(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                &format!("{} did not answer", cfg.upstream_label),
            );
        }
    };
    if resp.status().is_informational() {
        return sh.err(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "unexpected interim response",
        );
    }
    // Decided on the upstream's own headers, before the hop-by-hop ones (Connection among them) are stripped.
    let back = reusable(&resp).then(|| (sender, sh.pool.clone()));
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(
        parts,
        PoolReturn::new(Guarded::new(body, idle), back).boxed_unsync(),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// systemd socket activation

/// The listener systemd passed (`LISTEN_PID` = this process, `LISTEN_FDS=1`, fd 3: a listening `AF_INET` stream
/// socket); `Ok(None)` when no socket was passed. The variables are removed so no child could inherit them.
pub fn listen_fd() -> Result<Option<std::net::TcpListener>, String> {
    let pid = std::env::var("LISTEN_PID").ok();
    let fds = std::env::var("LISTEN_FDS").ok();
    let (pid, fds) = match (pid, fds) {
        (None, None) => return Ok(None),
        (Some(p), Some(n)) => (p, n),
        _ => return Err("LISTEN_PID and LISTEN_FDS must be set together".into()),
    };
    if pid.parse::<u32>().ok() != Some(std::process::id()) {
        return Err(format!("LISTEN_PID={pid} is not this process"));
    }
    if fds != "1" {
        return Err(format!("LISTEN_FDS={fds}: exactly one socket expected"));
    }
    for v in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(v);
    }
    const FD: libc::c_int = 3;
    // SAFETY: plain syscalls on fd 3 with correctly sized out-parameters.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(FD, &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err("fd 3 is not a socket".into());
        }
        let opt = |name: libc::c_int| -> Option<libc::c_int> {
            let mut v: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = libc::getsockopt(
                FD,
                libc::SOL_SOCKET,
                name,
                (&mut v as *mut libc::c_int).cast(),
                &mut len,
            );
            (rc == 0).then_some(v)
        };
        if opt(libc::SO_TYPE) != Some(libc::SOCK_STREAM) {
            return Err("fd 3 is not a stream socket".into());
        }
        if opt(libc::SO_ACCEPTCONN) != Some(1) {
            return Err("fd 3 is not listening".into());
        }
        #[cfg(target_os = "linux")]
        let inet = opt(libc::SO_DOMAIN) == Some(libc::AF_INET);
        #[cfg(not(target_os = "linux"))]
        let inet = true;
        if !inet {
            return Err("fd 3 is not an AF_INET socket".into());
        }
        libc::fcntl(FD, libc::F_SETFD, libc::FD_CLOEXEC);
        use std::os::fd::FromRawFd;
        Ok(Some(std::net::TcpListener::from_raw_fd(FD)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(m: &str, target: &str) -> Request<()> {
        Request::builder().method(m).uri(target).body(()).unwrap()
    }

    #[test]
    fn allow_list_is_exact() {
        for (m, p) in [
            ("GET", "/healthz"),
            ("GET", "/v1/models"),
            ("GET", "/v1/capabilities"),
            ("GET", "/v1beta/models"),
            ("POST", "/v1/chat/completions"),
            ("POST", "/v1/responses"),
            ("POST", "/v1/responses/compact"),
            ("POST", "/v1/messages"),
            ("POST", "/v1/messages/count_tokens"),
            ("POST", "/v1/images/generations"),
            ("POST", "/v1beta/models/gemini-2.5-pro:generateContent"),
            ("POST", "/v1beta/models/gemini-2.5-flash:streamGenerateContent"),
            ("POST", "/v1beta/models/gemini_x-1.0:countTokens"),
            ("POST", "/v1/models/gemini-3-pro-preview:generateContent"),
        ] {
            assert!(
                check_request(&req(m, p), &Routes::Inference).is_ok(),
                "{m} {p} must be allowed"
            );
        }
        for (m, p) in [
            ("GET", "/"),
            ("GET", "/api/accounts"),
            ("GET", "/api/auth/status"),
            ("GET", "/api/providers"),
            ("POST", "/acp"),
            ("GET", "/acp"),
            ("POST", "/mcp"),
            ("POST", "/v1/grants/antigravity"),
            ("GET", "/v1/models/gpt-5"),
            ("GET", "/v1/models/"),
            ("HEAD", "/v1/models"),
            ("OPTIONS", "/v1/models"),
            ("PUT", "/v1/models"),
            ("DELETE", "/v1/models"),
            ("GET", "/v1/chat/completions"),
            ("POST", "/v1/models"),
            ("POST", "/v1/chat/completions/"),
            ("POST", "/V1/chat/completions"),
            ("POST", "/v1beta/models/gemini:deleteModel"),
            ("POST", "/v1beta/models/gemini"),
            ("POST", "/v1beta/models/:generateContent"),
            ("POST", "/v1beta/models/a:b:generateContent"),
            ("POST", "/v1beta/models/a/b:generateContent"),
            ("POST", "/v1beta/models/a..b:generateContent"),
            ("POST", "/v1beta/models/..:generateContent"),
            ("POST", "/v1beta/models/a%2fb:generateContent"),
            ("POST", "/v1beta/models/a b:generateContent"),
            ("POST", "/v2/models/a:generateContent"),
        ] {
            if let Ok(r) = Request::builder().method(m).uri(p).body(()) {
                assert!(
                    check_request(&r, &Routes::Inference).is_err(),
                    "{m} {p} must be refused"
                );
            }
        }
        // The query never matters to the allow-list.
        assert!(check_request(
            &req("GET", "/v1beta/models?key=abc&pageSize=5"),
            &Routes::Inference
        )
        .is_ok());
        assert!(check_request(
            &req("POST", "/v1beta/models/gemini:streamGenerateContent?alt=sse"),
            &Routes::Inference
        )
        .is_ok());
    }

    #[test]
    fn model_names() {
        assert!(valid_model("gemini-2.5-pro"));
        assert!(valid_model(&"a".repeat(128)));
        assert!(!valid_model(&"a".repeat(129)));
        assert!(!valid_model(""));
        assert!(!valid_model("a..b"));
        assert!(!valid_model("a/b"));
        assert!(!valid_model("a%2e"));
        assert!(!valid_model("models:x"));
        // P2-12: a lone `.` is a path segment of its own, not a model name.
        assert!(!valid_model("."));
        assert!(valid_model(".a") && valid_model("a.") && valid_model("a.b"));
        for p in ["/v1beta/models/.:generateContent", "/v1/models/.:countTokens"] {
            assert!(
                check_request(&req("POST", p), &Routes::Inference).is_err(),
                "{p} must be refused"
            );
        }
    }

    #[test]
    fn traversal_and_odd_targets_are_refused_with_a_reason() {
        let why = |m: &str, t: &str| check_request(&req(m, t), &Routes::Inference).unwrap_err();
        assert_eq!(why("GET", "/v1/models/../../api/accounts"), "dot-dot in the path");
        assert_eq!(
            why("GET", "/v1/models/%2e%2e/api/accounts"),
            "percent-encoded / \\ . or NUL in the path"
        );
        assert_eq!(
            why("GET", "/v1/models%2F"),
            "percent-encoded / \\ . or NUL in the path"
        );
        assert_eq!(
            why("GET", "/v1/%5cmodels"),
            "percent-encoded / \\ . or NUL in the path"
        );
        assert_eq!(
            why("GET", "/v1/models%00"),
            "percent-encoded / \\ . or NUL in the path"
        );
        assert_eq!(why("GET", "//v1/models"), "empty path segment (//)");
        // P2-12: a lone `.` segment, inside or at the end, is never forwarded.
        for t in [
            "/v1/./models",
            "/./v1/models",
            "/v1/models/.",
            "/.",
            "/v1beta/models/./x:generateContent",
        ] {
            assert_eq!(why("POST", t), "dot path segment (/./)", "{t}");
        }
        // A dot inside a segment is an ordinary byte (model names carry them).
        assert!(check_path("/v1beta/models/gemini-2.5-pro:generateContent").is_ok());
        assert!(check_path("/v1/.well-known").is_ok() && check_path("/v1/a.").is_ok());
        assert_eq!(why("GET", "/v1\\models"), "backslash in the path");
        assert_eq!(
            why("GET", "http://198.51.100.10:8317/v1/models"),
            "not an origin-form request target"
        );
        assert_eq!(
            why("CONNECT", "198.51.100.10:8317"),
            "not an origin-form request target"
        );
        assert_eq!(why("GET", "/v1/messages/%41"), "not on the allow-list");
    }

    #[test]
    fn upgrades_are_refused() {
        for (k, v) in [
            ("upgrade", "websocket"),
            ("connection", "keep-alive, Upgrade"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("http2-settings", "AAMAAABkAAQAAP__"),
        ] {
            let r = Request::builder()
                .method("GET")
                .uri("/v1/models")
                .header(k, v)
                .body(())
                .unwrap();
            assert_eq!(
                check_request(&r, &Routes::Inference),
                Err("protocol upgrade (WebSocket / h2c)"),
                "{k}"
            );
        }
    }

    #[test]
    fn request_headers_are_sanitized() {
        let up: SocketAddrV4 = "198.51.100.10:8317".parse().unwrap();
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("host", "100.64.0.1:8317"),
            ("origin", "http://evil"),
            ("referer", "http://evil/x"),
            ("cookie", "portal=1"),
            ("forwarded", "for=1.2.3.4"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-host", "localhost"),
            ("x-real-ip", "127.0.0.1"),
            ("expect", "100-continue"),
            ("x-internal-flag", "1"),
            ("x-other-flag", "1"),
            ("connection", "keep-alive, x-drop-me"),
            ("keep-alive", "timeout=5"),
            ("x-drop-me", "1"),
            ("te", "trailers"),
            ("transfer-encoding", "chunked"),
            ("proxy-authorization", "Basic eA=="),
            ("authorization", "Bearer sk-keep"),
            ("x-api-key", "keep"),
            ("x-goog-api-key", "keep"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "x"),
            ("openai-organization", "o"),
            ("accept", "text/event-stream"),
            ("content-type", "application/json"),
            ("content-length", "12"),
            ("user-agent", "sdk/1"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        // Without extras the built-in list only: the configured headers are what drops the rest.
        let mut plain = h.clone();
        sanitize_request(&mut plain, up, &[]);
        assert!(plain.contains_key("x-internal-flag") && plain.contains_key("x-other-flag"));
        sanitize_request(
            &mut h,
            up,
            &[
                HeaderName::from_static("x-internal-flag"),
                HeaderName::from_static("x-other-flag"),
            ],
        );
        let mut names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "accept",
                "anthropic-beta",
                "anthropic-version",
                "authorization",
                "content-length",
                "content-type",
                "host",
                "openai-organization",
                "user-agent",
                "x-api-key",
                "x-goog-api-key"
            ]
        );
        assert_eq!(h.get_all(HOST).iter().count(), 1);
        assert_eq!(h[HOST], "198.51.100.10:8317");
        assert_eq!(h["authorization"], "Bearer sk-keep");
    }

    #[test]
    fn per_source_then_global_budget() {
        let l = Limits::new(3, 2);
        let a: IpAddr = "100.64.0.10".parse().unwrap();
        let b: IpAddr = "100.64.0.11".parse().unwrap();
        let g1 = l.admit(a).unwrap();
        let _g2 = l.admit(a).unwrap();
        assert_eq!(l.admit(a).err(), Some(Over::PerIp));
        let _g3 = l.admit(b).unwrap();
        assert_eq!(l.active(), 3);
        assert_eq!(l.admit(b).err(), Some(Over::Global));
        drop(g1);
        assert_eq!(l.active(), 2);
        let _g4 = l.admit(a).unwrap();
        assert_eq!(l.admit(a).err(), Some(Over::PerIp));
    }

    #[test]
    fn rate_per_source_is_a_token_bucket() {
        let r = RateLimiter::new(2, 3);
        let a: IpAddr = "100.64.0.10".parse().unwrap();
        let b: IpAddr = "100.64.0.11".parse().unwrap();
        let t = Instant::now();
        for _ in 0..3 {
            assert_eq!(r.check(a, t), Rate::Ok, "the burst");
        }
        assert_eq!(r.check(a, t), Rate::Limited);
        assert_eq!(r.check(a, t), Rate::Limited);
        assert_eq!(r.check(b, t), Rate::Ok, "another source has its own bucket");
        // 2 per second: one token after 0.5 s, then empty again.
        let t1 = t + Duration::from_millis(500);
        assert_eq!(r.check(a, t1), Rate::Ok);
        assert_eq!(r.check(a, t1), Rate::Limited);
        // Never more than the burst, however long the source was quiet.
        let t2 = t1 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(r.check(a, t2), Rate::Ok);
        }
        assert_eq!(r.check(a, t2), Rate::Limited);
        // Full buckets are forgotten: memory follows the busy sources only.
        assert_eq!(r.tracked(), 2);
        r.sweep(t2);
        assert_eq!(r.tracked(), 1, "b refilled long ago, a is empty");
        r.sweep(t2 + Duration::from_secs(2));
        assert_eq!(r.tracked(), 0);
        // 0 = no limit.
        let off = RateLimiter::new(0, 100);
        assert!((0..10_000).all(|_| off.check(a, t) == Rate::Ok));
        assert_eq!(off.tracked(), 0);
    }

    #[test]
    fn refusals_log_once_per_source_and_kind_per_window() {
        let w = Duration::from_secs(30);
        let l = RefusalLog::new(w, 16);
        let a: IpAddr = "100.64.0.10".parse().unwrap();
        let b: IpAddr = "100.64.0.11".parse().unwrap();
        let t = Instant::now();
        // A hammering source: the first refusal is logged, the rest of the window only counted.
        assert_eq!(l.note(a, Refusal::RateLimited, t), Some(0));
        for i in 1..=599u64 {
            let at = t + Duration::from_millis(i * 20);
            assert_eq!(l.note(a, Refusal::RateLimited, at), None);
        }
        // Kinds and sources are separate.
        assert_eq!(l.note(a, Refusal::Forbidden, t), Some(0));
        assert_eq!(l.note(a, Refusal::Forbidden, t), None);
        assert_eq!(l.note(b, Refusal::RateLimited, t), Some(0));
        // After the window, the next refusal is logged with the count suppressed since the previous line.
        let t1 = t + w;
        assert_eq!(l.note(a, Refusal::RateLimited, t1), Some(599));
        assert_eq!(l.note(a, Refusal::RateLimited, t1), None);
        assert_eq!(
            l.note(a, Refusal::RateLimited, t1 + w - Duration::from_millis(1)),
            None
        );
        assert_eq!(l.note(a, Refusal::RateLimited, t1 + w), Some(2));
        // One line per window however long it lasts: 1 line + 1 per further window.
        let l2 = RefusalLog::new(w, 16);
        let lines = (0..65_000u64)
            .filter(|i| {
                l2.note(a, Refusal::Forbidden, t + Duration::from_millis(*i))
                    .is_some()
            })
            .count();
        assert_eq!(lines, 3, "65 s of refusals, a 30 s window: lines at 0, 30, 60 s");
    }

    #[test]
    fn refusal_log_sweep_bounds_memory_and_flushes_counts() {
        let w = Duration::from_secs(30);
        let l = RefusalLog::new(w, 16);
        let a: IpAddr = "100.64.0.10".parse().unwrap();
        let b: IpAddr = "100.64.0.11".parse().unwrap();
        let c: IpAddr = "100.64.0.12".parse().unwrap();
        let t = Instant::now();
        // a: one refusal, nothing pending. b: refused on and on (pending). c: refused 3 more times, then quiet.
        l.note(a, Refusal::Forbidden, t);
        l.note(b, Refusal::RateLimited, t);
        l.note(c, Refusal::RateLimited, t);
        for i in 1..=3u64 {
            l.note(c, Refusal::RateLimited, t + Duration::from_secs(i));
        }
        assert_eq!(l.tracked(), 3);
        // Within the window nothing is forgotten.
        assert_eq!(l.sweep(t + Duration::from_secs(10)), Swept::default());
        assert_eq!(l.tracked(), 3);
        // b keeps being refused up to the sweep.
        let t1 = t + w + Duration::from_secs(1);
        for i in 0..10u64 {
            l.note(
                b,
                Refusal::RateLimited,
                t + Duration::from_secs(5) + Duration::from_secs(i * 2),
            );
        }
        l.note(b, Refusal::RateLimited, t + w - Duration::from_secs(1));
        // Window over: a (nothing pending) goes at once; b and c (pending, refused within a window) stay.
        assert_eq!(l.sweep(t1), Swept::default());
        assert_eq!(l.tracked(), 2);
        // c quiet for a window since its last refusal (t + 3 s): forgotten, its count reported.
        let s = l.sweep(t + Duration::from_secs(34));
        assert_eq!(s.flushed, vec![(c, Refusal::RateLimited, 3)]);
        assert_eq!(l.tracked(), 1);
        // b refused again after its window: logged with its count, and forgotten once quiet a window after that.
        assert_eq!(
            l.note(b, Refusal::RateLimited, t + Duration::from_secs(40)),
            Some(11)
        );
        assert_eq!(l.sweep(t + Duration::from_secs(71)), Swept::default());
        assert_eq!(l.tracked(), 0);
        // Bounded: past `max` pairs, new ones are only counted and reported by the next sweep.
        let small = RefusalLog::new(w, 2);
        assert_eq!(small.note(a, Refusal::Forbidden, t), Some(0));
        assert_eq!(small.note(b, Refusal::Forbidden, t), Some(0));
        assert_eq!(small.note(c, Refusal::Forbidden, t), None);
        assert_eq!(small.note(c, Refusal::RateLimited, t), None);
        assert_eq!(small.tracked(), 2);
        assert_eq!(small.sweep(t).untracked, 2);
        assert_eq!(small.sweep(t).untracked, 0);
        assert_eq!(small.sweep(t + w), Swept::default());
        assert_eq!(small.tracked(), 0);
        assert_eq!(small.note(c, Refusal::Forbidden, t + w), Some(0));
    }

    #[test]
    fn bad_bodies_are_a_refusal_kind_of_their_own() {
        // #618 Minor 1: one source sending malformed bodies at its full rate logs one line per window, separate from
        // its other kinds and from other sources, and every refusal is accounted for by the lines and their counts.
        let w = Duration::from_secs(30);
        let l = RefusalLog::new(w, 16);
        let a: IpAddr = "100.64.0.10".parse().unwrap();
        let b: IpAddr = "100.64.0.11".parse().unwrap();
        let t = Instant::now();
        assert_eq!(Refusal::BadBody.status(), 400);
        // 50/s for 40 s from a: 2,000 bad bodies.
        let mut lines = Vec::new();
        for i in 0..2_000u64 {
            if let Some(n) = l.note(a, Refusal::BadBody, t + Duration::from_millis(i * 20)) {
                lines.push(n);
            }
        }
        assert_eq!(
            lines,
            vec![0, 1_499],
            "lines at 0 s and 30 s, the second with the 1,499 suppressed"
        );
        // a's other kinds and b's bad bodies get their own first lines.
        assert_eq!(l.note(a, Refusal::Forbidden, t), Some(0));
        assert_eq!(l.note(b, Refusal::BadBody, t + Duration::from_secs(39)), Some(0));
        // Quiet a window after its last (39.98 s): the sweep flushes the rest of a's count.
        let s = l.sweep(t + Duration::from_secs(70));
        assert_eq!(s.flushed, vec![(a, Refusal::BadBody, 499)]);
        assert_eq!(lines.len() as u64 + lines.iter().sum::<u64>() + 499, 2_000);
    }

    #[test]
    fn error_chains_are_loggable() {
        #[derive(Debug)]
        struct E(&'static str, Option<Box<E>>);
        impl std::fmt::Display for E {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for E {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1.as_deref().map(|e| e as _)
            }
        }
        let e = E("outer", Some(Box::new(E("bad\nchunk", None))));
        assert_eq!(loggable_err(&e), "outer: bad?chunk");
        assert_eq!(loggable_err(&E("é", None)), "??");
        let long: &'static str = Box::leak("x".repeat(500).into_boxed_str());
        assert_eq!(loggable_err(&E(long, None)).len(), 240);
    }

    #[test]
    fn only_clean_http11_keep_alive_answers_are_reused() {
        let r = |v: Version, conn: Option<&'static str>| {
            let mut b = Response::builder().version(v);
            if let Some(c) = conn {
                b = b.header(CONNECTION, c);
            }
            reusable(&b.body(()).unwrap())
        };
        assert!(r(Version::HTTP_11, None));
        assert!(r(Version::HTTP_11, Some("keep-alive")));
        assert!(!r(Version::HTTP_11, Some("close")));
        assert!(!r(Version::HTTP_11, Some("x-hop, Close")));
        assert!(!r(Version::HTTP_10, None));
        assert!(!r(Version::HTTP_10, Some("keep-alive")));
    }

    #[test]
    fn log_lines_carry_no_control_bytes() {
        assert_eq!(loggable("/a\nb c"), "/a?b?c");
        assert_eq!(loggable(&"x".repeat(500)).len(), 160);
    }

    #[test]
    fn error_bodies_are_json() {
        let s = json_error(DEFAULT_ERROR_PREFIX, "forbidden", "x");
        assert_eq!(
            s,
            "{\"error\":{\"type\":\"forbidden\",\"message\":\"http-bridge: x\"}}"
        );
        // A configured prefix cannot break the JSON.
        let s = json_error("a \"b\" \\ c\n", "forbidden", "x");
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["error"]["message"], "a \"b\" \\ c\n: x");
        assert_eq!(v["error"]["type"], "forbidden");
    }
}
