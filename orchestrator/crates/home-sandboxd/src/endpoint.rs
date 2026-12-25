//! Phase 4 HTTPS endpoints: a sandbox's loopback service (`127.0.0.1:<port>` in the guest) on an HTTPS URL.
//!
//! * **Private** (`public: false`): one listener on `SBX_ENDPOINT_BIND` (Tailscale or loopback only) serves every
//!   private endpoint. Each gets a 256-bit random key, `https://<SBX_ENDPOINT_HOST>:<port>/?_token=<key>`; only the
//!   key's SHA-256 is looked up per request, and the key itself lives in memory alone (never on disk, never logged).
//!   A request without a known `_token` is `403` with an empty body. Only `_token` is stripped from the forwarded
//!   query: the path, every other parameter and every header (`Authorization`, `X-Sandbox-Token`, `Upgrade`,
//!   `Sec-WebSocket-*`) reach the guest unchanged, but for the proxy's cookie, a `Referer`'s `_token` and hop-by-hop
//!   headers (below).
//!
//!   **Session cookie** (so a browser preview's relative subresources and `curl -c/-b` jars work): each private
//!   endpoint also has a second, independent 256-bit `cookie_key`. A request with a valid `?_token=` gets (on every
//!   guest response but a `101`) `Set-Cookie: __Host-hsbx_ep=<cookie_key>; Path=/; HttpOnly; Secure; SameSite=Lax`,
//!   and a later request with no `_token` parameter is authenticated by exactly one exact-case `__Host-hsbx_ep`
//!   cookie instead. The two keys are domain-separated (a URL key is never a cookie, a cookie key never a URL key),
//!   a `_token` parameter always wins and fails closed (empty or unknown: `403`, never a cookie fallback), and a
//!   missing, empty, bare or repeated cookie is `403`. The cookie lives as long as the endpoint: it is forgotten
//!   with the URL key when the sandbox stops, and every request (keep-alive ones too) is authenticated afresh.
//!
//!   The cookie is host-scoped, so a browser profile holds **one private session at a time**: every private
//!   endpoint shares this listener's origin, and opening another private URL re-points the cookie (and so every
//!   open tab's later relative requests) to that endpoint. `SameSite=Lax` means top-level `GET` navigations from
//!   other sites carry it too; a preview inside a cross-site iframe gets no cookie.
//!
//!   **Cookie requests are same-origin only** (CSRF and cross-site WebSocket hijacking: every port of the host, the
//!   keyless public listeners included, is same-site with this one). A cookie-authenticated request is `403` when
//!   it has an `Origin` that is not exactly `https://` + its `Host` (one of each, same host in any case, same port
//!   with 443 as the default; `null` only with `Sec-Fetch-Site: same-origin`, as a same-origin request under
//!   `Referrer-Policy: no-referrer` sends it), or a `Sec-Fetch-Site` other than `same-origin` or `none`,
//!   unless it is `same-site` / `cross-site` on a top-level document navigation (`GET` or `HEAD`, `Sec-Fetch-Mode:
//!   navigate`, `Sec-Fetch-Dest: document`). A repeated `Origin` or `Sec-Fetch-*` header is `403`. A request with
//!   neither header (`curl`, non-browser clients) is let through; `?_token=` requests and public listeners are not
//!   checked. On the private listener, a request with a `Service-Worker` header is `403` (no guest page registers
//!   a worker over the shared origin to watch later `?_token=` navigations), and a request-target that is not in
//!   origin form (absolute form, `CONNECT host:port`, `OPTIONS *`) is `400`.
//! * **Cookie isolation** (both listeners, private and public): a browser sends a host's cookies to every port of
//!   it, so `__Host-hsbx_ep` (any case) is removed from every forwarded `Cookie` header, and a guest's own
//!   `Set-Cookie` for that name (any case, nameless `=__Host-hsbx_ep=...` too) is removed from every response,
//!   `101` included, as is any guest `Clear-Site-Data` (which would wipe the cookie). A `Cookie` header without the
//!   proxy's cookie is forwarded byte for byte; one that had it keeps the guest's other pairs in their order and
//!   bytes, re-joined with `; `. Every other guest `Set-Cookie` passes byte for byte.
//! * **`Referer` scrubbing** (both listeners): a page loaded at `/?_token=<key>` names that URL in the `Referer` of
//!   its own requests, so `_token` is removed from every forwarded `Referer`'s query (the rest of it is kept); a
//!   `Referer` that mentions `_token` but cannot be rewritten is not forwarded.
//! * **Public** (`public: true`, only for an `open` sandbox): a listener of its own on one port of
//!   `SBX_ENDPOINT_PUBLIC_PORT_START..=END`, on the same IP and certificate, with no key.
//!
//! Every request opens a fresh loopback tunnel into the guest (`TcpConnect` over vsock; nothing listening is `502`)
//! and is proxied with hyper's HTTP/1.1 client: plain requests stream both bodies; an `Upgrade` request (WebSocket)
//! that the guest answers `101` is spliced byte for byte (`copy_bidirectional`) until either side closes.
//! Hop-by-hop headers (`Keep-Alive`, `Proxy-*`, `TE`, `Trailer` and whatever `Connection` lists) are not forwarded;
//! an upgrade keeps exactly `Connection: upgrade` and its `Upgrade`.
//!
//! Budgets (#77 #2): the private listener serves at most [`MAX_PRIVATE_CONNS`] client connections and all public
//! listeners together [`MAX_PUBLIC_CONNS`] (over that, a connection is dropped at accept), and one sandbox has at
//! most [`MAX_SANDBOX_TUNNELS`] tunnels open at once (each is one of Firecracker's at most 1023 vsock connections
//! of that VM; over it, `503`). A tunnel's permit is held until its response body is done, and an upgraded
//! WebSocket carries both its sandbox permit and its connection's listener permit until it closes. Accepted sockets
//! get TCP keepalive (60 s idle, 15 s interval, 4 probes) so a peer that vanished is reaped.
//!
//! Endpoints are idempotent per `(sandbox, port, public)` (the same URL again) and live [`ENDPOINT_LIFETIME`]: they
//! are revoked the moment the sandbox stops, is killed, destroyed, reaped or crashes: the keys are forgotten, public
//! listeners are closed and every proxied request or WebSocket of that sandbox is aborted.
//!
//! **One endpoint can be revoked early** ([`Endpoints::revoke_port`]): its URL key and cookie key are forgotten (or
//! its public listener closed) and only what was admitted through it is aborted: requests still waiting for the guest
//! (`403`, never a session cookie), response bodies still streaming (their client connection is closed, so a cut body
//! never looks complete) and WebSockets. Every endpoint has a cancel channel of its own for that, beside its
//! sandbox's: the sandbox's other ports, the other visibility of the same port, other sandboxes and the private
//! listener itself are never touched. Opening it again makes new keys; the old ones stay `403`.
//!
//! The certificate is read through [`CertResolver`]: re-read when its file changes (checked at most every 60 s, on a
//! handshake) and at once on `SIGHUP`, so a `tailscale cert` renewal needs no restart and drops no VM or WebSocket.

use crate::config::Config;
use crate::vsock::{self, TunnelErr};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, COOKIE, HOST, ORIGIN, REFERER, SET_COOKIE, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = BoxBody<Bytes, BoxError>;

/// How often a handshake may re-stat the certificate files.
pub const CERT_RECHECK: Duration = Duration::from_secs(60);
/// TLS handshake and request-header deadlines of a client connection.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Client connections of the private listener at once (more are dropped at accept).
pub const MAX_PRIVATE_CONNS: usize = 1024;
/// Client connections of every public listener together at once: a keyless tailnet peer cannot take the private
/// listener's budget.
pub const MAX_PUBLIC_CONNS: usize = 256;
/// Tunnels into one sandbox at once (plain requests in flight and open WebSockets), well under Firecracker's 1023
/// vsock connections per VM, so exec, sync and a graceful stop always find one free.
pub const MAX_SANDBOX_TUNNELS: usize = 128;
/// TCP keepalive of accepted client sockets: first probe after 60 s idle, then every 15 s, dropped after 4 misses.
const KEEPALIVE_IDLE_S: libc::c_int = 60;
const KEEPALIVE_INTVL_S: libc::c_int = 15;
const KEEPALIVE_CNT: libc::c_int = 4;
/// The private endpoints' session cookie (`__Host-`: `Secure`, `Path=/`, host-only).
pub const SESSION_COOKIE_NAME: &str = "__Host-hsbx_ep";
/// How long every endpoint lives, as the API reports it: until its sandbox stops (or it is revoked before that).
pub const ENDPOINT_LIFETIME: &str = "until_stopped";

/// `(cert mtime, cert len, key mtime, key len)` of the files a certificate was loaded from.
type Stamp = (SystemTime, u64, SystemTime, u64);

struct CertState {
    key: Option<Arc<CertifiedKey>>,
    stamp: Option<Stamp>,
    checked: Instant,
}

/// The endpoint listener's certificate, reloaded from `SBX_ENDPOINT_CERT` / `SBX_ENDPOINT_KEY` when they change.
pub struct CertResolver {
    cert: PathBuf,
    key: PathBuf,
    state: RwLock<CertState>,
    /// One reload at a time (#77 #4): a SIGHUP and a 60 s recheck never interleave their reads of the two files.
    reload_lock: Mutex<()>,
}

impl fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertResolver({})", self.cert.display())
    }
}

fn stamp_of(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// Read a PEM chain and its private key (errors name the files, never their contents).
pub fn load_certified_key(cert: &Path, key: &Path) -> Result<CertifiedKey, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate in it", cert.display()));
    }
    let k = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let signer = rustls::crypto::ring::sign::any_supported_type(&k)
        .map_err(|e| format!("{}: unsupported private key: {e}", key.display()))?;
    let ck = CertifiedKey::new(certs, signer);
    // #77 #4: a key that is not the certificate's (read between the renewal's two renames) is never served.
    ck.keys_match()
        .map_err(|e| format!("{} does not belong to {}: {e}", key.display(), cert.display()))?;
    Ok(ck)
}

impl CertResolver {
    pub fn new(cert: PathBuf, key: PathBuf) -> CertResolver {
        let r = CertResolver {
            cert,
            key,
            state: RwLock::new(CertState {
                key: None,
                stamp: None,
                checked: Instant::now(),
            }),
            reload_lock: Mutex::new(()),
        };
        if let Err(e) = r.reload(true) {
            eprintln!("home-sandboxd: endpoint certificate not loaded yet: {e}");
        }
        r
    }

    fn stamp(&self) -> Option<Stamp> {
        let (cm, cl) = stamp_of(&self.cert)?;
        let (km, kl) = stamp_of(&self.key)?;
        Some((cm, cl, km, kl))
    }

    /// Load the files again when they changed since the last load (or always, with `force`). `Ok(true)` when a new
    /// certificate is now served; on an error the previous certificate stays.
    pub fn reload(&self, force: bool) -> Result<bool, String> {
        let _one = self.reload_lock.lock().unwrap_or_else(|p| p.into_inner());
        let stamp = self.stamp();
        {
            let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
            st.checked = Instant::now();
            if !force && st.key.is_some() && st.stamp == stamp {
                return Ok(false);
            }
        }
        let ck = load_certified_key(&self.cert, &self.key)?;
        let mut st = self.state.write().unwrap_or_else(|p| p.into_inner());
        st.key = Some(Arc::new(ck));
        st.stamp = stamp;
        Ok(true)
    }

    /// A certificate is loaded and can be served.
    pub fn ready(&self) -> bool {
        self.state.read().unwrap_or_else(|p| p.into_inner()).key.is_some()
    }

    /// The certificate served now (tests compare it before and after a reload).
    pub fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.state.read().unwrap_or_else(|p| p.into_inner()).key.clone()
    }

    fn maybe_recheck(&self) {
        // A reload already running (SIGHUP) serves this handshake the certificate it has: never wait in a handshake.
        if matches!(
            self.reload_lock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) {
            return;
        }
        let due = self
            .state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .checked
            .elapsed()
            >= CERT_RECHECK;
        if due {
            match self.reload(false) {
                Ok(true) => eprintln!("home-sandboxd: endpoint certificate reloaded (file changed)"),
                Ok(false) => {}
                Err(e) => {
                    eprintln!("home-sandboxd: endpoint certificate reload failed, keeping the old one: {e}")
                }
            }
        }
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.maybe_recheck();
        self.current()
    }
}

/// A private endpoint: its URL key and its session-cookie key (memory only, independent 256-bit keys) and their
/// SHA-256s.
struct Private {
    token: String,
    hash: [u8; 32],
    cookie_key: String,
    cookie_hash: [u8; 32],
    /// Aborts what this endpoint admitted, and nothing else.
    cancel: watch::Sender<bool>,
}

impl Private {
    fn new() -> Private {
        let token = new_token();
        let mut cookie_key = new_token();
        while cookie_key == token {
            cookie_key = new_token();
        }
        Private {
            hash: sha256(token.as_bytes()),
            cookie_hash: sha256(cookie_key.as_bytes()),
            token,
            cookie_key,
            cancel: watch::channel(false).0,
        }
    }
}

impl fmt::Debug for Private {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Private(<redacted>)")
    }
}

struct Public {
    port: u16,
    task: JoinHandle<()>,
    /// Aborts this listener's connections and what they carry, and nothing else.
    cancel: watch::Sender<bool>,
}

/// What a public listener serves: its endpoint, and that endpoint's own revocation (of this opening, never of a later
/// one of the same port).
#[derive(Clone)]
struct PublicTarget {
    key: (String, u16),
    port_cancel: watch::Receiver<bool>,
}

#[derive(Default)]
struct Registry {
    /// URL keys (`?_token=`) only.
    by_hash: HashMap<[u8; 32], (String, u16)>,
    /// Session-cookie keys (`__Host-hsbx_ep`) only: never looked up for a URL key, nor `by_hash` for a cookie.
    by_cookie_hash: HashMap<[u8; 32], (String, u16)>,
    private: HashMap<(String, u16), Private>,
    public: HashMap<(String, u16), Public>,
    /// One per sandbox with endpoints: dropping (or setting) it aborts every request proxied for it. Revoking one
    /// endpoint leaves it (and the tunnel budget) alone.
    cancel: HashMap<String, watch::Sender<bool>>,
    /// One per sandbox with endpoints: its tunnel budget (`MAX_SANDBOX_TUNNELS`), dropped on revoke.
    tunnels: HashMap<String, Arc<Semaphore>>,
}

/// An opened endpoint as the API answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub url: String,
    pub port: u16,
    pub public: bool,
}

/// Why an endpoint could not be opened.
#[derive(Debug, PartialEq, Eq)]
pub enum EpErr {
    /// No `SBX_ENDPOINT_HOST`, no listener, or no certificate loaded.
    Unconfigured(String),
    /// Every public port is taken.
    NoPort(String),
}

pub struct Endpoints {
    host: Option<String>,
    bind: SocketAddr,
    range: (u16, u16),
    run_dir: PathBuf,
    resolver: Option<Arc<CertResolver>>,
    acceptor: Option<TlsAcceptor>,
    /// The port the private listener really got (0 until it listens).
    private_port: AtomicU16,
    reg: Mutex<Registry>,
    /// Client connections of the private listener, and of every public listener together.
    private_conns: Arc<Semaphore>,
    public_conns: Arc<Semaphore>,
    /// Tunnels per sandbox (a sandbox's budget is made with the value of the moment it gets its first endpoint).
    sandbox_tunnels: AtomicUsize,
}

/// The connection and tunnel budgets of an [`Endpoints`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub private_conns: usize,
    pub public_conns: usize,
    pub sandbox_tunnels: usize,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps {
            private_conns: MAX_PRIVATE_CONNS,
            public_conns: MAX_PUBLIC_CONNS,
            sandbox_tunnels: MAX_SANDBOX_TUNNELS,
        }
    }
}

/// TCP keepalive on an accepted socket (errors ignored: the connection works without it).
fn set_keepalive(tcp: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = tcp.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, v: libc::c_int| {
        // SAFETY: setsockopt on a socket we own, with a c_int value of the right size.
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
}

/// Hop-by-hop headers that never reach the guest (RFC 9110 7.6.1), besides whatever `Connection` lists.
const HOP_BY_HOP: &[&str] = &[
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
];

/// Strip the hop-by-hop headers of a request before it is forwarded. `true` when it is an upgrade (an `Upgrade`
/// header and `upgrade` among the `Connection` tokens): it then keeps its `Upgrade` and exactly `Connection: upgrade`.
/// Otherwise `Connection` and `Upgrade` go too.
pub fn strip_hop_by_hop(h: &mut hyper::HeaderMap) -> bool {
    use hyper::header::{HeaderName, CONNECTION};
    let listed: Vec<String> = h
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let upgrade = h.contains_key(UPGRADE) && listed.iter().any(|t| t == "upgrade");
    for t in &listed {
        if t != "upgrade" {
            if let Ok(n) = HeaderName::from_bytes(t.as_bytes()) {
                h.remove(n);
            }
        }
    }
    for n in HOP_BY_HOP {
        h.remove(*n);
    }
    h.remove(CONNECTION);
    if upgrade {
        h.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        h.remove(UPGRADE);
    }
    upgrade
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// 32 bytes from the kernel CSPRNG, hex: a 256-bit key.
fn new_token() -> String {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom is readable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `_token` parameter of a private endpoint's request, as authentication reads it (its `Debug` never shows a
/// key).
#[derive(Clone, PartialEq, Eq)]
pub enum TokenParam {
    /// No parameter named exactly `_token`: the session cookie may authenticate.
    Absent,
    /// The first `_token` is empty or has no `=` (`?_token=`, `?_token`, `?_token=&_token=<key>`): `403`, never a
    /// cookie fallback.
    Empty,
    /// The first `_token`'s value.
    Value(String),
}

impl fmt::Debug for TokenParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenParam::Absent => f.write_str("Absent"),
            TokenParam::Empty => f.write_str("Empty"),
            TokenParam::Value(_) => f.write_str("Value(<redacted>)"),
        }
    }
}

/// The `_token` of a query and the query without it (every `_token` parameter is removed; the first counts). Every
/// other segment, empty ones included (`a=1&&b=2`), is kept as it was (#77 #12).
pub fn parse_token_query(query: &str) -> (TokenParam, Option<String>) {
    let mut token = TokenParam::Absent;
    let mut rest: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        let (name, value) = match pair.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (pair, None),
        };
        if name == "_token" {
            if token == TokenParam::Absent {
                token = match value {
                    Some(v) if !v.is_empty() => TokenParam::Value(v.to_string()),
                    _ => TokenParam::Empty,
                };
            }
        } else {
            rest.push(pair);
        }
    }
    let rest = rest.join("&");
    (token, (!rest.is_empty()).then_some(rest))
}

/// [`parse_token_query`] with an empty `_token` read as none. The first `_token` counts, so an empty or bare one is
/// never rescued by a later key: `_token&_token=<key>` and `_token=&_token=<key>` are `(None, None)`.
pub fn split_token(query: &str) -> (Option<String>, Option<String>) {
    let (token, rest) = parse_token_query(query);
    match token {
        TokenParam::Value(t) => (Some(t), rest),
        TokenParam::Absent | TokenParam::Empty => (None, rest),
    }
}

/// `b` without its leading and trailing spaces and tabs.
fn trim_ows(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t'))
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !matches!(c, b' ' | b'\t'))
        .map_or(start, |i| i + 1);
    &b[start..end]
}

/// The name of a cookie pair: its bytes before the first `=` (all of them without one), trimmed.
fn pair_name(pair: &[u8]) -> &[u8] {
    trim_ows(pair.iter().position(|&c| c == b'=').map_or(pair, |i| &pair[..i]))
}

/// `name` is the session cookie's in any case (what isolation strips; authentication wants the exact case).
fn is_session_name(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(SESSION_COOKIE_NAME.as_bytes())
}

fn cookie_pairs(v: &HeaderValue) -> impl Iterator<Item = &[u8]> {
    v.as_bytes().split(|&c| c == b';')
}

/// The value of the one exact-case `__Host-hsbx_ep` pair across every `Cookie` header, as raw bytes. `None` when
/// there is none, when it is empty or bare (no `=`), or when there is more than one (ambiguous: fail closed).
pub fn session_cookie(h: &hyper::HeaderMap) -> Option<Vec<u8>> {
    let mut seen = 0usize;
    let mut value: Option<&[u8]> = None;
    for v in h.get_all(COOKIE) {
        for pair in cookie_pairs(v) {
            if pair_name(pair) != SESSION_COOKIE_NAME.as_bytes() {
                continue;
            }
            seen += 1;
            value = pair
                .iter()
                .position(|&c| c == b'=')
                .map(|i| trim_ows(&pair[i + 1..]));
        }
    }
    match (seen, value) {
        (1, Some(v)) if !v.is_empty() => Some(v.to_vec()),
        _ => None,
    }
}

/// Remove every `__Host-hsbx_ep` pair (any case) from every `Cookie` header before a request reaches a guest. The
/// other pairs keep their bytes and order (a changed header is joined again with `; `); a header left with no pair
/// is removed. Without such a pair nothing changes and nothing is allocated.
pub fn strip_session_cookie(h: &mut hyper::HeaderMap) {
    let has = |v: &HeaderValue| cookie_pairs(v).any(|p| is_session_name(pair_name(p)));
    if !h.get_all(COOKIE).iter().any(has) {
        return;
    }
    let kept: Vec<HeaderValue> = h
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| {
            if !has(v) {
                return Some(v.clone());
            }
            let pairs: Vec<&[u8]> = cookie_pairs(v)
                .map(trim_ows)
                .filter(|p| !p.is_empty() && !is_session_name(pair_name(p)))
                .collect();
            if pairs.is_empty() {
                return None;
            }
            // The bytes came from a valid header value; were they ever refused, the header is dropped, not leaked.
            HeaderValue::from_bytes(&pairs.join(&b"; "[..])).ok()
        })
        .collect();
    h.remove(COOKIE);
    for v in kept {
        h.append(COOKIE, v);
    }
}

/// A `Set-Cookie` value sets the session cookie (any case): its name (before its first `;`, then before its first
/// `=`, trimmed) is it, or the name is empty and what follows the `=` is named it (`=__Host-hsbx_ep=<v>`, which a
/// client without the nameless-cookie prefix rule would store as the session cookie).
fn sets_session_cookie(v: &HeaderValue) -> bool {
    let first = v.as_bytes().split(|&c| c == b';').next().unwrap_or_default();
    let name = pair_name(first);
    if is_session_name(name) {
        return true;
    }
    name.is_empty()
        && first
            .iter()
            .position(|&c| c == b'=')
            .is_some_and(|i| is_session_name(pair_name(&first[i + 1..])))
}

/// Remove every guest `Set-Cookie` for `__Host-hsbx_ep` (any case) from a response; every other `Set-Cookie` stays
/// in its order and bytes. Without one nothing changes and nothing is allocated.
pub fn strip_session_set_cookie(h: &mut hyper::HeaderMap) {
    if !h.get_all(SET_COOKIE).iter().any(sets_session_cookie) {
        return;
    }
    let kept: Vec<HeaderValue> = h
        .get_all(SET_COOKIE)
        .iter()
        .filter(|v| !sets_session_cookie(v))
        .cloned()
        .collect();
    h.remove(SET_COOKIE);
    for v in kept {
        h.append(SET_COOKIE, v);
    }
}

/// `url` without its query's `_token` parameters (every other parameter, the path and the fragment are kept as they
/// were; a fragment that mentions `_token` goes too). `None` when it cannot be rebuilt.
fn scrub_url_token(url: &str) -> Option<String> {
    let (before, frag) = url.find('#').map_or((url, ""), |i| url.split_at(i));
    let frag = if frag.contains("_token") { "" } else { frag };
    let (prefix, rest) = match before.find('?') {
        Some(i) => (&before[..i], parse_token_query(&before[i + 1..]).1),
        None => (before, None),
    };
    let mut out = String::with_capacity(url.len());
    out.push_str(prefix);
    if let Some(r) = rest {
        out.push('?');
        out.push_str(&r);
    }
    out.push_str(frag);
    Some(out)
}

/// Remove `_token` from every forwarded `Referer` (a page loaded at `/?_token=<key>` names that URL in the `Referer` of
/// its own requests). A `Referer` that mentions `_token` and is not ASCII, or cannot be rebuilt, is dropped, never
/// forwarded. Without one that mentions `_token` nothing changes and nothing is allocated.
pub fn scrub_referer_token(h: &mut hyper::HeaderMap) {
    let mentions = |v: &HeaderValue| v.as_bytes().windows(6).any(|w| w == b"_token");
    if !h.get_all(REFERER).iter().any(mentions) {
        return;
    }
    let kept: Vec<HeaderValue> = h
        .get_all(REFERER)
        .iter()
        .filter_map(|v| {
            if !mentions(v) {
                return Some(v.clone());
            }
            let url = scrub_url_token(v.to_str().ok()?)?;
            HeaderValue::from_str(&url).ok()
        })
        .collect();
    h.remove(REFERER);
    for v in kept {
        h.append(REFERER, v);
    }
}

/// The one value of header `name`, visible ASCII: `Ok(None)` without one, `Err` when it is repeated or not ASCII.
fn one_header<'a>(h: &'a hyper::HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut all = h.get_all(name).iter();
    let Some(v) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err(());
    }
    v.to_str().map(Some).map_err(|_| ())
}

/// An `authority` (`host[:port]`, an IPv6 literal in brackets) as `(host in lower case, port or 443)`. `None` for
/// anything else: userinfo, a path, query or fragment, whitespace, an empty host or a bad port.
fn parse_authority(a: &str) -> Option<(String, u16)> {
    if a.is_empty()
        || a.bytes()
            .any(|c| !c.is_ascii_graphic() || matches!(c, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    let (host, port) = match a.strip_prefix('[') {
        Some(v6) => {
            let (addr, after) = v6.split_once(']')?;
            let addr: std::net::Ipv6Addr = addr.parse().ok()?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':')?),
            };
            (format!("[{addr}]"), port)
        }
        None => {
            let (h, p) = a.split_once(':').map_or((a, None), |(h, p)| (h, Some(p)));
            if h.is_empty() || h.contains(['[', ']']) {
                return None;
            }
            (h.to_ascii_lowercase(), p)
        }
    };
    let port = match port {
        None => 443,
        Some(p) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) => {
            p.parse().ok()?
        }
        Some(_) => return None,
    };
    Some((host, port))
}

/// A cookie-authenticated request comes from the endpoint's own origin, or is a top-level navigation (CSRF and
/// cross-site WebSocket hijacking: every port of the host is same-site with this one, so `SameSite` alone does not
/// keep other ports' pages from using the cookie):
/// * an `Origin` must be exactly one, `https://` + the one `Host`'s authority (host in any case, 443 by default),
///   or exactly `null` with exactly one `Sec-Fetch-Site: same-origin` (a same-origin request under
///   `Referrer-Policy: no-referrer`);
/// * a `Sec-Fetch-Site` must be exactly one, `same-origin` or `none`; `same-site` and `cross-site` only on a `GET` or
///   `HEAD` with exactly one `Sec-Fetch-Mode: navigate` and one `Sec-Fetch-Dest: document`;
/// * with neither header (`curl`, non-browser clients) it is allowed.
pub fn cookie_request_allowed(method: &Method, h: &hyper::HeaderMap) -> bool {
    let sfs = one_header(h, "sec-fetch-site");
    if h.contains_key(ORIGIN) {
        let origin = one_header(h, ORIGIN.as_str());
        // A same-origin request whose `Referrer-Policy` is `no-referrer` serializes its `Origin` as `null`.
        let null_same_origin = origin == Ok(Some("null")) && sfs == Ok(Some("same-origin"));
        if !null_same_origin {
            let origin = match origin {
                Ok(Some(o)) => o.strip_prefix("https://").and_then(parse_authority),
                _ => None,
            };
            let host = match one_header(h, HOST.as_str()) {
                Ok(Some(v)) => parse_authority(v),
                _ => None,
            };
            if origin.is_none() || origin != host {
                return false;
            }
        }
    }
    match sfs {
        Ok(None | Some("same-origin" | "none")) => true,
        Ok(Some("same-site" | "cross-site")) => {
            (method == Method::GET || method == Method::HEAD)
                && one_header(h, "sec-fetch-mode") == Ok(Some("navigate"))
                && one_header(h, "sec-fetch-dest") == Ok(Some("document"))
        }
        _ => false,
    }
}

/// The `Set-Cookie` that hands a browser an endpoint's session cookie.
fn session_set_cookie(cookie_key: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}={cookie_key}; Path=/; HttpOnly; Secure; SameSite=Lax"
    ))
    .ok()
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Empty::<Bytes>::new().map_err(|n| match n {}).boxed());
    *r.status_mut() = status;
    r.headers_mut()
        .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    r
}

/// Ends when what `rx` watches is revoked (the flag is set, or its sender is gone).
async fn revoked(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// The two revocations that end a request: its whole sandbox's, and its own endpoint's.
#[derive(Clone)]
struct Cancels {
    sandbox_cancel: watch::Receiver<bool>,
    endpoint_cancel: watch::Receiver<bool>,
}

impl Cancels {
    fn is_set(&self) -> bool {
        *self.sandbox_cancel.borrow() || *self.endpoint_cancel.borrow()
    }

    /// Ends when either is revoked.
    async fn revoked(self) {
        tokio::select! {
            _ = revoked(self.sandbox_cancel) => {}
            _ = revoked(self.endpoint_cancel) => {}
        }
    }
}

/// A plain response's body. It holds the request's tunnel permit until it has been sent (or the client went away), and
/// a body cut short by a revocation ends in an error: its tunnel closing would otherwise read as a complete body.
struct GuestBody {
    inner: Incoming,
    cancels: Cancels,
    _tunnel: OwnedSemaphorePermit,
    /// Dropped with the body: nothing is left to cut.
    _done: oneshot::Sender<()>,
}

impl hyper::body::Body for GuestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        Poll::Ready(match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
            None if self.cancels.is_set() => Some(Err("the endpoint was revoked".into())),
            f => f.map(|r| r.map_err(Into::into)),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Endpoints {
    pub fn new(cfg: &Config) -> Arc<Endpoints> {
        Endpoints::with_caps(cfg, Caps::default())
    }

    /// [`Endpoints::new`] with other budgets (tests).
    pub fn with_caps(cfg: &Config, caps: Caps) -> Arc<Endpoints> {
        let (resolver, acceptor) = match &cfg.endpoint_host {
            Some(_) => {
                let r = Arc::new(CertResolver::new(
                    cfg.endpoint_cert.clone(),
                    cfg.endpoint_key.clone(),
                ));
                // rustls 0.23.48 deprecates `ring`'s provider for lacking post-quantum key exchange; this listener is
                // reached only over Tailscale (WireGuard underneath) or loopback, and `ring` keeps the binary free of
                // C++/cmake-built crypto and of any extra shared library (`NEEDED` stays libgcc_s, libm, libc).
                #[allow(deprecated)]
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                match rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                {
                    Ok(b) => {
                        let mut sc = b.with_no_client_auth().with_cert_resolver(r.clone());
                        sc.alpn_protocols = vec![b"http/1.1".to_vec()];
                        (Some(r), Some(TlsAcceptor::from(Arc::new(sc))))
                    }
                    Err(e) => {
                        eprintln!("home-sandboxd: endpoint TLS setup failed: {e}");
                        (Some(r), None)
                    }
                }
            }
            None => (None, None),
        };
        Arc::new(Endpoints {
            host: cfg.endpoint_host.clone(),
            bind: cfg.endpoint_bind,
            range: (cfg.endpoint_public_port_start, cfg.endpoint_public_port_end),
            run_dir: cfg.run_dir.clone(),
            resolver,
            acceptor,
            private_port: AtomicU16::new(0),
            reg: Mutex::new(Registry::default()),
            private_conns: Arc::new(Semaphore::new(caps.private_conns)),
            public_conns: Arc::new(Semaphore::new(caps.public_conns)),
            sandbox_tunnels: AtomicUsize::new(caps.sandbox_tunnels.max(1)),
        })
    }

    /// The tunnel budget of sandboxes that get their first endpoint from now on (tests use a small one).
    pub fn set_sandbox_tunnel_cap(&self, n: usize) {
        self.sandbox_tunnels.store(n.max(1), Ordering::SeqCst);
    }

    /// Tunnels into `id` open now (tests).
    pub fn tunnels_in_use(&self, id: &str) -> usize {
        let reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        reg.tunnels.get(id).map_or(0, |s| {
            self.sandbox_tunnels
                .load(Ordering::SeqCst)
                .saturating_sub(s.available_permits())
        })
    }

    pub fn enabled(&self) -> bool {
        self.host.is_some() && self.acceptor.is_some()
    }

    pub fn resolver(&self) -> Option<&Arc<CertResolver>> {
        self.resolver.as_ref()
    }

    /// `SIGHUP`: read the certificate again now.
    pub fn reload_tls(&self) {
        if let Some(r) = &self.resolver {
            match r.reload(true) {
                Ok(_) => eprintln!("home-sandboxd: endpoint certificate reloaded (SIGHUP)"),
                Err(e) => {
                    eprintln!("home-sandboxd: endpoint certificate reload failed, keeping the old one: {e}")
                }
            }
        }
    }

    /// Endpoints open now: `(private, public)`.
    pub fn counts(&self) -> (usize, usize) {
        let r = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        (r.private.len(), r.public.len())
    }

    fn ready(&self) -> Result<&str, EpErr> {
        let host = self.host.as_deref().ok_or_else(|| {
            EpErr::Unconfigured("SBX_ENDPOINT_HOST is not set: this host serves no endpoints".into())
        })?;
        if self.acceptor.is_none() || self.private_port.load(Ordering::SeqCst) == 0 {
            return Err(EpErr::Unconfigured("the endpoint listener is not running".into()));
        }
        if !self.resolver.as_ref().is_some_and(|r| r.ready()) {
            return Err(EpErr::Unconfigured(
                "no TLS certificate is loaded (run host/install-endpoint-tls.sh)".into(),
            ));
        }
        Ok(host)
    }

    /// Open (or find again) the endpoint for guest `port` of sandbox `id`. The caller holds the sandbox's lock and has
    /// checked that it runs and that its inbound mode allows this.
    pub fn open(self: &Arc<Self>, id: &str, port: u16, public: bool) -> Result<Opened, EpErr> {
        let host = self.ready()?.to_string();
        let mut reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        reg.cancel
            .entry(id.to_string())
            .or_insert_with(|| watch::channel(false).0);
        let cap = self.sandbox_tunnels.load(Ordering::SeqCst);
        reg.tunnels
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(cap)));
        let key = (id.to_string(), port);
        if !public {
            let token = match reg.private.get(&key) {
                Some(p) => p.token.clone(),
                None => {
                    let p = Private::new();
                    let token = p.token.clone();
                    reg.by_hash.insert(p.hash, key.clone());
                    reg.by_cookie_hash.insert(p.cookie_hash, key.clone());
                    reg.private.insert(key, p);
                    token
                }
            };
            let ep_port = self.private_port.load(Ordering::SeqCst);
            return Ok(Opened {
                url: format!("https://{host}:{ep_port}/?_token={token}"),
                port,
                public: false,
            });
        }
        if let Some(p) = reg.public.get(&key) {
            return Ok(Opened {
                url: format!("https://{host}:{}", p.port),
                port,
                public: true,
            });
        }
        let taken: Vec<u16> = reg.public.values().map(|p| p.port).collect();
        let ip = self.bind.ip();
        let mut bound = None;
        for p in self.range.0..=self.range.1 {
            if taken.contains(&p) || p == self.private_port.load(Ordering::SeqCst) {
                continue;
            }
            if let Ok(l) = std::net::TcpListener::bind((ip, p)) {
                if l.set_nonblocking(true).is_ok() {
                    if let Ok(l) = TcpListener::from_std(l) {
                        bound = Some((p, l));
                        break;
                    }
                }
            }
        }
        let (pub_port, listener) = bound.ok_or_else(|| {
            EpErr::NoPort(format!(
                "every public endpoint port {}..={} is in use",
                self.range.0, self.range.1
            ))
        })?;
        let me = self.clone();
        let (cancel, port_cancel) = watch::channel(false);
        let target = PublicTarget {
            key: key.clone(),
            port_cancel,
        };
        let task = tokio::spawn(async move { me.accept_loop(listener, Some(target)).await });
        reg.public.insert(
            key,
            Public {
                port: pub_port,
                task,
                cancel,
            },
        );
        Ok(Opened {
            url: format!("https://{host}:{pub_port}"),
            port,
            public: true,
        })
    }

    /// Forget every endpoint of `id`, close its public listeners and abort everything proxied for it.
    pub fn revoke(&self, id: &str) {
        let mut reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        let keys: Vec<(String, u16)> = reg.private.keys().filter(|(i, _)| i == id).cloned().collect();
        for k in keys {
            if let Some(p) = reg.private.remove(&k) {
                reg.by_hash.remove(&p.hash);
                reg.by_cookie_hash.remove(&p.cookie_hash);
                let _ = p.cancel.send(true);
            }
        }
        let keys: Vec<(String, u16)> = reg.public.keys().filter(|(i, _)| i == id).cloned().collect();
        for k in keys {
            if let Some(p) = reg.public.remove(&k) {
                p.task.abort();
                let _ = p.cancel.send(true);
            }
        }
        if let Some(tx) = reg.cancel.remove(id) {
            let _ = tx.send(true);
        }
        if let Some(t) = reg.tunnels.remove(id) {
            t.close();
        }
    }

    /// Forget one endpoint of `id` and abort what it admitted: a private one's two keys, or a public one's listener.
    /// `false` when it was not open. Nothing else of the sandbox is touched (its other ports, the other visibility of
    /// this one, its cancel channel and its tunnel budget). The caller holds the sandbox's lock.
    pub fn revoke_port(&self, id: &str, port: u16, public: bool) -> bool {
        let key = (id.to_string(), port);
        let mut reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        if public {
            let Some(p) = reg.public.remove(&key) else {
                return false;
            };
            p.task.abort();
            let _ = p.cancel.send(true);
        } else {
            let Some(p) = reg.private.remove(&key) else {
                return false;
            };
            reg.by_hash.remove(&p.hash);
            reg.by_cookie_hash.remove(&p.cookie_hash);
            let _ = p.cancel.send(true);
        }
        true
    }

    /// Serve every private endpoint on `listener` (`SBX_ENDPOINT_BIND`; tests bind port 0). The port URLs carry is
    /// known before this returns.
    pub fn spawn_private(self: &Arc<Self>, listener: TcpListener) -> JoinHandle<()> {
        if let Ok(a) = listener.local_addr() {
            self.private_port.store(a.port(), Ordering::SeqCst);
        }
        let me = self.clone();
        tokio::spawn(async move { me.accept_loop(listener, None).await })
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener, target: Option<PublicTarget>) {
        let Some(acceptor) = self.acceptor.clone() else {
            return;
        };
        let budget = if target.is_some() {
            self.public_conns.clone()
        } else {
            self.private_conns.clone()
        };
        loop {
            let (tcp, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                continue; // over this listener's budget: drop it
            };
            let _ = tcp.set_nodelay(true);
            set_keepalive(&tcp);
            let me = self.clone();
            let (acceptor, target) = (acceptor.clone(), target.clone());
            tokio::spawn(async move {
                // The connection's permit: released when the connection ends, unless an upgraded WebSocket takes it
                // along (its splice outlives this task).
                let client = Client {
                    permit: Arc::new(Mutex::new(Some(permit))),
                    cut: Arc::new(Notify::new()),
                };
                let cut = client.cut.clone();
                // A public listener's connections end with its endpoint, or its sandbox's endpoints.
                let cancels = target.as_ref().map(|t| Cancels {
                    sandbox_cancel: me.subscribe(&t.key.0),
                    endpoint_cancel: t.port_cancel.clone(),
                });
                let serve = async move {
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(t)) => t,
                        _ => return,
                    };
                    let svc = hyper::service::service_fn(move |req| {
                        let (me, target, client) = (me.clone(), target.clone(), client.clone());
                        async move { Ok::<_, Infallible>(me.handle(req, target, client).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .serve_connection(TokioIo::new(tls), svc)
                        .with_upgrades()
                        .await;
                };
                let endpoint_revoked = async move {
                    match cancels {
                        Some(c) => c.revoked().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    _ = endpoint_revoked => {}
                    _ = cut.notified() => {}
                    _ = serve => {}
                }
            });
        }
    }

    /// A receiver that fires when `id`'s endpoints are revoked (at once when it has none).
    fn subscribe(&self, id: &str) -> watch::Receiver<bool> {
        let reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        match reg.cancel.get(id) {
            Some(tx) => tx.subscribe(),
            None => watch::channel(true).1,
        }
    }

    /// Under one lock: the endpoint `find` names (with its own revocation receiver), its sandbox's revocation receiver
    /// and tunnel budget (`None` when there is no such endpoint, or its sandbox is being revoked).
    fn admit(
        &self,
        find: impl FnOnce(&Registry) -> Option<((String, u16), watch::Receiver<bool>)>,
    ) -> Option<Admitted> {
        let reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
        let ((id, port), endpoint_cancel) = find(&reg)?;
        let sandbox_cancel = reg.cancel.get(&id)?.subscribe();
        let budget = reg.tunnels.get(&id)?.clone();
        Some(Admitted {
            id,
            port,
            cancels: Cancels {
                sandbox_cancel,
                endpoint_cancel,
            },
            budget,
        })
    }

    async fn handle(
        self: Arc<Self>,
        mut req: Request<Incoming>,
        target: Option<PublicTarget>,
        client: Client,
    ) -> Response<Body> {
        // The session cookie a valid `?_token=` hands out with the guest's response (private listener only).
        let mut mint: Option<HeaderValue> = None;
        let admitted = match target {
            // Still open, and as this listener opened it: a connection that outlives its endpoint for a moment is
            // never served by a later opening of the same port.
            Some(t) => self.admit(|reg| reg.public.contains_key(&t.key).then_some((t.key, t.port_cancel))),
            None => {
                // No guest page registers a Service Worker over the origin every private endpoint shares.
                if req.headers().contains_key("service-worker") {
                    return empty(StatusCode::FORBIDDEN);
                }
                // Origin form only: an absolute-form, authority-form or `*` target is never forwarded.
                let u = req.uri();
                if u.scheme().is_some() || u.authority().is_some() || !u.path().starts_with('/') {
                    return empty(StatusCode::BAD_REQUEST);
                }
                match parse_token_query(req.uri().query().unwrap_or("")) {
                    // An empty `_token` never falls back to a cookie.
                    (TokenParam::Empty, _) => return empty(StatusCode::FORBIDDEN),
                    (TokenParam::Value(token), rest) => {
                        // A URL key is looked up among URL keys only; its cookie key is read under the same lock.
                        let hash = sha256(token.as_bytes());
                        let mut cookie_key = None;
                        let found = self.admit(|reg| {
                            let k = reg.by_hash.get(&hash)?;
                            let p = reg.private.get(k)?;
                            cookie_key = Some(p.cookie_key.clone());
                            Some((k.clone(), p.cancel.subscribe()))
                        });
                        // An unknown `_token` never falls back to a cookie either.
                        let (Some(a), Some(cookie_key)) = (found, cookie_key) else {
                            return empty(StatusCode::FORBIDDEN);
                        };
                        // Forward exactly the path and the other parameters.
                        let pq = match rest {
                            Some(q) => format!("{}?{q}", req.uri().path()),
                            None => req.uri().path().to_string(),
                        };
                        match pq.parse() {
                            Ok(u) => *req.uri_mut() = u,
                            Err(_) => return empty(StatusCode::BAD_REQUEST),
                        }
                        mint = session_set_cookie(&cookie_key);
                        Some(a)
                    }
                    (TokenParam::Absent, _) => {
                        // The cookie only for the endpoint's own origin, or a top-level navigation (before
                        // `strip_hop_by_hop`, so a `Connection`-listed header still counts).
                        if !cookie_request_allowed(req.method(), req.headers()) {
                            return empty(StatusCode::FORBIDDEN);
                        }
                        // Exactly one exact-case session cookie, looked up among cookie keys only.
                        let Some(value) = session_cookie(req.headers()) else {
                            return empty(StatusCode::FORBIDDEN);
                        };
                        let hash = sha256(&value);
                        self.admit(|reg| {
                            let k = reg.by_cookie_hash.get(&hash)?;
                            Some((k.clone(), reg.private.get(k)?.cancel.subscribe()))
                        })
                    }
                }
            }
        };
        let Some(Admitted {
            id,
            port,
            cancels,
            budget,
        }) = admitted
        else {
            return empty(StatusCode::FORBIDDEN); // unknown, or revoked meanwhile
        };
        if cancels.is_set() {
            return empty(StatusCode::FORBIDDEN);
        }
        // Never hand the guest the proxy's cookie (a browser sends it to every port of the host), nor a URL key in
        // a `Referer`.
        strip_session_cookie(req.headers_mut());
        scrub_referer_token(req.headers_mut());
        // The sandbox's tunnel budget, before a vsock connection is spent: over it, 503.
        let Ok(tunnel_permit) = budget.try_acquire_owned() else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let upgrade = strip_hop_by_hop(req.headers_mut());
        let uds = self.run_dir.join(&id).join("vsock.sock");
        let client_up = upgrade.then(|| hyper::upgrade::on(&mut req));
        // `None`: the guest could not be reached, or did not answer.
        let guest = async {
            let stream = match vsock::tcp_tunnel(&uds, port).await {
                Ok(s) => s,
                Err(TunnelErr::Refused(_)) | Err(TunnelErr::Agent(_)) => return None,
            };
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake::<_, Incoming>(TokioIo::new(stream))
                .await
                .ok()?;
            let ended = cancels.clone().revoked();
            tokio::spawn(async move {
                tokio::select! {
                    _ = conn.with_upgrades() => {}
                    _ = ended => {}
                }
            });
            sender.send_request(req).await.ok()
        };
        // A dial, an upload or an answer that hangs never outlives the endpoint.
        let answered = tokio::select! {
            biased;
            _ = cancels.clone().revoked() => return empty(StatusCode::FORBIDDEN),
            r = guest => r,
        };
        let Some(mut resp) = answered else {
            return empty(if cancels.is_set() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_GATEWAY
            });
        };
        // A guest never sets (or overwrites, or clears) the proxy's cookie, `101` included.
        strip_session_set_cookie(resp.headers_mut());
        resp.headers_mut().remove("clear-site-data");
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_up) = client_up {
                let guest_up = hyper::upgrade::on(&mut resp);
                // The WebSocket keeps its sandbox tunnel and its client connection's listener permit until it closes.
                let conn_permit = client.permit.lock().unwrap_or_else(|p| p.into_inner()).take();
                tokio::spawn(async move {
                    let _permits = (tunnel_permit, conn_permit);
                    let splice = async {
                        let (Ok(c), Ok(g)) = tokio::join!(client_up, guest_up) else {
                            return;
                        };
                        let (mut c, mut g) = (TokioIo::new(c), TokioIo::new(g));
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut g).await;
                    };
                    tokio::select! {
                        _ = splice => {}
                        _ = cancels.revoked() => {}
                    }
                });
                return resp.map(|b| b.map_err(Into::into).boxed());
            }
        }
        // A `?_token=` request gets its session cookie with any final guest response (2xx, a redirect, a guest 4xx or
        // 5xx), appended after the guest's own cookies; never on a `101`, never once the endpoint (or its sandbox)
        // is revoked.
        if let Some(v) = mint {
            if !resp.status().is_informational() && !cancels.is_set() {
                resp.headers_mut().append(SET_COOKIE, v);
            }
        }
        // A revocation before the body has been sent closes the client's connection (HTTP/1.1: it carries nothing
        // else meanwhile), so a client that stopped reading cannot keep the tunnel's permit.
        let (body_done, done) = oneshot::channel();
        let ended = cancels.clone().revoked();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = done => {}
                _ = ended => client.cut.notify_one(),
            }
        });
        resp.map(|inner| {
            GuestBody {
                inner,
                cancels,
                _tunnel: tunnel_permit,
                _done: body_done,
            }
            .boxed()
        })
    }
}

/// What [`Endpoints::admit`] finds: the endpoint, its (and its sandbox's) revocation and its sandbox's tunnel budget.
struct Admitted {
    id: String,
    port: u16,
    cancels: Cancels,
    budget: Arc<Semaphore>,
}

/// What a client connection shares with its requests.
#[derive(Clone)]
struct Client {
    /// Its listener permit: an upgrade takes it along.
    permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    /// Closes the connection.
    cut: Arc<Notify>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_token_is_stripped() {
        assert_eq!(split_token("_token=abc"), (Some("abc".into()), None));
        // #77 #12: empty segments are the client's and stay.
        assert_eq!(split_token("a=1&&b=2"), (None, Some("a=1&&b=2".into())));
        assert_eq!(
            split_token("a=1&_token=k&&b=2&"),
            (Some("k".into()), Some("a=1&&b=2&".into()))
        );
        assert_eq!(
            split_token("a=1&_token=abc&b=2&_token=zzz"),
            (Some("abc".into()), Some("a=1&b=2".into()))
        );
        assert_eq!(
            split_token("x_token=1&_tokens=2"),
            (None, Some("x_token=1&_tokens=2".into()))
        );
        assert_eq!(split_token(""), (None, None));
        assert_eq!(split_token("_token="), (None, None));
        assert_eq!(split_token("_token"), (None, None));
        assert_eq!(split_token("_TOKEN=abc"), (None, Some("_TOKEN=abc".into())));
        // The first `_token` counts: a later key never rescues an empty or bare one (fail closed).
        assert_eq!(split_token("_token&_token=k"), (None, None));
        assert_eq!(split_token("_token=&_token=k"), (None, None));
    }

    #[test]
    fn hop_by_hop_headers_never_reach_the_guest() {
        use hyper::header::{HeaderName, CONNECTION};
        let mut h = hyper::HeaderMap::new();
        for (k, v) in [
            ("connection", "keep-alive, X-Drop-Me"),
            ("connection", "close"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic eA=="),
            ("proxy-connection", "keep-alive"),
            ("te", "trailers"),
            ("trailer", "x-t"),
            ("x-drop-me", "1"),
            ("upgrade", "websocket"),
            ("authorization", "Bearer keep"),
            ("x-sandbox-token", "s"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        assert!(!strip_hop_by_hop(&mut h), "no `upgrade` token: not an upgrade");
        let mut names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        names.sort();
        assert_eq!(names, ["authorization", "x-sandbox-token"]);
        // A WebSocket upgrade keeps exactly `Connection: upgrade` and its `Upgrade`, and still loses the rest.
        let mut h = hyper::HeaderMap::new();
        for (k, v) in [
            ("connection", "Upgrade, keep-alive, x-hop"),
            ("upgrade", "websocket"),
            ("x-hop", "1"),
            ("keep-alive", "5"),
            ("te", "trailers"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ] {
            h.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        assert!(strip_hop_by_hop(&mut h));
        assert_eq!(
            h.get_all(CONNECTION).iter().collect::<Vec<_>>(),
            [&HeaderValue::from_static("upgrade")]
        );
        let mut names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "connection",
                "sec-websocket-key",
                "sec-websocket-version",
                "upgrade"
            ]
        );
    }

    #[tokio::test]
    async fn accepted_sockets_get_tcp_keepalive() {
        use std::os::fd::AsRawFd;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let _c = tokio::net::TcpStream::connect(a).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        set_keepalive(&s);
        let get = |level: libc::c_int, name: libc::c_int| {
            let mut v: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: getsockopt into a c_int of the right size.
            let rc = unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    level,
                    name,
                    (&mut v as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            v
        };
        assert_eq!(get(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), KEEPALIVE_IDLE_S);
        assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), KEEPALIVE_INTVL_S);
        assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPCNT), KEEPALIVE_CNT);
    }

    #[test]
    fn tokens_are_256_bit_and_distinct() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_private_endpoint_has_two_independent_redacted_keys() {
        let p = Private::new();
        for k in [&p.token, &p.cookie_key] {
            assert_eq!(k.len(), 64);
            assert!(k.bytes().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(p.token, p.cookie_key);
        assert_eq!(p.hash, sha256(p.token.as_bytes()));
        assert_eq!(p.cookie_hash, sha256(p.cookie_key.as_bytes()));
        assert_ne!(p.hash, p.cookie_hash);
        let shown = format!("{p:?}");
        assert_eq!(shown, "Private(<redacted>)");
        assert!(!shown.contains(&p.token) && !shown.contains(&p.cookie_key));
        let q = Private::new();
        assert!(q.token != p.token && q.cookie_key != p.cookie_key);
    }

    /// [`Endpoints::revoke_port`] on the registry itself: exactly one `(sandbox, port, visibility)` goes, with both its
    /// keys and its own cancel channel; every other channel, the sandbox-wide one and the tunnel budget stay.
    #[tokio::test]
    async fn revoking_a_port_forgets_exactly_that_endpoint() {
        let e = crate::tests::env();
        let ep = &e.mgr.endpoints;
        let keys = [("sbx_a", 8931), ("sbx_a", 41932), ("sbx_b", 8931)].map(|(i, p)| (i.to_string(), p));
        let (mut private, mut public, mut whole) = (vec![], vec![], vec![]);
        {
            let mut reg = ep.reg.lock().unwrap();
            for id in ["sbx_a", "sbx_b"] {
                let tx = watch::channel(false).0;
                whole.push(tx.subscribe());
                reg.cancel.insert(id.into(), tx);
                reg.tunnels.insert(id.into(), Arc::new(Semaphore::new(4)));
            }
            for k in &keys {
                let p = Private::new();
                private.push(p.cancel.subscribe());
                reg.by_hash.insert(p.hash, k.clone());
                reg.by_cookie_hash.insert(p.cookie_hash, k.clone());
                reg.private.insert(k.clone(), p);
                let (cancel, rx) = watch::channel(false);
                public.push(rx);
                let task = tokio::spawn(std::future::pending());
                reg.public.insert(
                    k.clone(),
                    Public {
                        port: 1,
                        task,
                        cancel,
                    },
                );
            }
        }
        let set = |rx: &[watch::Receiver<bool>]| rx.iter().map(|r| *r.borrow()).collect::<Vec<_>>();
        assert!(!ep.revoke_port("sbx_a", 80, false) && !ep.revoke_port("sbx_c", 8931, true));
        assert!(ep.revoke_port("sbx_a", 8931, false));
        assert!(!ep.revoke_port("sbx_a", 8931, false), "already gone");
        assert_eq!(set(&private), [true, false, false]);
        assert_eq!(set(&public), [false; 3]);
        assert!(ep.revoke_port("sbx_a", 8931, true));
        assert_eq!(set(&private), [true, false, false]);
        assert_eq!(set(&public), [true, false, false]);
        assert_eq!(set(&whole), [false; 2]);
        {
            let reg = ep.reg.lock().unwrap();
            assert_eq!((reg.by_hash.len(), reg.by_cookie_hash.len()), (2, 2));
            assert!(!reg
                .by_hash
                .values()
                .chain(reg.by_cookie_hash.values())
                .any(|k| *k == keys[0]));
            assert_eq!((reg.cancel.len(), reg.tunnels.len()), (2, 2));
        }
        // The whole sandbox: its remaining endpoints' own channels too, never another sandbox's.
        ep.revoke("sbx_a");
        assert_eq!(set(&private), [true, true, false]);
        assert_eq!(set(&public), [true, true, false]);
        assert_eq!(set(&whole), [true, false]);
        assert_eq!(ep.counts(), (1, 1));
    }

    #[test]
    fn token_param_tells_absent_empty_and_value_apart() {
        use TokenParam::*;
        assert_eq!(parse_token_query(""), (Absent, None));
        assert_eq!(parse_token_query("a=1&&b=2"), (Absent, Some("a=1&&b=2".into())));
        assert_eq!(
            parse_token_query("_TOKEN=abc"),
            (Absent, Some("_TOKEN=abc".into()))
        );
        assert_eq!(parse_token_query("x_token=1&_tokens=2").0, Absent);
        assert_eq!(parse_token_query("_token="), (Empty, None));
        assert_eq!(parse_token_query("_token"), (Empty, None));
        assert_eq!(parse_token_query("a=1&_token"), (Empty, Some("a=1".into())));
        // The first `_token` counts: an empty one is never rescued by a later valid one.
        assert_eq!(parse_token_query("_token=&_token=valid"), (Empty, None));
        assert_eq!(parse_token_query("_token&_token=valid"), (Empty, None));
        assert_eq!(
            parse_token_query("a=1&_token=k&&b=2&"),
            (Value("k".into()), Some("a=1&&b=2&".into()))
        );
        assert_eq!(
            parse_token_query("_token=abc&_token="),
            (Value("abc".into()), None)
        );
        // Its `Debug` never shows a key.
        let shown = format!("{:?}", parse_token_query("_token=s3cr3t-key").0);
        assert_eq!(shown, "Value(<redacted>)");
        assert_eq!(format!("{Absent:?} {Empty:?}"), "Absent Empty");
    }

    fn cookies(vals: &[&[u8]]) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        for v in vals {
            h.append(COOKIE, HeaderValue::from_bytes(v).unwrap());
        }
        h.append("x-other", HeaderValue::from_static("keep"));
        h
    }

    fn cookie_vals(h: &hyper::HeaderMap) -> Vec<Vec<u8>> {
        h.get_all(COOKIE).iter().map(|v| v.as_bytes().to_vec()).collect()
    }

    #[test]
    fn the_session_cookie_is_read_exactly_once_and_never_reaches_the_guest() {
        let k: &[u8] = b"k1";
        // Alone: read, and the header goes entirely.
        let mut h = cookies(&[b"__Host-hsbx_ep=k1"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        strip_session_cookie(&mut h);
        assert!(h.get(COOKIE).is_none());
        assert_eq!(h.get("x-other").unwrap(), "keep");
        // Among guest cookies (whitespace around pairs and values).
        let mut h = cookies(&[b"a=1; __Host-hsbx_ep=k1; b=2"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        strip_session_cookie(&mut h);
        assert_eq!(cookie_vals(&h), [b"a=1; b=2".to_vec()]);
        let h = cookies(&[b"a=1;\t __Host-hsbx_ep = k1 ;b=2"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        // Several `Cookie` headers: the guest keeps every one of its cookies, header by header.
        let mut h = cookies(&[b"g1=x", b"__Host-hsbx_ep=k1; g2=y"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        strip_session_cookie(&mut h);
        assert_eq!(cookie_vals(&h), [b"g1=x".to_vec(), b"g2=y".to_vec()]);
        // Twice (one header or two): ambiguous, refused, and both stripped; the guest's own `g=1` stays.
        for (vals, left) in [
            (&[&b"__Host-hsbx_ep=k1; __Host-hsbx_ep=k1"[..]][..], &[][..]),
            (
                &[&b"__Host-hsbx_ep=k1"[..], &b"g=1; __Host-hsbx_ep=k2"[..]][..],
                &[&b"g=1"[..]][..],
            ),
            (
                &[&b"__Host-hsbx_ep=k1; g=1; __Host-hsbx_ep=k2"[..]][..],
                &[&b"g=1"[..]][..],
            ),
        ] {
            let mut h = cookies(vals);
            assert_eq!(session_cookie(&h), None);
            strip_session_cookie(&mut h);
            assert_eq!(cookie_vals(&h), left);
        }
        // Another case: not the session cookie for authentication, still never forwarded.
        let mut h = cookies(&[b"__host-hsbx_ep=k1; g=1", b"__HOST-HSBX_EP=k2"]);
        assert_eq!(session_cookie(&h), None);
        strip_session_cookie(&mut h);
        assert_eq!(cookie_vals(&h), [b"g=1".to_vec()]);
        // A wrong-case one beside the real one neither counts nor survives.
        let mut h = cookies(&[b"__host-hsbx_ep=evil; __Host-hsbx_ep=k1"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        strip_session_cookie(&mut h);
        assert!(h.get(COOKIE).is_none());
        // Empty or bare: refused, stripped.
        for v in [
            &b"__Host-hsbx_ep="[..],
            b"__Host-hsbx_ep",
            b"__Host-hsbx_ep=  ",
            b"g=1; __Host-hsbx_ep",
        ] {
            let mut h = cookies(&[v]);
            assert_eq!(session_cookie(&h), None, "{:?}", String::from_utf8_lossy(v));
            strip_session_cookie(&mut h);
            assert!(cookie_vals(&h).iter().all(|c| c == b"g=1"));
        }
        // Absent; names that only contain it are someone else's.
        let mut h = cookies(&[b"x__Host-hsbx_ep=1; __Host-hsbx_epx=2"]);
        assert_eq!(session_cookie(&h), None);
        strip_session_cookie(&mut h);
        assert_eq!(
            cookie_vals(&h),
            [b"x__Host-hsbx_ep=1; __Host-hsbx_epx=2".to_vec()]
        );
        // Opaque (non-UTF-8, obs-text) guest bytes survive losslessly, stripped or not.
        let raw: &[u8] = b"bin=\xff\xfe\x80; __Host-hsbx_ep=k1; t=\xe9t\xe9";
        let mut h = cookies(&[raw, b"o=\xc3\x28"]);
        assert_eq!(session_cookie(&h).as_deref(), Some(k));
        strip_session_cookie(&mut h);
        assert_eq!(
            cookie_vals(&h),
            [b"bin=\xff\xfe\x80; t=\xe9t\xe9".to_vec(), b"o=\xc3\x28".to_vec()]
        );
        // Nothing to strip: the headers stay byte for byte (no re-join of their spacing).
        let mut h = cookies(&[b"a=1;b=2 ;  c=3", b"d=4"]);
        strip_session_cookie(&mut h);
        assert_eq!(cookie_vals(&h), [b"a=1;b=2 ;  c=3".to_vec(), b"d=4".to_vec()]);
    }

    #[test]
    fn a_guest_never_sets_the_session_cookie() {
        let mut h = hyper::HeaderMap::new();
        for v in [
            &b"guest_sid=abc; Path=/"[..],
            b"__Host-hsbx_ep=evil; Path=/; Secure",
            b"  __host-hsbx_ep=evil",
            b"theme=\xffdark; HttpOnly",
            b"__HOST-HSBX_EP",
            b"\t__Host-hsbx_ep =x;Path=/",
            b"guest=ok",
            b"x__Host-hsbx_ep=keep",
            // Nameless: what follows the `=` names the cookie for a client without the nameless-prefix rule.
            b"=__Host-hsbx_ep=evil; Path=/; Max-Age=999999",
            b" = __host-hsbx_ep =x",
            b"=__Host-hsbx_ep",
            b"=nameless_guest=1",
            b"=x__Host-hsbx_ep=keep",
        ] {
            h.append(SET_COOKIE, HeaderValue::from_bytes(v).unwrap());
        }
        h.append("content-type", HeaderValue::from_static("text/html"));
        strip_session_set_cookie(&mut h);
        let left: Vec<&[u8]> = h.get_all(SET_COOKIE).iter().map(|v| v.as_bytes()).collect();
        assert_eq!(
            left,
            [
                &b"guest_sid=abc; Path=/"[..],
                b"theme=\xffdark; HttpOnly",
                b"guest=ok",
                b"x__Host-hsbx_ep=keep",
                b"=nameless_guest=1",
                b"=x__Host-hsbx_ep=keep",
            ]
        );
        assert_eq!(h.get("content-type").unwrap(), "text/html");
        // None to strip: untouched.
        let mut h = hyper::HeaderMap::new();
        h.append(SET_COOKIE, HeaderValue::from_static("a=1"));
        h.append(SET_COOKIE, HeaderValue::from_static("b=2"));
        strip_session_set_cookie(&mut h);
        assert_eq!(h.get_all(SET_COOKIE).iter().count(), 2);
        // The proxy's own cookie, exactly.
        assert_eq!(
            session_set_cookie("ab12").unwrap(),
            "__Host-hsbx_ep=ab12; Path=/; HttpOnly; Secure; SameSite=Lax"
        );
    }

    fn referers(vals: &[&[u8]]) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        for v in vals {
            h.append(REFERER, HeaderValue::from_bytes(v).unwrap());
        }
        h
    }

    fn referer_strs(h: &hyper::HeaderMap) -> Vec<String> {
        h.get_all(REFERER)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect()
    }

    #[test]
    fn a_forwarded_referer_never_carries_a_url_key() {
        let scrub = |v: &str| {
            let mut h = referers(&[v.as_bytes()]);
            scrub_referer_token(&mut h);
            referer_strs(&h)
        };
        let k = "ab".repeat(32);
        for (from, to) in [
            (
                format!("https://localhost:7443/?_token={k}"),
                "https://localhost:7443/",
            ),
            (
                format!("https://localhost:7443/p?a=1&_token={k}&b=2#h"),
                "https://localhost:7443/p?a=1&b=2#h",
            ),
            (
                format!("https://h:7443/p?_token={k}&_token=x&&c=3"),
                "https://h:7443/p?&c=3",
            ),
            (format!("https://h:7443/?_token=#x_token={k}"), "https://h:7443/"),
            // Only a fragment or the path mentions it: nothing to strip but a fragment naming it.
            (
                "https://h/docs/_token_guide?a=1".into(),
                "https://h/docs/_token_guide?a=1",
            ),
            (
                "https://h/p?x_token=1&_tokens=2".into(),
                "https://h/p?x_token=1&_tokens=2",
            ),
        ] {
            assert_eq!(scrub(&from), [to], "{from}");
        }
        // Untouched without `_token`, bytes and order alike (two headers too).
        let mut h = referers(&[b"https://h:1/a?b=c", b"https://other.example/x"]);
        scrub_referer_token(&mut h);
        assert_eq!(referer_strs(&h), ["https://h:1/a?b=c", "https://other.example/x"]);
        // Two headers, one with a key: only that one changes, in place.
        let mut h = referers(&[b"https://a/?q=1", format!("https://b/?_token={k}").as_bytes()]);
        scrub_referer_token(&mut h);
        assert_eq!(referer_strs(&h), ["https://a/?q=1", "https://b/"]);
        // Not ASCII and naming `_token`: dropped, never forwarded.
        let mut h = referers(&[b"https://h/\xff?_token=k", b"https://ok/"]);
        scrub_referer_token(&mut h);
        assert_eq!(referer_strs(&h), ["https://ok/"]);
    }

    fn req_headers(pairs: &[(&'static str, &str)]) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn authorities_parse_to_host_and_port() {
        for (a, want) in [
            ("localhost:7443", Some(("localhost", 7443))),
            ("LocalHost", Some(("localhost", 443))),
            ("h.example.net:443", Some(("h.example.net", 443))),
            ("[::1]:7443", Some(("[::1]", 7443))),
            ("[0:0::1]", Some(("[::1]", 443))),
            ("[FE80::A]:8", Some(("[fe80::a]", 8))),
            ("", None),
            ("h:", None),
            (":7443", None),
            ("h:99999", None),
            ("h:7443:1", None),
            ("h:+1", None),
            ("u@h:7443", None),
            ("h:7443/", None),
            ("h:7443/p", None),
            ("h?x", None),
            ("h#x", None),
            ("h 7443", None),
            ("::1", None),
            ("[::1", None),
            ("[::1]x", None),
            ("[nope]", None),
        ] {
            assert_eq!(parse_authority(a), want.map(|(h, p)| (h.to_string(), p)), "{a:?}");
        }
    }

    #[test]
    fn a_cookie_request_must_be_same_origin_or_a_top_level_navigation() {
        let (get, head, post) = (Method::GET, Method::HEAD, Method::POST);
        let host = ("host", "localhost:7443");
        let nav = [("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
        let allowed =
            |m: &Method, pairs: &[(&'static str, &str)]| cookie_request_allowed(m, &req_headers(pairs));
        // No browser headers: curl jars and non-browser clients.
        assert!(allowed(&get, &[host]));
        assert!(allowed(&post, &[host]));
        assert!(allowed(&get, &[]));
        // The endpoint's own origin (host in any case, 443 by default, IPv6 literals).
        for (h, o) in [
            ("localhost:7443", "https://localhost:7443"),
            ("LOCALHOST:7443", "https://localhost:7443"),
            ("h.example.net", "https://h.example.net:443"),
            ("h.example.net:443", "https://H.example.net"),
            ("[::1]:7443", "https://[0::1]:7443"),
        ] {
            assert!(allowed(&post, &[("host", h), ("origin", o)]), "{h} {o}");
        }
        // Any other origin, `null`, another scheme or port, a path, userinfo, whitespace, twice, or no `Host`.
        for o in [
            "https://localhost:18443",
            "https://localhost",
            "https://evil.example:7443",
            "http://localhost:7443",
            "HTTPS://localhost:7443",
            "null",
            "https://localhost:7443/",
            "https://u@localhost:7443",
            "https://localhost:7443 ",
            "",
        ] {
            assert!(!allowed(&get, &[host, ("origin", o)]), "{o:?}");
        }
        let o = ("origin", "https://localhost:7443");
        assert!(!allowed(&get, &[host, o, o]));
        assert!(!allowed(&get, &[o]));
        assert!(!allowed(&get, &[host, host, o]));
        // `Sec-Fetch-Site`: same-origin and none always; same-site and cross-site only navigating a document.
        for site in ["same-origin", "none"] {
            assert!(allowed(&post, &[host, ("sec-fetch-site", site)]), "{site}");
            assert!(allowed(
                &get,
                &[host, o, ("sec-fetch-site", site), ("sec-fetch-mode", "cors")]
            ));
        }
        for site in ["same-site", "cross-site"] {
            let s = ("sec-fetch-site", site);
            assert!(allowed(&get, &[host, s, nav[0], nav[1]]), "{site}");
            assert!(allowed(&head, &[host, s, nav[0], nav[1]]), "{site}");
            assert!(!allowed(&post, &[host, s, nav[0], nav[1]]), "{site}");
            for (mode, dest) in [
                ("cors", "empty"),
                ("no-cors", "image"),
                ("no-cors", "script"),
                ("navigate", "iframe"),
                ("websocket", "websocket"),
                ("same-origin", "document"),
            ] {
                let p = [host, s, ("sec-fetch-mode", mode), ("sec-fetch-dest", dest)];
                assert!(!allowed(&get, &p), "{site} {mode} {dest}");
            }
            assert!(!allowed(&get, &[host, s]), "{site} without mode/dest");
            assert!(
                !allowed(&get, &[host, s, nav[0], nav[0], nav[1]]),
                "repeated mode"
            );
            assert!(
                !allowed(&get, &[host, s, nav[0], nav[1], nav[1]]),
                "repeated dest"
            );
            // A foreign `Origin` loses even on a navigation.
            let foreign = ("origin", "https://localhost:18443");
            assert!(!allowed(&get, &[host, s, nav[0], nav[1], foreign]), "{site}");
        }
        // Unknown, repeated or differently cased values.
        for v in ["", "Same-Origin", "same-origin ", "bogus"] {
            assert!(!allowed(&get, &[host, ("sec-fetch-site", v)]), "{v:?}");
        }
        let so = ("sec-fetch-site", "same-origin");
        assert!(!allowed(&get, &[host, so, so]));
        // `Origin: null` (a same-origin request under `Referrer-Policy: no-referrer`): only with exactly one
        // `Sec-Fetch-Site: same-origin`, and only one `Origin`.
        let null = ("origin", "null");
        assert!(allowed(&post, &[host, null, so]));
        assert!(allowed(&get, &[host, null, so, ("sec-fetch-mode", "cors")]));
        assert!(!allowed(&post, &[host, null]));
        assert!(!allowed(&get, &[host, null]));
        assert!(!allowed(&post, &[host, null, null, so]));
        assert!(!allowed(&post, &[host, null, so, so]));
        for site in ["same-site", "cross-site", "none", "", "Same-Origin", "bogus"] {
            let s = ("sec-fetch-site", site);
            assert!(!allowed(&post, &[host, null, s]), "null {site:?}");
            assert!(
                !allowed(&get, &[host, null, s, nav[0], nav[1]]),
                "null {site:?} navigation"
            );
            assert!(
                !allowed(&head, &[host, null, s, nav[0], nav[1]]),
                "null {site:?} navigation"
            );
        }
        // Only the literal `null`: any other unmatched `Origin` still loses under `same-origin`.
        for o in ["NULL", "null ", "https://localhost:18443"] {
            assert!(!allowed(&post, &[host, ("origin", o), so]), "{o:?}");
        }
    }
}
