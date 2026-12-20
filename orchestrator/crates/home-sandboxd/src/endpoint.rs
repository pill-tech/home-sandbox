//! Phase 4 HTTPS endpoints: a sandbox's loopback service (`127.0.0.1:<port>` in the guest) on an HTTPS URL.
//!
//! * **Private** (`public: false`): one listener on `SBX_ENDPOINT_BIND` (Tailscale or loopback only) serves every
//!   private endpoint. Each gets a 256-bit random key, `https://<SBX_ENDPOINT_HOST>:<port>/?_token=<key>`; only the
//!   key's SHA-256 is looked up per request, and the key itself lives in memory alone (never on disk, never logged).
//!   A request without a known `_token` is `403` with an empty body. Only `_token` is stripped from the forwarded
//!   query: the path, every other parameter and every header (`Authorization`, `X-Sandbox-Token`, `Upgrade`,
//!   `Sec-WebSocket-*`) reach the guest unchanged.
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
//! Endpoints are idempotent per `(sandbox, port, public)` (the same URL again) and revoked the moment the sandbox
//! stops, is killed, destroyed, reaped or crashes: the keys are forgotten, public listeners are closed and every
//! proxied request or WebSocket of that sandbox is aborted.
//!
//! The certificate is read through [`CertResolver`]: re-read when its file changes (checked at most every 60 s, on a
//! handshake) and at once on `SIGHUP`, so a `tailscale cert` renewal needs no restart and drops no VM or WebSocket.

use crate::config::Config;
use crate::vsock::{self, TunnelErr};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

type Body = BoxBody<Bytes, hyper::Error>;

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

/// A private endpoint: its key (memory only) and that key's SHA-256.
struct Private {
    token: String,
    hash: [u8; 32],
}

impl fmt::Debug for Private {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Private(<redacted>)")
    }
}

struct Public {
    port: u16,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct Registry {
    by_hash: HashMap<[u8; 32], (String, u16)>,
    private: HashMap<(String, u16), Private>,
    public: HashMap<(String, u16), Public>,
    /// One per sandbox with endpoints: dropping (or setting) it aborts every request proxied for it.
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

/// The `_token` of a query and the query without it (every `_token` parameter is removed; the first counts). Every
/// other segment, empty ones included (`a=1&&b=2`), is kept as it was (#77 #12).
pub fn split_token(query: &str) -> (Option<String>, Option<String>) {
    let mut token = None;
    let mut rest: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        let name = pair.split_once('=').map(|(n, _)| n).unwrap_or(pair);
        if name == "_token" {
            if token.is_none() {
                token = pair.split_once('=').map(|(_, v)| v.to_string());
            }
        } else {
            rest.push(pair);
        }
    }
    let rest = rest.join("&");
    (
        token.filter(|t| !t.is_empty()),
        (!rest.is_empty()).then_some(rest),
    )
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Empty::<Bytes>::new().map_err(|n| match n {}).boxed());
    *r.status_mut() = status;
    r.headers_mut()
        .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    r
}

/// Ends when the sandbox's endpoints are revoked (the flag is set, or its sender is gone).
async fn revoked(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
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
                    let token = new_token();
                    let hash = sha256(token.as_bytes());
                    reg.by_hash.insert(hash, key.clone());
                    reg.private.insert(
                        key,
                        Private {
                            token: token.clone(),
                            hash,
                        },
                    );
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
        let target = key.clone();
        let task = tokio::spawn(async move { me.accept_loop(listener, Some(target)).await });
        reg.public.insert(key, Public { port: pub_port, task });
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
            }
        }
        let keys: Vec<(String, u16)> = reg.public.keys().filter(|(i, _)| i == id).cloned().collect();
        for k in keys {
            if let Some(p) = reg.public.remove(&k) {
                p.task.abort();
            }
        }
        if let Some(tx) = reg.cancel.remove(id) {
            let _ = tx.send(true);
        }
        if let Some(t) = reg.tunnels.remove(id) {
            t.close();
        }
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

    async fn accept_loop(self: Arc<Self>, listener: TcpListener, target: Option<(String, u16)>) {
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
                let slot: ConnPermit = Arc::new(Mutex::new(Some(permit)));
                let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(t)) => t,
                    _ => return,
                };
                // A public listener's connections end with its sandbox's endpoints.
                let cancel = target.as_ref().map(|(id, _)| me.subscribe(id));
                let svc_me = me.clone();
                let svc_slot = slot.clone();
                let svc = hyper::service::service_fn(move |req| {
                    let (me, target, slot) = (svc_me.clone(), target.clone(), svc_slot.clone());
                    async move { Ok::<_, Infallible>(me.handle(req, target, slot).await) }
                });
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .serve_connection(TokioIo::new(tls), svc)
                    .with_upgrades();
                match cancel {
                    Some(rx) => {
                        tokio::select! {
                            _ = conn => {}
                            _ = revoked(rx) => {}
                        }
                    }
                    None => {
                        let _ = conn.await;
                    }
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

    async fn handle(
        self: Arc<Self>,
        mut req: Request<Incoming>,
        target: Option<(String, u16)>,
        conn_permit: ConnPermit,
    ) -> Response<Body> {
        let (id, port) = match target {
            Some(t) => t,
            None => {
                let (token, rest) = split_token(req.uri().query().unwrap_or(""));
                let Some(token) = token else {
                    return empty(StatusCode::FORBIDDEN);
                };
                let found = {
                    let reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
                    reg.by_hash.get(&sha256(token.as_bytes())).cloned()
                };
                let Some(t) = found else {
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
                t
            }
        };
        let cancel = self.subscribe(&id);
        if *cancel.borrow() {
            return empty(StatusCode::FORBIDDEN);
        }
        // The sandbox's tunnel budget, before a vsock connection is spent: over it, 503.
        let budget = {
            let reg = self.reg.lock().unwrap_or_else(|p| p.into_inner());
            reg.tunnels.get(&id).cloned()
        };
        let Some(budget) = budget else {
            return empty(StatusCode::FORBIDDEN); // revoked meanwhile
        };
        let Ok(tunnel_permit) = budget.try_acquire_owned() else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let upgrade = strip_hop_by_hop(req.headers_mut());
        let uds = self.run_dir.join(&id).join("vsock.sock");
        let stream = match vsock::tcp_tunnel(&uds, port).await {
            Ok(s) => s,
            Err(TunnelErr::Refused(_)) | Err(TunnelErr::Agent(_)) => return empty(StatusCode::BAD_GATEWAY),
        };
        let client_up = upgrade.then(|| hyper::upgrade::on(&mut req));
        let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
            .handshake::<_, Incoming>(TokioIo::new(stream))
            .await
        {
            Ok(x) => x,
            Err(_) => return empty(StatusCode::BAD_GATEWAY),
        };
        let c2 = cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn.with_upgrades() => {}
                _ = revoked(c2) => {}
            }
        });
        let mut resp = match sender.send_request(req).await {
            Ok(r) => r,
            Err(_) => return empty(StatusCode::BAD_GATEWAY),
        };
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_up) = client_up {
                let guest_up = hyper::upgrade::on(&mut resp);
                // The WebSocket keeps its sandbox tunnel and its client connection's listener permit until it closes.
                let conn_permit = conn_permit.lock().unwrap_or_else(|p| p.into_inner()).take();
                tokio::spawn(async move {
                    let _permits = (tunnel_permit, conn_permit);
                    let (Ok(c), Ok(g)) = tokio::join!(client_up, guest_up) else {
                        return;
                    };
                    let (mut c, mut g) = (TokioIo::new(c), TokioIo::new(g));
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut c, &mut g) => {}
                        _ = revoked(cancel) => {}
                    }
                });
                return resp.map(|b| b.boxed());
            }
        }
        // A plain response holds its tunnel until its body has been sent (or the client went away).
        resp.map(move |b| {
            b.map_frame(move |f| {
                let _held = &tunnel_permit;
                f
            })
            .boxed()
        })
    }
}

/// A client connection's listener permit, shared with its requests so an upgrade can take it along.
type ConnPermit = Arc<Mutex<Option<OwnedSemaphorePermit>>>;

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
        let p = Private {
            token: a.clone(),
            hash: sha256(a.as_bytes()),
        };
        assert!(!format!("{p:?}").contains(&a));
    }
}
