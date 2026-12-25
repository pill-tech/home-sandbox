//! A small blocking HTTP/1.1 client for home-sandboxd's control plane (e.g. `http://100.64.0.10:7420`, plain HTTP
//! over a tailnet). Every connection is bounded by [`CONNECT_TIMEOUT`] (350 ms) unless the provider raises it for a
//! host across a WAN (`PILL_SANDBOX_HOME_CONNECT_MS`, at most [`MAX_CONNECT_TIMEOUT`]), so by default an offline host, a
//! dead Tailscale route or a refused port fails within half a second and Pill fails over. A request's connect never
//! waits longer than the request itself may take. One request per connection (`Connection: close`);
//! bodies by `Content-Length`, chunked, or to EOF. The bearer token is only ever written into the request; no error
//! here holds it.

use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// TCP connect timeout to the control plane, unless `PILL_SANDBOX_HOME_CONNECT_MS` gives another: a host on the LAN is
/// given up on within half a second.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(350);
/// The most `PILL_SANDBOX_HOME_CONNECT_MS` may raise it to, for a host across a WAN (a cold Tailscale path, a lost SYN).
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_millis(5000);
/// The least any socket timeout is: std refuses a zero one.
const LEAST_WAIT: Duration = Duration::from_millis(1);
/// Largest JSON answer read into memory.
const MAX_JSON: u64 = 16 * 1024 * 1024;
/// Largest response head (status line + headers).
const MAX_HEAD: usize = 64 * 1024;

/// What went wrong talking to home-sandboxd.
#[derive(Debug, Clone, PartialEq)]
pub enum ApiError {
    /// No connection, or it broke before an answer: the provider is unavailable.
    Network(String),
    /// The answer did not come in time.
    Timeout(String),
    /// An HTTP error status, with home-sandboxd's `{"error": {"code", "message"}}` when it sent one.
    Status {
        status: u16,
        code: String,
        message: String,
    },
    /// Not HTTP, or not the JSON expected.
    BadAnswer(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Network(m) | ApiError::Timeout(m) | ApiError::BadAnswer(m) => f.write_str(m),
            ApiError::Status {
                status,
                code,
                message,
            } => write!(f, "HTTP {status} {code}: {message}"),
        }
    }
}

impl ApiError {
    pub fn status(&self) -> Option<u16> {
        match self {
            ApiError::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
    pub fn code(&self) -> &str {
        match self {
            ApiError::Status { code, .. } => code,
            _ => "",
        }
    }
}

/// `{"error": {"code", "message"}}` of an error body (code `http_<status>` when there is none).
pub fn status_error(status: u16, body: &[u8]) -> ApiError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let code = v["error"]["code"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("http_{status}"));
    let message = v["error"]["message"]
        .as_str()
        .map(|m| m.chars().take(600).collect())
        .unwrap_or_else(|| {
            String::from_utf8_lossy(&body[..body.len().min(300)])
                .trim()
                .to_string()
        });
    ApiError::Status {
        status,
        code,
        message,
    }
}

fn io_error(what: &str, e: &io::Error) -> ApiError {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            ApiError::Timeout(format!("home-sandboxd did not answer in time ({what})"))
        }
        _ => ApiError::Network(format!("home-sandboxd: {what}: {e}")),
    }
}

/// `s` percent-encoded as one URL path segment or query value (unreserved bytes kept).
pub fn segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Where home-sandboxd is, and the token for it. `Clone`, so `exec` can share it with its out-of-band signal thread;
/// `Debug` never shows the token.
#[derive(Clone)]
pub struct Api {
    host: String,
    port: u16,
    token: String,
    /// Connect timeout, per address: [`CONNECT_TIMEOUT`], or what `PILL_SANDBOX_HOME_CONNECT_MS` gives (at most
    /// [`MAX_CONNECT_TIMEOUT`]). A request that may take less than this connects within its own time instead.
    pub connect: Duration,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Api(http://{}:{}, token: <redacted>)", self.host, self.port)
    }
}

/// An answer whose body is read as a stream (`sync`).
pub struct Streamed {
    pub status: u16,
    pub body: Box<dyn Read>,
}

impl Api {
    /// `url` is `http://host[:port][/]` (no path, no user, no query).
    pub fn new(url: &str, token: &str) -> Result<Api, String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            "the home-sandboxd URL must be http://host:port (plain HTTP over Tailscale)".to_string()
        })?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) || rest.chars().any(|c| c.is_control())
        {
            return Err("the home-sandboxd URL must be http://host:port with nothing after it".into());
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                let port: u16 = p
                    .parse()
                    .map_err(|_| "the home-sandboxd URL has a bad port".to_string())?;
                (h.trim_start_matches('[').trim_end_matches(']').to_string(), port)
            }
            _ => (rest.to_string(), 80),
        };
        if host.is_empty() || port == 0 {
            return Err("the home-sandboxd URL has no host or port".into());
        }
        if token.is_empty() || token.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err("the home-sandboxd token must be printable ASCII without spaces".into());
        }
        Ok(Api {
            host,
            port,
            token: token.to_string(),
            connect: CONNECT_TIMEOUT,
        })
    }

    pub fn host_port(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn addrs(&self) -> Result<Vec<SocketAddr>, ApiError> {
        let a: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| ApiError::Network(format!("home-sandboxd: cannot resolve {}: {e}", self.host)))?
            .collect();
        if a.is_empty() {
            return Err(ApiError::Network(format!(
                "home-sandboxd: {} has no address",
                self.host
            )));
        }
        Ok(a)
    }

    /// A TCP connection, each address tried within the connect timeout (`exec`'s WebSocket; a plain request is also
    /// bounded by its own time, see [`Api::connect_within`]).
    pub fn connect(&self) -> Result<TcpStream, ApiError> {
        self.connect_within(self.connect)
    }

    /// A TCP connection, each address tried within `timeout` (at least 1 ms).
    pub fn connect_within(&self, timeout: Duration) -> Result<TcpStream, ApiError> {
        let timeout = timeout.max(LEAST_WAIT);
        let mut last = None;
        for a in self.addrs()? {
            match TcpStream::connect_timeout(&a, timeout) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = Some((a, e)),
            }
        }
        let (a, e) = last.expect("at least one address");
        Err(ApiError::Network(match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                format!(
                    "home-sandboxd at {a} did not accept a connection within {} ms",
                    timeout.as_millis()
                )
            }
            _ => format!("home-sandboxd at {a} is unreachable: {e}"),
        }))
    }

    /// Connects and sends one request. `within` bounds the connect too, and what the connect took comes off the time
    /// each write and read may then wait: a slow WAN connect does not give the request its whole time a second time.
    /// When the connect used up all of it (a hostname whose first address is dead, say), nothing is sent: home-sandboxd
    /// would start a sandbox whose answer nobody waits for.
    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        within: Duration,
    ) -> Result<TcpStream, ApiError> {
        let started = Instant::now();
        let mut s = self.connect_within(self.connect.min(within.max(LEAST_WAIT)))?;
        let left = within.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(ApiError::Network(format!(
                "home-sandboxd: connecting took all of the request's {} ms, so it was not sent",
                within.as_millis()
            )));
        }
        let within = left.max(LEAST_WAIT);
        s.set_read_timeout(Some(within))
            .map_err(|e| io_error("socket", &e))?;
        s.set_write_timeout(Some(within))
            .map_err(|e| io_error("socket", &e))?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\n\
             Connection: close\r\nUser-Agent: pill-sandbox-home/{}\r\n",
            self.host,
            self.port,
            self.token,
            env!("CARGO_PKG_VERSION")
        );
        if body.is_some() || matches!(method, "POST" | "PUT") {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        s.write_all(req.as_bytes())
            .map_err(|e| io_error("sending the request", &e))?;
        s.flush().map_err(|e| io_error("sending the request", &e))?;
        Ok(s)
    }

    /// One request; its answer's status and body reader. Read errors past the head surface from the reader.
    pub fn stream(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        within: Duration,
    ) -> Result<Streamed, ApiError> {
        let s = self.send(method, path, body, within)?;
        let mut r = BufReader::with_capacity(64 * 1024, s);
        let (status, headers) = read_head(&mut r)?;
        let header = |n: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.as_str())
        };
        let chunked = header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let body: Box<dyn Read> = if chunked {
            Box::new(Chunked::new(r))
        } else if let Some(n) = header("content-length") {
            let n: u64 = n
                .trim()
                .parse()
                .map_err(|_| ApiError::BadAnswer("home-sandboxd sent a bad Content-Length".into()))?;
            Box::new(r.take(n))
        } else {
            Box::new(r)
        };
        Ok(Streamed { status, body })
    }

    /// One JSON request: the parsed answer of a `2xx`, or the error.
    pub fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        within: Duration,
    ) -> Result<(u16, Value), ApiError> {
        let deadline = Instant::now() + within;
        let st = self.stream(method, path, body, within)?;
        let mut buf = Vec::new();
        st.body
            .take(MAX_JSON + 1)
            .read_to_end(&mut buf)
            .map_err(|e| io_error("reading the answer", &e))?;
        if Instant::now() > deadline + Duration::from_millis(50) {
            return Err(ApiError::Timeout("home-sandboxd did not answer in time".into()));
        }
        if buf.len() as u64 > MAX_JSON {
            return Err(ApiError::BadAnswer("home-sandboxd's answer is too large".into()));
        }
        if !(200..300).contains(&st.status) {
            return Err(status_error(st.status, &buf));
        }
        let v = if buf.iter().all(|b| b.is_ascii_whitespace()) {
            Value::Null
        } else {
            serde_json::from_slice(&buf)
                .map_err(|e| ApiError::BadAnswer(format!("home-sandboxd's answer is not JSON: {e}")))?
        };
        Ok((st.status, v))
    }
}

/// Status line and headers of a response.
fn read_head(r: &mut BufReader<TcpStream>) -> Result<(u16, Vec<(String, String)>), ApiError> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r
            .by_ref()
            .take((MAX_HEAD - head.len()) as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| io_error("reading the answer", &e))?;
        if n == 0 {
            return Err(ApiError::Network(
                "home-sandboxd closed the connection without an answer".into(),
            ));
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEAD {
            return Err(ApiError::BadAnswer(
                "home-sandboxd's answer head is too large".into(),
            ));
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut hs);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(ApiError::BadAnswer("home-sandboxd's answer is not HTTP".into())),
    }
    let status = resp
        .code
        .ok_or_else(|| ApiError::BadAnswer("no HTTP status".into()))?;
    let headers = resp
        .headers
        .iter()
        .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned()))
        .collect();
    Ok((status, headers))
}

/// A `Transfer-Encoding: chunked` body.
struct Chunked<R: BufRead> {
    r: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Chunked<R> {
    fn new(r: R) -> Self {
        Chunked {
            r,
            left: 0,
            done: false,
        }
    }
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut line = String::new();
            self.r.by_ref().take(1024).read_line(&mut line)?;
            let size = line.trim().split(';').next().unwrap_or("");
            self.left = u64::from_str_radix(size, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if self.left == 0 {
                self.done = true;
                // Trailers until the empty line.
                loop {
                    let mut t = String::new();
                    if self.r.by_ref().take(8192).read_line(&mut t)? == 0 || t == "\r\n" || t == "\n" {
                        break;
                    }
                }
                return Ok(0);
            }
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunked body cut short",
            ));
        }
        self.left -= n as u64;
        if self.left == 0 {
            let mut crlf = String::new();
            self.r.by_ref().take(2).read_line(&mut crlf)?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_plain_http_host_port() {
        let a = Api::new("http://100.64.0.10:7420", "t0ken-xyz").unwrap();
        assert_eq!(a.host_port(), ("100.64.0.10".into(), 7420));
        assert_eq!(
            Api::new("http://h.ts.net/", "tok1").unwrap().host_port(),
            ("h.ts.net".into(), 80)
        );
        assert_eq!(
            Api::new("http://[::1]:7420", "tok1").unwrap().host_port(),
            ("::1".into(), 7420)
        );
        for bad in [
            "https://h:1",
            "h:1",
            "http://",
            "http://u@h:1",
            "http://h:1/v1",
            "http://h:x",
            "http://h:0",
            "http://h :1",
        ] {
            assert!(Api::new(bad, "tok1").is_err(), "{bad}");
        }
        assert!(Api::new("http://h:1", "a b").is_err());
        assert!(Api::new("http://h:1", "").is_err());
        assert!(!format!("{:?}", Api::new("http://h:1", "s3cret-value").unwrap()).contains("s3cret"));
    }

    #[test]
    fn segments_are_encoded() {
        assert_eq!(segment("sbx_0123abcd"), "sbx_0123abcd");
        assert_eq!(segment("a/b?c d"), "a%2Fb%3Fc%20d");
        assert_eq!(segment("é"), "%C3%A9");
    }

    #[test]
    fn chunked_bodies_decode() {
        let raw = b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\nT: v\r\n\r\nNEXT";
        let mut c = Chunked::new(&raw[..]);
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello world");
        let mut cut = Chunked::new(&b"5\r\nhel"[..]);
        assert!(cut.read_to_string(&mut String::new()).is_err());
    }

    #[test]
    fn error_bodies_become_codes() {
        let e = status_error(
            503,
            br#"{"error":{"code":"capacity_exhausted","message":"full"}}"#,
        );
        assert_eq!((e.status(), e.code()), (Some(503), "capacity_exhausted"));
        assert_eq!(status_error(502, b"<html>bad gateway</html>").code(), "http_502");
    }
}
