//! A small blocking HTTP/1.1 client for home-sandboxd's API: one request per connection (`Connection: close`),
//! bodies by `Content-Length`, chunked, or to EOF. A failed connect (or name lookup) is [`ApiError::Unreachable`], so
//! the CLI can exit `3` for a daemon that is not there and `1` for one that answered badly. The bearer token is only
//! ever written into the request; no error and no `Debug` output holds it.

use serde_json::{Map, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// TCP connect timeout: generous enough for a daemon across a WAN link, short enough that an offline one fails fast.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest JSON answer read into memory.
const MAX_JSON: u64 = 16 * 1024 * 1024;
/// Largest response head (status line + headers).
const MAX_HEAD: usize = 64 * 1024;
/// Largest error body read from a streaming endpoint (`sync`, `export`, `exec`) that answered with an error status.
const MAX_ERROR_BODY: u64 = 64 * 1024;

/// What went wrong talking to home-sandboxd.
#[derive(Debug, Clone, PartialEq)]
pub enum ApiError {
    /// No connection at all (refused, no route, name lookup failed, connect timed out).
    Unreachable(String),
    /// Connected, but the connection broke before a whole answer came.
    Network(String),
    /// The answer did not come in time.
    Timeout(String),
    /// An HTTP error status with the daemon's error code and message (nested `{"error":{"code","message",...}}` or
    /// flat `{"error":"code","message":...}`), and any extra fields of the error object (`used_bytes`, ...).
    Status {
        status: u16,
        code: String,
        message: String,
        extra: Map<String, Value>,
    },
    /// Not HTTP, or not the JSON expected.
    BadAnswer(String),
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

/// The error of an error status: both the nested shape home-sandboxd answers (`{"error":{"code","message",...}}`) and
/// a flat one (`{"error":"code","message":...}`) are understood; anything else is `http_<status>` with the body's head.
pub fn status_error(status: u16, body: &[u8]) -> ApiError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let (code, message, extra) = match &v["error"] {
        Value::Object(o) => {
            let mut extra = o.clone();
            extra.remove("code");
            extra.remove("message");
            (
                o.get("code").and_then(Value::as_str).map(str::to_owned),
                o.get("message").and_then(Value::as_str).map(str::to_owned),
                extra,
            )
        }
        Value::String(c) => {
            let mut extra = v.as_object().cloned().unwrap_or_default();
            extra.remove("error");
            extra.remove("message");
            (Some(c.clone()), v["message"].as_str().map(str::to_owned), extra)
        }
        _ => (None, None, Map::new()),
    };
    let code = code.unwrap_or_else(|| format!("http_{status}"));
    let message = message.map(|m| m.chars().take(600).collect()).unwrap_or_else(|| {
        String::from_utf8_lossy(&body[..body.len().min(300)])
            .trim()
            .to_string()
    });
    ApiError::Status {
        status,
        code,
        message: one_line(&message),
        extra,
    }
}

/// Control characters (a multi-line message, a terminal escape in a daemon's answer) flattened to spaces.
pub fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn io_error(what: &str, e: &io::Error) -> ApiError {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            ApiError::Timeout(format!("home-sandboxd did not answer in time ({what})"))
        }
        _ => ApiError::Network(format!("{what}: {e}")),
    }
}

fn hung_up(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(e.kind(), BrokenPipe | ConnectionReset | ConnectionAborted)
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

/// Where home-sandboxd is, and the token for it. `Debug` never shows the token.
#[derive(Clone)]
pub struct Api {
    host: String,
    port: u16,
    token: Option<String>,
    pub connect: Duration,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Api(http://{}:{}, token: <redacted>)", self.host, self.port)
    }
}

/// An answer whose body is read as a stream.
pub struct Streamed {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Box<dyn Read + Send>,
}

impl Streamed {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The error of a non-`2xx` answer (its body read, bounded); `Ok(self)` for a `2xx`.
    pub fn ok(self) -> Result<Streamed, ApiError> {
        if (200..300).contains(&self.status) {
            return Ok(self);
        }
        let mut buf = Vec::new();
        let _ = self.body.take(MAX_ERROR_BODY).read_to_end(&mut buf);
        Err(status_error(self.status, &buf))
    }
}

/// `host` and `port` of an `http://host[:port][/]` URL (no path, user, query or fragment).
pub fn parse_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("{url}: only http://host:port URLs are supported"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) || rest.chars().any(|c| c.is_control()) {
        return Err(format!("{url}: expected http://host:port with nothing after it"));
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
            let port: u16 = p.parse().map_err(|_| format!("{url}: bad port"))?;
            (h.trim_start_matches('[').trim_end_matches(']').to_string(), port)
        }
        _ => (rest.to_string(), 80),
    };
    if host.is_empty() || port == 0 {
        return Err(format!("{url}: no host or port"));
    }
    Ok((host, port))
}

/// A token as home-sandboxd accepts one: printable ASCII without spaces.
pub fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Api {
    pub fn new(url: &str, token: Option<&str>) -> Result<Api, String> {
        let (host, port) = parse_url(url)?;
        if let Some(t) = token {
            if !valid_token(t) {
                return Err("the token must be printable ASCII without spaces".into());
            }
        }
        Ok(Api {
            host,
            port,
            token: token.map(str::to_owned),
            connect: CONNECT_TIMEOUT,
        })
    }

    pub fn host_port(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Whether the daemon is on this machine (local diagnostics in `doctor` only make sense then).
    pub fn is_local(&self) -> bool {
        matches!(self.host.as_str(), "localhost" | "::1") || self.host.starts_with("127.")
    }

    fn addrs(&self) -> Result<Vec<SocketAddr>, ApiError> {
        let a: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| ApiError::Unreachable(format!("cannot resolve {}: {e}", self.host)))?
            .collect();
        if a.is_empty() {
            return Err(ApiError::Unreachable(format!("{} has no address", self.host)));
        }
        Ok(a)
    }

    /// A TCP connection, each address tried within the connect timeout.
    pub fn connect(&self) -> Result<TcpStream, ApiError> {
        let mut last = None;
        for a in self.addrs()? {
            match TcpStream::connect_timeout(&a, self.connect) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = Some((a, e)),
            }
        }
        let (a, e) = last.expect("at least one address");
        Err(ApiError::Unreachable(match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                format!(
                    "{a} did not accept a connection within {} ms",
                    self.connect.as_millis()
                )
            }
            _ => format!("{a}: {e}"),
        }))
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<(&str, &[u8])>,
        accept: &str,
        within: Duration,
    ) -> Result<TcpStream, ApiError> {
        let mut s = self.connect()?;
        let within = within.max(Duration::from_millis(1));
        s.set_read_timeout(Some(within))
            .map_err(|e| io_error("socket", &e))?;
        s.set_write_timeout(Some(within))
            .map_err(|e| io_error("socket", &e))?;
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}:{}\r\nAccept: {accept}\r\nConnection: close\r\n\
             User-Agent: hsbx/{}\r\n",
            self.port,
            env!("CARGO_PKG_VERSION")
        );
        if let Some(t) = &self.token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if let Some((content_type, bytes)) = body {
            req.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        } else if method != "GET" {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");
        let mut req = req.into_bytes();
        req.extend_from_slice(body.map_or(&[], |(_, b)| b));
        match s.write_all(&req).and_then(|_| s.flush()) {
            // A daemon that refuses a large body before it has read it answers and closes: that answer is what counts.
            Err(e) if hung_up(&e) && s.peek(&mut [0]).is_ok_and(|n| n > 0) => Ok(s),
            Err(e) => Err(io_error("sending the request", &e)),
            Ok(()) => Ok(s),
        }
    }

    /// One request; its answer's status, headers and body reader (read errors past the head surface from the reader;
    /// `within` bounds every read and write, not the whole exchange).
    pub fn stream(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        accept: &str,
        within: Duration,
    ) -> Result<Streamed, ApiError> {
        let json = body.map(|b| b.to_string());
        let body = json.as_ref().map(|b| ("application/json", b.as_bytes()));
        self.stream_raw(method, path, body, accept, within)
    }

    /// [`Api::stream`] with a request body of any kind: its content type and bytes.
    pub fn stream_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<(&str, &[u8])>,
        accept: &str,
        within: Duration,
    ) -> Result<Streamed, ApiError> {
        let s = self.send(method, path, body, accept, within)?;
        let mut r = BufReader::with_capacity(64 * 1024, s);
        let (status, headers) = read_head(&mut r)?;
        let header = |n: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.clone())
        };
        let chunked = header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let number = |name: &str, v: String| -> Result<u64, ApiError> {
            v.trim()
                .parse()
                .map_err(|_| ApiError::BadAnswer(format!("home-sandboxd sent a bad {name}")))
        };
        let length = match header("content-length").filter(|_| !chunked) {
            Some(v) => Some(number("Content-Length", v)?),
            None => None,
        };
        // `sync` says its archive's size again in `X-Sync-Bytes` (it spools the whole tar first): a body that
        // disagrees with it is refused before a byte of it is used.
        let said = match header("x-sync-bytes") {
            Some(v) => Some(number("X-Sync-Bytes", v)?),
            None => None,
        };
        if let (Some(n), Some(x)) = (length, said) {
            if n != x {
                return Err(ApiError::BadAnswer(format!(
                    "home-sandboxd sent Content-Length {n} but X-Sync-Bytes {x}"
                )));
            }
        }
        let body: Box<dyn Read + Send> = match (chunked, length, said) {
            // Exactly the length said: a connection that closes early is an error, never a short body that reads
            // as whole (#664 P2-9: a cut `cp` or `export` must not exit 0).
            (false, Some(n), _) => Box::new(ExactLen::new(r, n, false)),
            (true, _, Some(x)) => Box::new(ExactLen::new(Chunked::new(r), x, true)),
            (true, _, None) => Box::new(Chunked::new(r)),
            (false, None, Some(x)) => Box::new(ExactLen::new(r, x, true)),
            (false, None, None) => Box::new(r),
        };
        Ok(Streamed {
            status,
            headers,
            body,
        })
    }

    /// One JSON request: the status and parsed answer of a `2xx` (`null` for an empty body), or the error.
    pub fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        within: Duration,
    ) -> Result<(u16, Value), ApiError> {
        self.stream(method, path, body, "application/json", within)?
            .json()
    }
}

impl Streamed {
    /// The whole answer as JSON: its status and body (`null` for an empty one), or the error of an error status.
    pub fn json(self) -> Result<(u16, Value), ApiError> {
        let st = self;
        let mut buf = Vec::new();
        st.body
            .take(MAX_JSON + 1)
            .read_to_end(&mut buf)
            .map_err(|e| io_error("reading the answer", &e))?;
        if buf.len() as u64 > MAX_JSON {
            return Err(ApiError::BadAnswer("home-sandboxd's answer is too large".into()));
        }
        if !(200..300).contains(&st.status) {
            return Err(status_error(st.status, &buf));
        }
        let v = if buf.iter().all(u8::is_ascii_whitespace) {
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

/// A body of exactly `left` bytes: ends after them, and fails with `UnexpectedEof` when the stream ends first (a
/// plain `take(n)` would read a body cut short as a whole, shorter one). With `strict_end` (a length said by a header
/// other than `Content-Length`, over a body that ends by itself), more bytes than said are an error too.
pub struct ExactLen<R: Read> {
    r: R,
    left: u64,
    strict_end: bool,
}

impl<R: Read> ExactLen<R> {
    pub fn new(r: R, len: u64, strict_end: bool) -> Self {
        ExactLen {
            r,
            left: len,
            strict_end,
        }
    }
}

impl<R: Read> Read for ExactLen<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if self.strict_end {
                let mut one = [0u8; 1];
                if self.r.read(&mut one)? != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the body is longer than home-sandboxd said",
                    ));
                }
            }
            return Ok(0);
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("the body ended {} bytes short", self.left),
            ));
        }
        self.left -= n as u64;
        Ok(n)
    }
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
        let a = Api::new("http://198.51.100.10:7420", Some("t0ken-xyz")).unwrap();
        assert_eq!(a.host_port(), ("198.51.100.10".into(), 7420));
        assert_eq!(
            Api::new("http://sandbox.example.test/", None)
                .unwrap()
                .host_port(),
            ("sandbox.example.test".into(), 80)
        );
        assert_eq!(
            Api::new("http://[::1]:7420", None).unwrap().host_port(),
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
            assert!(Api::new(bad, None).is_err(), "{bad}");
        }
        assert!(Api::new("http://h:1", Some("a b")).is_err());
        assert!(Api::new("http://h:1", Some("")).is_err());
        assert!(!format!("{:?}", Api::new("http://h:1", Some("s3cret-value")).unwrap()).contains("s3cret"));
        assert!(Api::new("http://127.0.0.1:7420", None).unwrap().is_local());
        assert!(!Api::new("http://100.64.0.10:7420", None).unwrap().is_local());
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

    /// A one-shot server on loopback that answers the first request with `answer` and closes the connection.
    fn answer_once(answer: &'static [u8]) -> Api {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                head.push(b[0]);
            }
            let _ = s.write_all(answer);
        });
        Api::new(&format!("http://{addr}"), None).unwrap()
    }

    /// The daemon refuses a large body without reading it and closes: the refusal is the error, not the broken pipe.
    #[test]
    fn a_refusal_before_the_whole_body_was_sent_is_the_error() {
        let api = answer_once(
            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n\
              {\"error\":{\"code\":\"not_found\",\"message\":\"no such sandbox\"}}",
        );
        let body = vec![0u8; 16 << 20];
        let body = Some(("application/octet-stream", &body[..]));
        let r = api.stream_raw("PUT", "/x", body, "application/json", Duration::from_secs(10));
        let e = r.and_then(Streamed::ok).err().unwrap();
        assert_eq!((e.status(), e.code()), (Some(404), "not_found"), "{e:?}");
    }

    fn body_of(api: &Api) -> Result<Vec<u8>, ApiError> {
        let st = api.stream("POST", "/x", None, "application/x-tar", Duration::from_secs(10))?;
        let mut out = Vec::new();
        st.body
            .take(1 << 20)
            .read_to_end(&mut out)
            .map_err(|e| ApiError::Network(format!("{:?}: {e}", e.kind())))?;
        Ok(out)
    }

    #[test]
    fn a_body_cut_short_of_its_length_is_an_error() {
        // #664 P2-9: `Content-Length: 10` and 5 bytes, then the connection closes.
        let e = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
        ))
        .unwrap_err();
        assert!(
            matches!(&e, ApiError::Network(m) if m.starts_with("UnexpectedEof")),
            "{e:?}"
        );
        // Whole, it reads as it is (and nothing past the length).
        let ok = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
        ))
        .unwrap();
        assert_eq!(ok, b"hello");
        // `X-Sync-Bytes` that disagrees with `Content-Length` is refused before the body is used.
        let e = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Sync-Bytes: 6\r\n\r\nhello",
        ))
        .unwrap_err();
        assert!(
            matches!(&e, ApiError::BadAnswer(m) if m.contains("X-Sync-Bytes")),
            "{e:?}"
        );
        let ok = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Sync-Bytes: 5\r\n\r\nhello",
        ))
        .unwrap();
        assert_eq!(ok, b"hello");
        // Without a Content-Length, `X-Sync-Bytes` bounds the body both ways.
        let e = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Sync-Bytes: 9\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ))
        .unwrap_err();
        assert!(
            matches!(&e, ApiError::Network(m) if m.starts_with("UnexpectedEof")),
            "{e:?}"
        );
        let e = body_of(&answer_once(b"HTTP/1.1 200 OK\r\nX-Sync-Bytes: 3\r\n\r\nhello")).unwrap_err();
        assert!(
            matches!(&e, ApiError::Network(m) if m.starts_with("InvalidData")),
            "{e:?}"
        );
        let ok = body_of(&answer_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Sync-Bytes: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(ok, b"hello");
    }

    #[test]
    fn exact_len_reads_exactly() {
        let mut r = ExactLen::new(&b"abcdef"[..], 4, false);
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abcd");
        let mut short = ExactLen::new(&b"ab"[..], 4, false);
        let e = short.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        let mut long = ExactLen::new(&b"abcdef"[..], 4, true);
        let e = long.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let mut empty = ExactLen::new(&b""[..], 0, true);
        assert_eq!(empty.read_to_end(&mut Vec::new()).unwrap(), 0);
    }

    #[test]
    fn nested_and_flat_error_bodies_become_codes() {
        let e = status_error(
            507,
            br#"{"error":{"code":"persistent_quota_exceeded","message":"full","used_bytes":5,"cap_bytes":4}}"#,
        );
        assert_eq!((e.status(), e.code()), (Some(507), "persistent_quota_exceeded"));
        let ApiError::Status { extra, message, .. } = &e else {
            unreachable!()
        };
        assert_eq!(message, "full");
        assert_eq!(extra["cap_bytes"], 4);
        let flat = status_error(409, br#"{"error":"persistent_sandbox","message":"use force"}"#);
        assert_eq!(flat.code(), "persistent_sandbox");
        assert_eq!(status_error(502, b"<html>bad gateway</html>").code(), "http_502");
        let multi = status_error(
            500,
            br#"{"error":{"code":"internal","message":"a\nb\u001b[31m"}}"#,
        );
        let ApiError::Status { message, .. } = &multi else {
            unreachable!()
        };
        assert!(!message.chars().any(char::is_control), "{message:?}");
    }
}
