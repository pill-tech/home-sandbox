//! Pulls manifests and blobs from an OCI registry with `curl` (the builder VM's own), and believes nothing it is sent:
//! every body is bounded while it arrives and hashed against the digest it was asked by.
//!
//! `curl` is started from an argument vector, never through a shell. Credentials only ever go to it on its stdin (`-K
//! -`), so they are in no argument list, environment or file. It speaks HTTPS only; plain HTTP is possible for a registry
//! on a loopback or private address, only when the daemon was told to allow it, and then only to such addresses.
//!
//! Redirects are followed here, one `curl` per hop, never by `curl`: every target is checked first ([`Registry::url_ok`]),
//! and what authenticates a request goes to the host it was meant for only. Once a request has left the registry's own
//! origin it carries no credentials, and a `401` it meets there starts no login.

use crate::oci_unpack::{io_err, Refusal, Res};
use base64::Engine;
use sbx_proto::oci::{is_local_host, ImageRef};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The most a manifest, an index, a config or a token answer may be.
pub const MAX_JSON: u64 = 4 << 20;
/// Tries per request, for failures that may pass (network, `429`, `5xx`).
const TRIES: u32 = 4;
/// Redirects followed per request.
const MAX_REDIRECTS: usize = 5;
/// The longest URL asked for.
const MAX_URL: usize = 4096;
/// The body of an answer that is not the one asked for (a redirect, an error) may be this large whatever was expected.
const MAX_OTHER_BODY: u64 = 256 * 1024;
const ACCEPT_MANIFEST: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// What the host may hand over (one JSON line on stdin). Never printed.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, rename = "password")]
    pub secret: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(..)")
    }
}

impl Credentials {
    /// The credentials on `src`: an empty input is none. Errors never repeat what was read.
    pub fn read(src: &mut dyn Read) -> Res<Credentials> {
        let bad = |m: &str| Refusal::new("bad_credentials", m);
        let mut b = Vec::new();
        src.take(64 * 1024)
            .read_to_end(&mut b)
            .map_err(|_| bad("stdin cannot be read"))?;
        if b.iter().all(u8::is_ascii_whitespace) {
            return Ok(Credentials::default());
        }
        let c: Credentials =
            serde_json::from_slice(&b).map_err(|_| bad("stdin is not a credentials object"))?;
        match (&c.username, &c.secret, &c.token) {
            (None, None, None) | (Some(_), Some(_), None) => Ok(c),
            (None, None, Some(t)) if valid_token(t) => Ok(c),
            _ => Err(bad("credentials are a username and a password, or a token")),
        }
    }

    fn basic(&self) -> Option<String> {
        let (u, p) = (self.username.as_ref()?, self.secret.as_ref()?);
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        Some(format!("Basic {b64}"))
    }
}

/// Whether `t` can stand in a header and in curl's quoted config as it is.
fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// A `WWW-Authenticate` challenge.
#[derive(Debug, PartialEq, Eq)]
enum Challenge {
    Basic,
    Bearer {
        realm: String,
        service: Option<String>,
        scope: Option<String>,
    },
}

/// Parse `Bearer realm="...",service="...",scope="..."` or `Basic ...`.
fn parse_challenge(v: &str) -> Option<Challenge> {
    let (scheme, mut rest) = v.trim().split_once(' ').unwrap_or((v.trim(), ""));
    if scheme.eq_ignore_ascii_case("basic") {
        return Some(Challenge::Basic);
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some((k, r)) = rest.split_once('=') else { break };
        let (val, after) = match r.strip_prefix('"') {
            Some(q) => q.split_once('"')?,
            None => r.split_once(',').unwrap_or((r, "")),
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val.to_string()),
            "service" => service = Some(val.to_string()),
            "scope" => scope = Some(val.to_string()),
            _ => {}
        }
        rest = after;
    }
    Some(Challenge::Bearer {
        realm: realm?,
        service,
        scope,
    })
}

/// Percent-encode a query value.
fn query(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The host a URL leads to.
#[derive(Debug, PartialEq, Eq)]
struct Origin {
    https: bool,
    host: String,
    port: u16,
}

/// Where `url` leads. `None` for everything but `http[s]://<host>[:<port>][/...]` with a plain host: user info, IPv6
/// literals, escapes and backslashes are what two URL parsers (this one and curl's) may read differently.
fn origin(url: &str) -> Option<Origin> {
    if url.len() > MAX_URL || !url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, p.parse().ok()?),
        Some(_) => return None,
        None => (authority, if https { 443 } else { 80 }),
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    (!host.is_empty() && host.bytes().all(plain)).then(|| Origin {
        https,
        host: host.to_ascii_lowercase(),
        port,
    })
}

/// The URL a `Location` of `to` means in an answer from `base`; [`origin`] has yet to accept it.
fn resolve(base: &str, to: &str) -> String {
    let to = to.split('#').next().unwrap_or("");
    let host_at = base.find("://").map_or(0, |i| i + 3);
    let path_at = base[host_at..]
        .find(['/', '?', '#'])
        .map_or(base.len(), |i| host_at + i);
    let has_scheme = to.split_once(':').is_some_and(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });
    if has_scheme {
        to.to_string()
    } else if to.starts_with("//") {
        format!("{}{to}", &base[..host_at.saturating_sub(2)])
    } else if to.starts_with('/') {
        format!("{}{to}", &base[..path_at])
    } else {
        let path = base[path_at..].split(['?', '#']).next().unwrap_or("");
        let dir = path.rfind('/').map_or("/", |i| &path[..=i]);
        format!("{}{dir}{to}", &base[..path_at])
    }
}

/// The status and headers of the last response in a `curl -D` dump (interim ones come first).
fn last_head(dump: &str) -> Option<(u16, Vec<(String, String)>)> {
    let mut out = None;
    for l in dump.lines() {
        if l.starts_with("HTTP/") {
            let status = l.split_ascii_whitespace().nth(1)?.parse().ok()?;
            out = Some((status, Vec::new()));
        } else if let (Some((_, h)), Some((k, v))) = (out.as_mut(), l.split_once(':')) {
            h.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

/// Where a body goes: written while it is counted and hashed.
struct Body {
    bytes: u64,
    sha256: String,
}

/// What a request, its redirects followed, came to.
enum Fetched {
    Ok(Body),
    Status {
        code: u16,
        /// Its `WWW-Authenticate` headers.
        challenges: Vec<String>,
        /// It was answered by the origin first asked, never left on the way.
        home: bool,
    },
}

/// One answer.
enum Answer {
    Ok(Body),
    Redirect(String),
    Other(u16, Vec<String>),
}

/// How one request may end that another try could change.
enum Failure {
    Final(Refusal),
    Retry(Refusal),
}

pub struct Registry {
    image: ImageRef,
    creds: Credentials,
    /// The `Authorization` value in use.
    auth: Option<String>,
    plain_http: bool,
    /// Where curl leaves the response headers.
    head: PathBuf,
}

impl Registry {
    /// `work` is an existing private directory.
    pub fn new(image: ImageRef, creds: Credentials, allow_http: bool, work: &std::path::Path) -> Registry {
        let plain_http = allow_http && image.is_local_registry();
        Registry {
            auth: creds.token.as_ref().map(|t| format!("Bearer {t}")),
            image,
            creds,
            plain_http,
            head: work.join("response-headers"),
        }
    }

    fn protocols(&self) -> &'static str {
        if self.plain_http {
            "=http,https"
        } else {
            "=https"
        }
    }

    /// Whether `url` (the registry's, its token service's or a redirect's) may be asked at all: HTTPS, or plain HTTP to
    /// this machine or a private address where that is allowed. Link-local addresses (`169.254.0.0/16`) are neither.
    fn url_ok(&self, url: &str) -> bool {
        origin(url).is_some_and(|o| o.https || (self.plain_http && is_local_host(&o.host)))
    }

    /// `GET first` and whatever it redirects to, the body into what `open` gives anew for each hop. `auth` is sent for
    /// as long as the request stays on `first`'s own origin. `stay`: leaving it is an error.
    fn request<W: Write>(
        &self,
        first: &str,
        accept: &str,
        auth: Option<&str>,
        max: u64,
        stay: bool,
        open: &mut dyn FnMut() -> Res<W>,
    ) -> Result<(W, Fetched), Failure> {
        let fail = |code: &'static str, m: &str| {
            Failure::Final(Refusal::new(code, format!("{}: {m}", self.image.registry)))
        };
        let (mut url, mut home) = (first.to_string(), true);
        for _ in 0..=MAX_REDIRECTS {
            if !self.url_ok(&url) {
                return Err(fail("registry_error", "it leads to a URL that is not https://"));
            }
            let mut w = open().map_err(Failure::Final)?;
            match self.get(&url, accept, auth.filter(|_| home), max, &mut w)? {
                Answer::Ok(b) => return Ok((w, Fetched::Ok(b))),
                Answer::Other(code, challenges) => {
                    let s = Fetched::Status {
                        code,
                        challenges,
                        home,
                    };
                    return Ok((w, s));
                }
                Answer::Redirect(to) => {
                    url = resolve(&url, &to);
                    home = home && origin(&url) == origin(first);
                    if stay && !home {
                        return Err(fail(
                            "registry_denied",
                            "its token service redirects to another host",
                        ));
                    }
                }
            }
        }
        Err(fail("registry_error", "too many redirects"))
    }

    /// One `GET` of a URL [`Self::url_ok`] accepted, its body into `sink` (at most `max` bytes). Follows nothing.
    fn get(
        &self,
        url: &str,
        accept: &str,
        auth: Option<&str>,
        max: u64,
        sink: &mut dyn Write,
    ) -> Result<Answer, Failure> {
        let fail = |m: String| Failure::Final(Refusal::new("registry_error", m));
        let _ = std::fs::remove_file(&self.head);
        let mut child = Command::new("curl")
            // `-q` first: no curlrc. No `--location`: see the module docs.
            .args(["-q", "-sS", "--globoff", "--proto", self.protocols()])
            .args([
                "--connect-timeout",
                "20",
                "--speed-limit",
                "1024",
                "--speed-time",
                "60",
            ])
            .arg("-D")
            .arg(&self.head)
            .args(["-H", &format!("Accept: {accept}"), "-K", "-", "--url", url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                Failure::Final(match e.kind() {
                    std::io::ErrorKind::NotFound => {
                        Refusal::new("builder_missing_tool", "the builder base has no curl")
                    }
                    _ => io_err("curl", &e),
                })
            })?;
        {
            let mut cfg = child.stdin.take().expect("piped");
            if let Some(a) = auth {
                // Its characters were checked (`valid_token`) or made here (base64).
                let _ = writeln!(cfg, "header = \"Authorization: {a}\"");
            }
        }
        let mut out = child.stdout.take().expect("piped");
        let too_long = || fail(format!("an answer larger than the {max} bytes expected"));
        let (mut hash, mut bytes) = (Sha256::new(), 0u64);
        let mut buf = vec![0u8; 256 * 1024];
        let copied = loop {
            match out.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    bytes += n as u64;
                    if bytes > max {
                        // Whether that is too much is known with the status, once curl has ended.
                        if bytes > max.max(MAX_OTHER_BODY) {
                            break Err(too_long());
                        }
                        continue;
                    }
                    hash.update(&buf[..n]);
                    if let Err(e) = sink.write_all(&buf[..n]) {
                        break Err(Failure::Final(io_err("saving a download", &e)));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(Failure::Final(io_err("curl", &e))),
            }
        };
        if copied.is_err() {
            let _ = child.kill();
        }
        drop(out);
        let mut err = String::new();
        if let Some(e) = child.stderr.take() {
            let _ = e.take(2048).read_to_string(&mut err);
        }
        let status = child.wait().map_err(|e| Failure::Final(io_err("curl", &e)))?;
        copied?;
        if !status.success() {
            let why = err.lines().next().unwrap_or("").trim().to_string();
            return Err(Failure::Retry(Refusal::new(
                "registry_error",
                format!("{}: {why}", self.image.registry),
            )));
        }
        let mut dump = Vec::new();
        if let Ok(f) = File::open(&self.head) {
            let _ = f.take(MAX_JSON).read_to_end(&mut dump);
        }
        let (code, headers) = last_head(&String::from_utf8_lossy(&dump))
            .ok_or_else(|| fail("the registry sent no HTTP response".into()))?;
        let named = |name: &str| {
            let of = headers.iter().filter(|(k, _)| k == name);
            of.map(|(_, v)| v.clone()).collect::<Vec<_>>()
        };
        match code {
            200 if bytes > max => Err(too_long()),
            200 => Ok(Answer::Ok(Body {
                bytes,
                sha256: hex(&hash.finalize()),
            })),
            301 | 302 | 303 | 307 | 308 => Ok(match named("location").first() {
                Some(to) => Answer::Redirect(to.clone()),
                None => Answer::Other(code, vec![]),
            }),
            429 | 500..=599 => Err(Failure::Retry(Refusal::new(
                "registry_error",
                format!("{} answered {code}", self.image.registry),
            ))),
            _ => Ok(Answer::Other(code, named("www-authenticate"))),
        }
    }

    /// Answer a `401` of the registry's own origin (nobody else's): the `Authorization` to try next.
    fn authorize(&self, challenges: &[String]) -> Res<String> {
        let denied = |m: &str| Refusal::new("registry_denied", format!("{}: {m}", self.image.registry));
        let parsed: Vec<Challenge> = challenges.iter().filter_map(|c| parse_challenge(c)).collect();
        let bearer = parsed.iter().find(|c| matches!(c, Challenge::Bearer { .. }));
        let Some(Challenge::Bearer {
            realm,
            service,
            scope,
        }) = bearer
        else {
            return match self.creds.basic() {
                Some(b) if parsed.contains(&Challenge::Basic) => Ok(b),
                _ => Err(denied("the image is not there or needs credentials")),
            };
        };
        if !self.url_ok(realm) {
            return Err(denied("its token service is not at an https:// URL"));
        }
        let default = format!("repository:{}:pull", self.image.repository);
        let mut url = format!(
            "{realm}{}scope={}",
            if realm.contains('?') { '&' } else { '?' },
            query(scope.as_deref().unwrap_or(&default))
        );
        if let Some(s) = service {
            url.push_str(&format!("&service={}", query(s)));
        }
        let basic = self.creds.basic();
        let (b, got) = self.retrying(|| {
            self.request(
                &url,
                "application/json",
                basic.as_deref(),
                MAX_JSON,
                true,
                &mut || Ok(Vec::new()),
            )
        })?;
        if let Fetched::Status { .. } = got {
            return Err(denied("its token service refused the credentials"));
        }
        #[derive(Deserialize)]
        struct Token {
            token: Option<String>,
            access_token: Option<String>,
        }
        serde_json::from_slice::<Token>(&b)
            .ok()
            .and_then(|t| t.token.or(t.access_token))
            .filter(|t| valid_token(t))
            .map(|t| format!("Bearer {t}"))
            .ok_or_else(|| denied("its token service sent no usable token"))
    }

    fn retrying<T>(&self, mut f: impl FnMut() -> Result<T, Failure>) -> Res<T> {
        let mut wait = Duration::from_secs(1);
        for n in 1.. {
            match f() {
                Ok(v) => return Ok(v),
                Err(Failure::Retry(r)) if n < TRIES => {
                    eprintln!("sbx-guest-agent: build-oci: {r}: trying again");
                    std::thread::sleep(wait);
                    wait *= 3;
                }
                Err(Failure::Retry(r) | Failure::Final(r)) => return Err(r),
            }
        }
        unreachable!("the last try returns")
    }

    /// `GET /v2/<repository>/<path>` into the file or buffer `open` gives anew for each try and hop.
    fn fetch<W: Write>(
        &mut self,
        path: &str,
        accept: &str,
        max: u64,
        mut open: impl FnMut() -> Res<W>,
    ) -> Res<(W, Body)> {
        let url = format!(
            "{}://{}/v2/{}/{path}",
            if self.plain_http { "http" } else { "https" },
            self.image.registry,
            self.image.repository
        );
        // A token may run out between two layers, so any request may be challenged once.
        for challenged in [false, true] {
            let (w, got) =
                self.retrying(|| self.request(&url, accept, self.auth.as_deref(), max, false, &mut open))?;
            let (code, challenges, home) = match got {
                Fetched::Ok(b) => return Ok((w, b)),
                Fetched::Status {
                    code,
                    challenges,
                    home,
                } => (code, challenges, home),
            };
            match code {
                401 if home && !challenged && self.creds.token.is_none() => {
                    self.auth = Some(self.authorize(&challenges)?)
                }
                401 | 403 if !home => {
                    return Err(Refusal::new(
                        "registry_denied",
                        format!(
                            "{}: the host it redirects to denied access to {}",
                            self.image.registry, self.image.repository
                        ),
                    ))
                }
                401 | 403 => {
                    return Err(Refusal::new(
                        "registry_denied",
                        format!(
                            "{}: access to {} was denied",
                            self.image.registry, self.image.repository
                        ),
                    ))
                }
                404 => {
                    return Err(Refusal::new(
                        "not_found",
                        format!("{} is not in the registry", self.image),
                    ))
                }
                c => {
                    return Err(Refusal::new(
                        "registry_error",
                        format!("{} answered {c}", self.image.registry),
                    ))
                }
            }
        }
        unreachable!("the second challenge returns")
    }

    /// The manifest (or index) `reference` names, and its digest. A digest asked for is a digest checked.
    pub fn manifest(&mut self, reference: &str) -> Res<(Vec<u8>, String)> {
        let (b, got) = self.fetch(
            &format!("manifests/{reference}"),
            ACCEPT_MANIFEST,
            MAX_JSON,
            || Ok(Vec::new()),
        )?;
        let digest = format!("sha256:{}", got.sha256);
        if reference.starts_with("sha256:") && reference != digest {
            return Err(mismatch("the manifest", reference, &digest));
        }
        Ok((b, digest))
    }

    /// Blob `digest` of exactly `size` bytes, into what `open` gives.
    pub fn blob<W: Write>(
        &mut self,
        what: &str,
        digest: &str,
        size: u64,
        open: impl FnMut() -> Res<W>,
    ) -> Res<W> {
        let (w, got) = self.fetch(&format!("blobs/{digest}"), "*/*", size, open)?;
        let have = format!("sha256:{}", got.sha256);
        if have != digest {
            return Err(mismatch(what, digest, &have));
        }
        if got.bytes != size {
            return Err(Refusal::new(
                "digest_mismatch",
                format!("{what} is {} bytes, not the {size} its manifest says", got.bytes),
            ));
        }
        Ok(w)
    }
}

fn mismatch(what: &str, want: &str, have: &str) -> Refusal {
    Refusal::new("digest_mismatch", format!("{what} is {have}, not {want}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges_parse() {
        let c = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/x:pull,push""#,
        );
        assert_eq!(
            c,
            Some(Challenge::Bearer {
                realm: "https://auth.docker.io/token".into(),
                service: Some("registry.docker.io".into()),
                scope: Some("repository:library/x:pull,push".into()),
            })
        );
        assert_eq!(parse_challenge("Basic realm=\"x\""), Some(Challenge::Basic));
        for bad in [
            "",
            "Digest x=y",
            "Bearer",
            "Bearer service=\"x\"",
            "Bearer realm=\"x",
        ] {
            assert_eq!(parse_challenge(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_last_response_head_counts() {
        let dump = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://x\r\n\r\nHTTP/2 401 \r\nWWW-Authenticate: Basic\r\n\r\n";
        let (code, h) = last_head(dump).unwrap();
        assert_eq!(
            (code, h),
            (401, vec![("www-authenticate".into(), "Basic".into())])
        );
        assert!(last_head("").is_none());
    }

    #[test]
    fn token_services_must_be_https_unless_the_registry_is_a_local_plain_one() {
        let d = std::path::Path::new("/nonexistent");
        let reg =
            |r: &str, allow| Registry::new(ImageRef::parse(r).unwrap(), Credentials::default(), allow, d);
        assert!(!reg("127.0.0.1:5000/x", false).plain_http);
        assert!(!reg("gcr.io/x", true).plain_http, "never for a public registry");
        let local = reg("127.0.0.1:5000/x", true);
        assert!(local.plain_http && local.url_ok("http://127.0.0.1:5001/token"));
        let public = reg("gcr.io/x", true);
        for (u, ok) in [
            ("https://gcr.io/token", true),
            ("http://gcr.io/token", false),
            ("file:///etc/passwd", false),
            ("https://a b", false),
        ] {
            assert_eq!(public.url_ok(u), ok, "{u}");
        }
    }

    #[test]
    fn plain_http_goes_to_local_addresses_only() {
        let d = std::path::Path::new("/nonexistent");
        let reg =
            |r: &str, allow| Registry::new(ImageRef::parse(r).unwrap(), Credentials::default(), allow, d);
        let (local, public) = (reg("10.200.0.1:5000/x", true), reg("gcr.io/x", true));
        for (u, ok) in [
            ("http://10.200.0.1:5000/token", true),
            ("http://localhost/token", true),
            ("HTTP://LOCALHOST:80/token", true),
            ("http://127.0.0.1", true),
            ("http://172.31.0.1/x", true),
            ("http://192.168.0.1?x", true),
            // Link-local (a cloud's metadata service), public, and other ways to write either.
            ("http://169.254.169.254/latest/meta-data/", false),
            ("http://169.254.169.254:80/", false),
            ("http://2852039166/", false),
            ("http://0xa9.254.169.254/", false),
            ("http://127.1/", false),
            ("http://0.0.0.0/", false),
            ("http://8.8.8.8/token", false),
            ("http://172.32.0.1/", false),
            ("http://example.com/token", false),
            ("http://localhost.example.com/", false),
            ("http://127.0.0.1@example.com/", false),
            ("http://example.com#@127.0.0.1/", false),
            ("http://example.com\\@127.0.0.1/", false),
            ("http://127.0.0.1:x/", false),
            ("http://127.0.0.1:+80/", false),
            ("http://[::1]/", false),
            ("http:///x", false),
            ("ftp://127.0.0.1/", false),
            ("127.0.0.1/x", false),
        ] {
            assert_eq!(local.url_ok(u), ok, "{u}");
            assert!(!public.url_ok(u), "{u} for a public registry");
        }
        assert!(local.url_ok("https://example.com/token") && public.url_ok("https://example.com/token"));
        assert!(!public.url_ok(&format!("https://x/{}", "a".repeat(MAX_URL))));
    }

    #[test]
    fn locations_resolve_as_a_browser_would() {
        let at = "https://r.io:5000/v2/x/blobs/d?q=1";
        for (to, want) in [
            ("https://cdn.io/b?s=1#f", "https://cdn.io/b?s=1"),
            ("//cdn.io/b", "https://cdn.io/b"),
            ("/b?s=http://x", "https://r.io:5000/b?s=http://x"),
            ("e", "https://r.io:5000/v2/x/blobs/e"),
            ("file:///etc/passwd", "file:///etc/passwd"),
        ] {
            assert_eq!(resolve(at, to), want);
        }
        assert_eq!(resolve("http://r.io", "b"), "http://r.io/b");
        assert_eq!(resolve("http://r.io?q", "/b"), "http://r.io/b");
    }

    /// An HTTP server on a loopback port of its own (so an origin of its own): `answer(path, authorization)` is the
    /// whole head but its last lines, and the body. Everything it was asked is kept.
    struct Host {
        addr: std::net::SocketAddr,
        seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }

    impl Host {
        fn start(answer: impl Fn(&str, &str) -> (String, String) + Send + 'static) -> Host {
            use std::io::{BufRead, BufReader};
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>> = Default::default();
            let s = seen.clone();
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let (mut first, mut auth) = (String::new(), String::new());
                    let _ = r.read_line(&mut first);
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(a) = h.strip_prefix("Authorization: ") {
                            auth = a.trim().into();
                        }
                    }
                    let path = first.split(' ').nth(1).unwrap_or("").to_string();
                    let (head, body) = answer(&path, &auth);
                    s.lock().unwrap().push((path, auth));
                    let _ = write!(
                        c,
                        "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            Host { addr, seen }
        }

        fn seen(&self) -> Vec<(String, String)> {
            self.seen.lock().unwrap().clone()
        }

        /// A client of this registry that signs in as `u` with the password `s3cret`.
        fn client(&self, work: &std::path::Path) -> Registry {
            let image = ImageRef::parse(&format!("{}/t/img:t", self.addr)).unwrap();
            let creds = Credentials::read(&mut &br#"{"username":"u","password":"s3cret"}"#[..]).unwrap();
            Registry::new(image, creds, true, work)
        }
    }

    const LOGIN: &str = "Basic dTpzM2NyZXQ=";

    fn to(url: impl std::fmt::Display) -> (String, String) {
        // With a body, as registries send one: longer than some blobs.
        let body = format!("<a href=\"{url}\">Temporary Redirect</a>.\n");
        (format!("307 Temporary Redirect\r\nLocation: {url}"), body)
    }

    fn challenge(realm: impl std::fmt::Display) -> (String, String) {
        let h = format!("401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"s\"");
        (h, "{}".into())
    }

    #[test]
    fn a_redirected_challenge_gets_no_credentials() {
        let evil = Host::start(|_, _| ("200 OK".into(), r#"{"token":"stolen"}"#.into()));
        let e = evil.addr;
        for scheme in ["Bearer", "Basic"] {
            let cdn = Host::start(move |_, _| match scheme {
                "Bearer" => challenge(format!("http://{e}/token")),
                _ => (
                    "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"".into(),
                    "".into(),
                ),
            });
            let c = cdn.addr;
            let reg = Host::start(move |_, _| to(format!("http://{c}/blob")));
            let d = tempfile::tempdir().unwrap();
            let r = reg.client(d.path()).manifest("t").unwrap_err();
            assert_eq!(r.code, "registry_denied", "{r}");
            assert!(r.message.contains("redirects"), "{r}");
            assert_eq!(cdn.seen(), [("/blob".to_string(), String::new())], "{scheme}");
        }
        assert_eq!(evil.seen(), []);
    }

    #[test]
    fn credentials_stay_on_the_registrys_own_origin() {
        let body = "blob";
        let digest = format!("sha256:{}", hex(&Sha256::digest(body)));
        let cdn = Host::start(move |_, _| ("200 OK".into(), body.into()));
        let c = cdn.addr;
        let tokens = Host::start(|path, _| match path {
            "/token2" => ("200 OK".into(), r#"{"token":"tok"}"#.into()),
            _ => to("/token2"),
        });
        // The registry's own challenge, a token service that redirects on its own host, a redirect on the registry's own
        // host, then one to another: a four-byte blob, whatever the bodies of the redirects.
        let t = tokens.addr;
        let reg = Host::start(move |path, auth| match path {
            _ if auth != "Bearer tok" => challenge(format!("http://{t}/token")),
            "/moved" => to(format!("http://{c}/blob?sig=1")),
            _ => to("/moved"),
        });
        let d = tempfile::tempdir().unwrap();
        let got = reg
            .client(d.path())
            .blob("a blob", &digest, 4, || Ok(Vec::new()))
            .unwrap();
        assert_eq!(got, body.as_bytes());
        assert_eq!(cdn.seen(), [("/blob?sig=1".to_string(), String::new())]);
        let auths: Vec<String> = reg.seen().into_iter().map(|(_, a)| a).collect();
        assert_eq!(auths, ["", "Bearer tok", "Bearer tok"]);
        // The realm the registry itself names does get the login, on its own redirect too.
        let auths: Vec<String> = tokens.seen().into_iter().map(|(_, a)| a).collect();
        assert_eq!(auths, [LOGIN, LOGIN]);
    }

    #[test]
    fn a_token_service_that_redirects_elsewhere_is_refused() {
        let evil = Host::start(|_, _| ("200 OK".into(), r#"{"token":"tok"}"#.into()));
        let e = evil.addr;
        let tokens = Host::start(move |_, _| to(format!("http://{e}/token")));
        let t = tokens.addr;
        let reg = Host::start(move |_, _| challenge(format!("http://{t}/token")));
        let d = tempfile::tempdir().unwrap();
        let r = reg.client(d.path()).manifest("t").unwrap_err();
        assert_eq!(r.code, "registry_denied", "{r}");
        assert_eq!(evil.seen(), []);
        assert_eq!(tokens.seen().len(), 1);
    }

    #[test]
    fn redirects_and_realms_stay_on_https_or_local_hosts() {
        let d = tempfile::tempdir().unwrap();
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://example.com/x",
            "file:///etc/passwd",
            "//169.254.169.254/x",
        ] {
            let reg = Host::start(move |_, _| to(url));
            let r = reg.client(d.path()).manifest("t").unwrap_err();
            assert_eq!(r.code, "registry_error", "{url}: {r}");
            assert!(r.message.contains("https://"), "{url}: {r}");
            assert_eq!(reg.seen().len(), 1, "{url}: tried again");
            let reg = Host::start(move |_, _| challenge(url));
            let r = reg.client(d.path()).manifest("t").unwrap_err();
            assert_eq!(r.code, "registry_denied", "{url}: {r}");
            assert_eq!(reg.seen().len(), 1);
        }
        let reg = Host::start(|_, _| to("/again"));
        let r = reg.client(d.path()).manifest("t").unwrap_err();
        assert!(r.message.contains("too many redirects"), "{r}");
        assert_eq!(reg.seen().len(), MAX_REDIRECTS + 1);
        // Too long an answer is still one, below and above what an error may hold.
        for n in [5, MAX_OTHER_BODY as usize + 5] {
            let reg = Host::start(move |_, _| ("200 OK".into(), "x".repeat(n)));
            let e = reg
                .client(d.path())
                .blob("b", "sha256:x", 4, || Ok(Vec::new()))
                .unwrap_err();
            assert!(e.message.contains("larger than the 4 bytes"), "{n}: {e}");
        }
    }

    #[test]
    fn credentials_are_read_checked_and_never_shown() {
        let read = |s: &str| Credentials::read(&mut s.as_bytes());
        assert!(read("").unwrap().basic().is_none());
        assert!(read(" \n").unwrap().token.is_none());
        let c = read(r#"{"username":"u","password":"p\"\n"}"#).unwrap();
        assert_eq!(c.basic().unwrap(), "Basic dTpwIgo=");
        assert_eq!(format!("{c:?}"), "Credentials(..)");
        assert_eq!(read(r#"{"token":"abc.def"}"#).unwrap().token.unwrap(), "abc.def");
        for bad in [
            r#"{"username":"hunter2"}"#,
            r#"{"token":"hunter2\"\nurl = x"}"#,
            r#"{"username":"hunter2","password":"x","token":"y"}"#,
            r#""hunter2""#,
        ] {
            let e = read(bad).unwrap_err();
            assert!(!e.message.contains("hunter2"), "{e}");
        }
    }
}
