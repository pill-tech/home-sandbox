//! Home Sandbox as a Pill sandbox provider.
//!
//! `pill-sandbox-home` speaks the Pill Sandbox Plugin API v1 with the v1.1 additions (`endpoint`, `resume`, warm
//! bases, `create --from` / `--inbound` / `--isolated`), v1.2 sizing (`describe`'s `resources`, `create --size` /
//! `--vcpu` / `--ram-gb`) and v1.4 endpoint revocation (`endpoint-revoke`, `endpoint`'s `lifetime`); see Pill's
//! `docs/pill-sandbox-plugin-spec.md` and this repository's `docs/pill-integration.md`. It talks to home-sandboxd's
//! HTTP/WebSocket API: one command per call, one JSON object on
//! stdout, `{"error": {"code", "message"}}` with a non-zero exit for anything that did not work (2: bad arguments or
//! input, 3: unsupported, 1: everything else).
//!
//! Its token comes from `PILL_SANDBOX_CREDENTIAL` (else `HOME_SANDBOX_TOKEN`): a bare token, or `{"url","token"}`
//! packed into the one secret (with an optional, non-secret `"default_image"`). The secret is never read from disk and never printed: every output is scrubbed of the raw
//! credential, the token and any `_token=` URL key (any case, percent-encoded too), panics included. Pill owns
//! failover: an unreachable, paused or full host is refused fast (`unavailable` within the connect timeout,
//! `provider_paused`, `capacity_exhausted`), never retried elsewhere here.
//!
//! Settings a provider may give beside the credential: `PILL_SANDBOX_HOME_CONNECT_MS`, the connect timeout (350 ms
//! unless set, at most 5000 for a host across a WAN), `PILL_SANDBOX_HOME_DEFAULT_IMAGE`, the `default_image` of a
//! credential that names none, and `PILL_SANDBOX_HOME_HEAVY_ONLY` (`1` or `true`), a provider without endpoints and warm
//! bases.

pub mod exec;
pub mod http;
pub mod untar;

use http::{segment, Api, ApiError};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The name the secret is declared under.
pub const KEY_VAR: &str = "HOME_SANDBOX_TOKEN";
/// The name pill always gives the secret.
pub const CREDENTIAL_VAR: &str = "PILL_SANDBOX_CREDENTIAL";
/// home-sandboxd on this machine (OSS Phase 2: no site address is built in). A remote host comes from the packed
/// credential's `url` or `HOME_SANDBOX_URL`.
pub const DEFAULT_URL: &str = "http://127.0.0.1:7420";
/// `--isolated`: the home-relative dir home-sandboxd scrubs on top of its own credential stores (Pill's node state:
/// harness grants, the sandbox secret, the seed, logs, anything a later release adds there; BOOTSTRAP makes them
/// again) ...
pub const ISOLATE_SCRUB_EXTRA: &[&str] = &[".pill"];
/// ... all but the `pill-node` the hub staged into `.pill/bin` for a warm base, kept only as a real directory (without
/// it the guest falls back to the EROFS base's older `/usr/local/bin/pill-node`).
pub const ISOLATE_PRESERVE: &[&str] = &[".pill/bin"];
/// The base `--image default` (or a size alone) boots, unless the packed credential names a `default_image` or
/// [`DEFAULT_IMAGE_VAR`] does.
pub const DEFAULT_IMAGE: &str = "generic";
/// The `default_image` of a credential that names none (a bare token, or a packed one without it).
pub const DEFAULT_IMAGE_VAR: &str = "PILL_SANDBOX_HOME_DEFAULT_IMAGE";
/// The connect timeout in milliseconds ([`connect_timeout`]).
pub const CONNECT_VAR: &str = "PILL_SANDBOX_HOME_CONNECT_MS";
/// Whether the provider only runs heavy jobs ([`Env::heavy_only`]).
pub const HEAVY_ONLY_VAR: &str = "PILL_SANDBOX_HOME_HEAVY_ONLY";
/// The folder `exec` runs in and `sync` copies back.
pub const WORK_DIR: &str = "/workspace";
/// `--inbound` modes, as Pill's boat model has them (#77 #8): `home-only` (the tightest: no public endpoint, while the
/// hub's private, keyed endpoint still works) and `open`. home-sandboxd's own `closed` (no endpoint at all, private
/// ones included) is not offered: a non-owner thread sandbox asked for the tightest mode must still reach its hub.
pub const INBOUND_MODES: &[&str] = &["home-only", "open"];
/// `--ttl` bounds home-sandboxd takes (`ttl_s`).
const TTL_LEAST_S: u64 = 60;
const TTL_MOST_S: u64 = 86_400;
/// One plain request, and everything a read or stop may take (pill gives it 30 s).
const REQUEST: Duration = Duration::from_secs(25);
/// #77 #10: how long home-sandboxd may take to answer a fast control-plane read (`count`, `list`, `status`, the
/// polls of `create` and `resume`) and a fast change (`POST /v1/sandboxes`, `.../resume`, `.../endpoints`, `DELETE`),
/// so a daemon that accepts but does not answer fails over in seconds. `stop`, `warm save` and `sync` keep
/// [`REQUEST`] or their own long waits.
pub const FAST_READ: Duration = Duration::from_secs(3);
pub const FAST_CHANGE: Duration = Duration::from_secs(5);
const OVERALL_MS: u64 = 25_000;
/// v1.1 long calls: most they wait when pill gives `PILL_SANDBOX_TIMEOUT_S` (cut to end 3 s before it).
const CREATE_WAIT_MS: u64 = 180_000;
const RESUME_WAIT_MS: u64 = 120_000;
const SAVE_WAIT_MS: u64 = 600_000;
const ANSWER_MARGIN: Duration = Duration::from_secs(3);
/// How long a command may run (pill gives `exec` 120 s), and `sync`.
pub const COMMAND_MS: u64 = 115_000;
/// The exit code of a command stopped for running too long (as `timeout`).
pub const TIMED_OUT_EXIT: i32 = 124;

/// A command's end: what it prints, and the code it exits with.
#[derive(Debug, Clone, PartialEq)]
pub struct Fail {
    pub exit: i32,
    pub code: String,
    pub message: String,
}

impl Fail {
    pub fn new(exit: i32, code: &str, message: impl Into<String>) -> Fail {
        Fail {
            exit,
            code: code.into(),
            message: message.into(),
        }
    }
    fn usage(message: impl Into<String>) -> Fail {
        Fail::new(2, "bad_args", message)
    }
    fn invalid_input(message: impl Into<String>) -> Fail {
        Fail::new(2, "invalid_input", message)
    }
    pub fn json(&self) -> Value {
        json!({ "error": { "code": self.code, "message": self.message } })
    }
}

/// home-sandboxd's refusals passed on by their own code.
const PASSED_ON: &[&str] = &[
    "capacity_exhausted",
    "provider_paused",
    "snapshot_expired",
    "resume_failed",
    "sandbox_stopping",
    "inbound_closed",
    "not_running",
    "endpoint_unconfigured",
    "conflict",
    "sync_too_large",
    "insufficient_storage",
    "agent_unavailable",
    "agent_timeout",
];

impl From<ApiError> for Fail {
    fn from(err: ApiError) -> Fail {
        let msg = err.to_string();
        match &err {
            ApiError::Network(m) => Fail::new(1, "unavailable", m.clone()),
            ApiError::Timeout(m) => Fail::new(1, "timeout", m.clone()),
            ApiError::BadAnswer(m) => Fail::new(1, "bad_answer", m.clone()),
            ApiError::Status {
                status,
                code,
                message,
            } => match (*status, code.as_str()) {
                (_, "unknown_image") => Fail::new(1, "not_found", message.clone()),
                (_, c) if PASSED_ON.contains(&c) => Fail::new(1, c, message.clone()),
                (400, _) => Fail::new(2, "invalid_input", message.clone()),
                (401 | 403, _) => Fail::new(1, "unauthorized", message.clone()),
                (404 | 410, _) => Fail::new(1, "not_found", message.clone()),
                // No JSON error body (a proxy, or an exec refused before the WebSocket upgrade whose body the
                // handshake did not keep): the status says what it was.
                (409, c) if c.starts_with("http_") => Fail::new(1, "conflict", msg),
                (500, c) if c.starts_with("http_") => Fail::new(1, "internal", msg),
                (502..=504, c) if c.starts_with("http_") => Fail::new(1, "unavailable", msg),
                (_, c) => Fail::new(1, c, message.clone()),
            },
        }
    }
}

/// What a command printed, and what it exits with.
pub enum Done {
    /// One JSON object on stdout, exit 0.
    Json(Value),
    /// `exec`: the sandbox's own exit code (its output was streamed already).
    Exit(i32),
}

/// Where the plugin runs: its environment, read once.
pub struct Env {
    /// The raw secret as given (redacted everywhere).
    pub credential: Option<String>,
    pub token: Option<String>,
    pub url: String,
    /// The base `--image default` boots, when the credential ([`Credential::default_image`]) or else
    /// [`DEFAULT_IMAGE_VAR`] names one ([`default_image_or`]).
    pub default_image: Result<Option<String>, String>,
    pub poll: Duration,
    pub overall: Duration,
    pub create_wait: Duration,
    pub resume_wait: Duration,
    pub save_wait: Duration,
    pub command: Duration,
    /// TCP connect timeout ([`connect_timeout`]).
    pub connect: Duration,
    /// [`HEAVY_ONLY_VAR`] is `1` or `true`: this provider only runs heavy jobs, so `describe` offers no endpoints and no
    /// warm bases, and `endpoint`, `endpoint-revoke` and `warm` are `unsupported`.
    pub heavy_only: bool,
}

/// [`CONNECT_VAR`]'s connect timeout: at most [`http::MAX_CONNECT_TIMEOUT`], and [`http::CONNECT_TIMEOUT`] when it is
/// unset, empty, `0` or not a whole number (so never zero, which std refuses).
pub fn connect_timeout(raw: Option<&str>) -> Duration {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
        .map_or(http::CONNECT_TIMEOUT, Duration::from_millis)
        .min(http::MAX_CONNECT_TIMEOUT)
}

/// The credential's `default_image`, else [`DEFAULT_IMAGE_VAR`]'s (`raw`, trimmed; empty is unset). What the credential
/// says wins, an invalid name included. An invalid name in the variable is an `Err` as well, refused the same way
/// (`bad_credential`): a heavy-job host never quietly boots `generic`.
pub fn default_image_or(
    credential: Result<Option<String>, String>,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    match (credential, raw.map(str::trim).filter(|s| !s.is_empty())) {
        (Ok(None), Some(s)) if image_name(s) => Ok(Some(s.to_owned())),
        (Ok(None), Some(_)) => Err(format!(
            "{DEFAULT_IMAGE_VAR} is not a base name ([a-z0-9][a-z0-9._-]*, no size)"
        )),
        (credential, _) => credential,
    }
}

/// The seconds pill gives the whole call (`PILL_SANDBOX_TIMEOUT_S`), when it gives a number of them.
pub fn call_timeout(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|t| t.trim().parse::<u64>().ok()).filter(|t| *t > 0)
}

/// `wait`, cut to end [`ANSWER_MARGIN`] before the time pill gives the whole call, when it gives one.
pub fn within_call(wait: Duration, call_s: Option<u64>) -> Duration {
    match call_s {
        Some(t) => wait.min(
            Duration::from_secs(t)
                .saturating_sub(ANSWER_MARGIN)
                .max(Duration::from_secs(1)),
        ),
        None => wait,
    }
}

/// What a credential holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    pub url: String,
    pub token: String,
    /// The base `--image default` (or a size alone) boots, when the packed credential names one (`None`:
    /// [`DEFAULT_IMAGE_VAR`]'s, else [`DEFAULT_IMAGE`]). Naming one, `generic` included, also leaves the size of an
    /// unsized create to that host's home-sandboxd ([`create_body`]). `Err` (why) for one that is not a base name: every
    /// call that needs the daemon is then refused (`bad_credential`), with the token still known, so still redacted.
    pub default_image: Result<Option<String>, String>,
}

/// A credential: a bare token, or `{"url": "http://...", "token": "...", "default_image": "heavy-ci"}` (`url` and
/// `default_image` optional).
pub fn parse_credential(raw: &str, url_var: Option<&str>) -> Result<Credential, String> {
    let t = raw.trim();
    if t.starts_with('{') {
        let v: Value =
            serde_json::from_str(t).map_err(|_| "the packed credential is not valid JSON".to_string())?;
        let token = v["token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("the packed credential has no \"token\"")?;
        let url = v["url"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| url_var.map(str::to_owned))
            .unwrap_or_else(|| DEFAULT_URL.into());
        let default_image = match &v["default_image"] {
            Value::Null => Ok(None),
            Value::String(s) if s.is_empty() => Ok(None),
            Value::String(s) if image_name(s) => Ok(Some(s.clone())),
            _ => Err(
                "the packed credential's \"default_image\" is not a base name ([a-z0-9][a-z0-9._-]*, no size)".into(),
            ),
        };
        return Ok(Credential {
            url,
            token: token.to_string(),
            default_image,
        });
    }
    Ok(Credential {
        url: url_var.unwrap_or(DEFAULT_URL).to_string(),
        token: t.to_string(),
        default_image: Ok(None),
    })
}

impl Env {
    pub fn from_process() -> Env {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let millis = |name: &str, default: u64| {
            Duration::from_millis(var(name).and_then(|v| v.parse().ok()).unwrap_or(default))
        };
        let call_s = call_timeout(var("PILL_SANDBOX_TIMEOUT_S").as_deref());
        let wait = |name: &str, given: u64, not_given: u64| {
            let asked: Option<u64> = var(name).and_then(|v| v.parse().ok());
            within_call(
                Duration::from_millis(asked.unwrap_or(if call_s.is_some() { given } else { not_given })),
                call_s,
            )
        };
        let credential = var(CREDENTIAL_VAR).or_else(|| var(KEY_VAR));
        let url_var = var("HOME_SANDBOX_URL");
        let (url, token, default_image) = match credential
            .as_deref()
            .map(|c| parse_credential(c, url_var.as_deref()))
        {
            Some(Ok(c)) => (c.url, Some(c.token), c.default_image),
            _ => (
                url_var.clone().unwrap_or_else(|| DEFAULT_URL.into()),
                None,
                Ok(None),
            ),
        };
        Env {
            credential,
            token,
            url,
            default_image: default_image_or(default_image, var(DEFAULT_IMAGE_VAR).as_deref()),
            poll: millis("PILL_SANDBOX_HOME_POLL_MS", 250),
            overall: millis("PILL_SANDBOX_HOME_DEADLINE_MS", OVERALL_MS),
            create_wait: wait("PILL_SANDBOX_HOME_CREATE_WAIT_MS", CREATE_WAIT_MS, CREATE_WAIT_MS),
            resume_wait: wait("PILL_SANDBOX_HOME_RESUME_WAIT_MS", RESUME_WAIT_MS, OVERALL_MS),
            save_wait: wait("PILL_SANDBOX_HOME_SAVE_WAIT_MS", SAVE_WAIT_MS, OVERALL_MS),
            command: within_call(millis("PILL_SANDBOX_HOME_COMMAND_MS", COMMAND_MS), call_s),
            connect: connect_timeout(var(CONNECT_VAR).as_deref()),
            heavy_only: var(HEAVY_ONLY_VAR).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        }
    }

    /// The base the packed credential (else [`DEFAULT_IMAGE_VAR`]) names for `--image default`, or `bad_credential` when
    /// it names an invalid one.
    pub fn default_image(&self) -> Result<Option<&str>, Fail> {
        self.default_image
            .as_ref()
            .map(Option::as_deref)
            .map_err(|m| Fail::new(1, "bad_credential", m))
    }

    pub fn api(&self) -> Result<Api, Fail> {
        let token = match (&self.token, &self.credential) {
            (Some(t), _) => t.clone(),
            (None, Some(_)) => {
                return Err(Fail::new(
                    1,
                    "bad_credential",
                    "the credential could not be read (a token, or {\"url\",\"token\"})",
                ))
            }
            (None, None) => {
                return Err(Fail::new(
                    1,
                    "no_credential",
                    format!("no home-sandboxd token: set {CREDENTIAL_VAR} (or {KEY_VAR})"),
                ))
            }
        };
        self.default_image()?;
        let mut api = Api::new(&self.url, &token).map_err(|m| Fail::new(1, "bad_credential", m))?;
        api.connect = self.connect;
        Ok(api)
    }

    /// Every value no output may show.
    pub fn secrets(&self) -> Vec<String> {
        [self.credential.clone(), self.token.clone()]
            .into_iter()
            .flatten()
            .filter(|s| s.len() >= 4)
            .collect()
    }
}

/// The end of a call that may take `overall` in all.
pub struct Deadline {
    at: Instant,
    what: &'static str,
    overall: Duration,
}

impl Deadline {
    pub fn within(overall: Duration, what: &'static str) -> Deadline {
        Deadline {
            at: Instant::now() + overall,
            what,
            overall,
        }
    }
    pub fn left(&self) -> Duration {
        self.at.saturating_duration_since(Instant::now())
    }
    /// [`Deadline::request`], and at most `cap` (a fast call's own bound).
    pub fn request_within(&self, cap: Duration) -> Result<Duration, Fail> {
        Ok(self.request()?.min(cap))
    }

    /// The time one more request may take: [`REQUEST`] at most, never past the end.
    pub fn request(&self) -> Result<Duration, Fail> {
        let left = self.left();
        if left < Duration::from_millis(100) {
            return Err(Fail::new(
                1,
                "timeout",
                format!(
                    "`{}` did not finish within {} ms",
                    self.what,
                    self.overall.as_millis()
                ),
            ));
        }
        Ok(left.min(REQUEST))
    }
}

/// `text` with every occurrence of each secret hidden.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_owned();
    // Longest first, so a token inside its packed credential is hidden whole.
    let mut s: Vec<&String> = secrets.iter().filter(|s| s.len() >= 4).collect();
    s.sort_by_key(|x| std::cmp::Reverse(x.len()));
    for secret in s {
        out = out.replace(secret.as_str(), "[redacted]");
    }
    out
}

/// How a URL's key starts, in any case, plain or percent-encoded.
const TOKEN_MARKS: [&str; 4] = ["_token=", "_token%3d", "%5ftoken=", "%5ftoken%3d"];

/// Whether a URL carries a key (`_token=`, in any case or encoding).
pub fn has_url_token(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    TOKEN_MARKS.iter().any(|m| lower.contains(m))
}

/// `text` with the value of every `_token=` query parameter hidden, in any case and percent-encoded too (Pill's own
/// rule, from `sandbox-boat`). Hiding too much is fine.
pub fn redact_url_tokens(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some((start, mark)) = TOKEN_MARKS
        .iter()
        .filter_map(|m| lower[at..].find(m).map(|i| (at + i, m.len())))
        .min()
    {
        let value = start + mark;
        out.push_str(&text[at..value]);
        let tail = &lower[value..];
        let end = tail
            .char_indices()
            .find(|(i, c)| {
                matches!(c, '&' | '#' | '"' | '\'' | '<' | '>' | '\\')
                    || c.is_whitespace()
                    || tail[*i..].starts_with("%26")
            })
            .map(|(i, _)| i)
            .unwrap_or(tail.len());
        if end > 0 {
            out.push_str("[redacted]");
        }
        at = value + end;
    }
    out.push_str(&text[at..]);
    out
}

/// Everything an error may not show: the secrets, then URL keys.
pub fn scrub(text: &str, secrets: &[String]) -> String {
    redact_url_tokens(&redact(text, secrets))
}

/// A sandbox id as the spec allows one.
pub fn sandbox_id(id: &str) -> Result<&str, Fail> {
    if id.is_empty() {
        return Err(Fail::usage("name the sandbox after `--`"));
    }
    if id.starts_with('-') {
        return Err(Fail::usage("a sandbox's id does not start with `-`"));
    }
    if id.contains(['\0', '\n', '\r']) {
        return Err(Fail::usage("a sandbox's id holds no line break or NUL"));
    }
    Ok(id)
}

/// A warm base's name: `[a-z0-9][a-z0-9-]{0,62}`.
pub fn base_name(name: &str) -> Result<&str, Fail> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    if !ok {
        return Err(Fail::invalid_input(
            "a warm base's name is 1 to 63 lowercase letters, digits or dashes, starting with a letter or digit",
        ));
    }
    Ok(name)
}

/// A port a service listens on in the sandbox.
pub fn port(raw: &str) -> Result<u16, Fail> {
    match raw.parse::<u32>() {
        Ok(p @ 1..=65535) if !raw.starts_with('+') => Ok(p as u16),
        _ => Err(Fail::invalid_input(format!(
            "`--port` is a port from 1 to 65535, not `{}`",
            raw.chars().take(20).collect::<String>()
        ))),
    }
}

/// `--inbound`'s value: one of home-sandboxd's modes.
pub fn inbound_mode(mode: &str) -> Result<&'static str, Fail> {
    INBOUND_MODES.iter().copied().find(|m| *m == mode).ok_or_else(|| {
        Fail::invalid_input(format!(
            "`--inbound` is one of {}, not `{}`",
            INBOUND_MODES.join(", "),
            mode.chars().take(40).collect::<String>()
        ))
    })
}

/// Every size `--size` and `--image` take (`--image` alone or as `<base>:<size>`).
pub const SIZES: [&str; 7] = ["micro", "thread", "small", "default", "medium", "large", "xlarge"];

/// `(vcpu, mem_mib, disk_gib)` of a size. Phase 5: pill's `default` (warm-base staging and cloud agent threads) and its
/// `thread` / `small` aliases are the lightweight thread sandbox, 2 vCPU / 2 GiB / a 16 GiB sparse upper (home-sandboxd's
/// own default too); `micro` is half that. `medium` / `large` / `xlarge` are explicit overrides for heavier work.
pub fn preset(size: &str) -> Option<(u32, u32, u32)> {
    match size {
        "micro" => Some((1, 1024, 8)),
        "default" | "thread" | "small" => Some((2, 2048, 16)),
        "medium" => Some((4, 8192, MEDIUM_DISK_GIB)),
        "large" => Some((8, 16384, LARGE_DISK_GIB)),
        "xlarge" => Some((16, 32768, XLARGE_DISK_GIB)),
        _ => None,
    }
}

/// The sizes `describe` lists, smallest first ([`SIZES`] without `thread`, an alias of `default` kept for `create`).
const LISTED_SIZES: [&str; 6] = ["micro", "small", "default", "medium", "large", "xlarge"];
/// The most `--vcpu` and `--ram-gb` take: home-sandboxd's own per-VM bounds.
pub const MAX_VCPU: u32 = 16;
pub const MAX_RAM_GB: u32 = 32;
/// The largest sparse upper home-sandboxd takes (its `DISK_GIB` ceiling): no size may ask for more.
pub const MAX_DISK_GIB: u32 = 256;
/// The sparse uppers of `medium`, `large` and `xlarge`, also what `--ram-gb` gets from their RAM on ([`disk_for`]).
/// `large`: a Rust workspace's test build peaked at 91 GiB. home-sandboxd admits a live upper at its whole cap, so a
/// bigger one costs a small pool concurrent sandboxes (docs/pill-integration.md, section 3, *Disk*).
const MEDIUM_DISK_GIB: u32 = 32;
const LARGE_DISK_GIB: u32 = 112;
const XLARGE_DISK_GIB: u32 = 128;
const _: () = assert!(
    MEDIUM_DISK_GIB < LARGE_DISK_GIB && LARGE_DISK_GIB < XLARGE_DISK_GIB && XLARGE_DISK_GIB <= MAX_DISK_GIB
);

/// A size by its name.
fn size_name(s: &str) -> Result<&'static str, Fail> {
    SIZES.into_iter().find(|k| *k == s).ok_or_else(|| {
        Fail::invalid_input(format!(
            "unknown size `{}`",
            s.chars().take(20).collect::<String>()
        ))
    })
}

/// `--vcpu` / `--ram-gb`: a whole number from 1 to `most`, digits only (no sign).
fn whole(name: &str, raw: &str, most: u32) -> Result<u32, Fail> {
    match raw.parse::<u32>() {
        Ok(n) if (1..=most).contains(&n) && !raw.starts_with('+') => Ok(n),
        _ => Err(Fail::invalid_input(format!(
            "`{name}` is a whole number from 1 to {most}, not `{}`",
            raw.chars().take(20).collect::<String>()
        ))),
    }
}

/// The sparse upper a sandbox of `mem_mib` gets when no size says one: that of the largest size with no more RAM, from
/// `medium` up (`None`: home-sandboxd's default).
fn disk_for(mem_mib: u32) -> Option<u32> {
    match mem_mib {
        32_768.. => Some(XLARGE_DISK_GIB),
        16_384.. => Some(LARGE_DISK_GIB),
        8_192.. => Some(MEDIUM_DISK_GIB),
        _ => None,
    }
}

/// An EROFS base name as home-sandboxd takes one: `[a-z0-9][a-z0-9._-]{0,63}`.
fn image_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// `--image`: pill's `default` (or a size alone) is the `default_image` base at that size; `<base>:<size>` both; any
/// other name a base at home-sandboxd's default size (size `None`). `default` gives `Some("default")`: a fresh
/// sandbox gets the `default` preset (unless a `default_image` is named: [`create_body`]), while
/// `create --from` reads `Some("default")` as no size asked: the warm base fixes the disk and home-sandboxd's own
/// defaults (2 vCPU / 2048 MiB unless its `SBX_DEFAULT_*` say otherwise) give CPU and RAM.
pub fn plan_image(image: &str, default_image: &str) -> Result<(String, Option<&'static str>), Fail> {
    let (base, size) = match image.split_once(':') {
        Some((b, s)) => (b, Some(s)),
        None if preset(image).is_some() => (default_image, Some(image)),
        None => (image, None),
    };
    let size = size.map(size_name).transpose()?;
    if !image_name(base) {
        return Err(Fail::invalid_input(format!(
            "`--image` names a base ([a-z0-9][a-z0-9._-]*), not `{}`",
            base.chars().take(64).collect::<String>()
        )));
    }
    Ok((base.to_string(), size))
}

/// What `create` is given besides its image and thread.
#[derive(Debug, Clone, Default)]
pub struct CreateOpts {
    /// The base named for `--image default` ([`Env::default_image`]; `None`: [`DEFAULT_IMAGE`]).
    pub default_image: Option<String>,
    pub project: Option<String>,
    pub ttl_s: Option<u64>,
    pub from: Option<String>,
    pub inbound: Option<&'static str>,
    pub isolated: bool,
    /// v1.2 sizing: `--size` (one of [`SIZES`]), `--vcpu` and `--ram-gb`.
    pub size: Option<&'static str>,
    pub vcpu: Option<u32>,
    pub ram_gb: Option<u32>,
}

/// The size asked: `--size`, else the image's. An image that names another size than `--size` is refused, except
/// pill's `default`, which asks for none (`--image default --size xlarge` is what the hub sends for a heavy job that
/// names no image).
fn asked_size(image: Option<&'static str>, flag: Option<&'static str>) -> Result<Option<&'static str>, Fail> {
    match (image, flag) {
        (Some(i), Some(f)) if i != f && i != "default" => Err(Fail::invalid_input(format!(
            "`--image` asks for size `{i}` and `--size` for `{f}`"
        ))),
        _ => Ok(flag.or(image)),
    }
}

/// The body `create` sends home-sandboxd.
///
/// The hub sends `--image default` and no size for a job that asks for none. Without a `default_image` (the
/// credential's or [`DEFAULT_IMAGE_VAR`]'s) that is the `default` preset. With one, the provider is a host with its own
/// defaults (a heavy-job host), so an unsized create sends only what was asked and home-sandboxd's `SBX_DEFAULT_*` give
/// the rest.
pub fn create_body(image: &str, thread: &str, opts: &CreateOpts) -> Result<Value, Fail> {
    let host_sizes = opts.default_image.is_some();
    let (base, image_size) = plan_image(image, opts.default_image.as_deref().unwrap_or(DEFAULT_IMAGE))?;
    let size = match asked_size(image_size, opts.size)? {
        Some("default") if host_sizes && image == "default" && opts.size.is_none() => None,
        size => size,
    };
    let mem_mib = opts.ram_gb.map(|g| g * 1024);
    let mut body = Map::new();
    body.insert("thread".into(), json!(thread));
    if let Some(p) = opts.project.as_deref().filter(|p| !p.is_empty()) {
        body.insert("project".into(), json!(p));
    }
    match &opts.from {
        Some(from) => {
            // A warm base fixes its own disk; an explicit size other than pill's `default` sets CPU and RAM, and so do
            // `--vcpu` / `--ram-gb`. Only a warm base (#77 #15): `--from generic` is `not_found`, never the plain EROFS
            // base of that name.
            body.insert("image".into(), json!(from));
            body.insert("warm_only".into(), json!(true));
            let preset = size.filter(|s| *s != "default").and_then(preset);
            insert_some(&mut body, "vcpu", opts.vcpu.or(preset.map(|p| p.0)));
            insert_some(&mut body, "mem_mib", mem_mib.or(preset.map(|p| p.1)));
        }
        None => {
            body.insert("image".into(), json!(base));
            let preset = size.and_then(preset);
            // `--ram-gb` picks the disk where no real size does: alone, or over `default` (never below its 16 GiB).
            let disk = match (preset, size) {
                (Some((_, _, disk)), Some("default")) => Some(mem_mib.and_then(disk_for).unwrap_or(disk)),
                (Some((_, _, disk)), _) => Some(disk),
                // On a host with its own defaults, never a disk that may be smaller than its `SBX_DEFAULT_DISK_GIB`
                // (64 GiB on the heavy-job tier).
                (None, _) if host_sizes => mem_mib.and_then(disk_for).filter(|d| *d >= LARGE_DISK_GIB),
                (None, _) => mem_mib.and_then(disk_for),
            };
            insert_some(&mut body, "vcpu", opts.vcpu.or(preset.map(|p| p.0)));
            insert_some(&mut body, "mem_mib", mem_mib.or(preset.map(|p| p.1)));
            insert_some(&mut body, "disk_gib", disk);
        }
    }
    if let Some(t) = opts.ttl_s {
        body.insert("ttl_s".into(), json!(t));
    }
    if let Some(i) = opts.inbound {
        body.insert("inbound".into(), json!(i));
    }
    if opts.isolated {
        body.insert("isolated".into(), json!(true));
        body.insert("isolate_scrub_extra".into(), json!(ISOLATE_SCRUB_EXTRA));
        body.insert("isolate_preserve".into(), json!(ISOLATE_PRESERVE));
    }
    // OSS Phase 2: a Pill thread's sandbox is always ephemeral (TTL, eviction and destroy apply as before). That is
    // home-sandboxd's default, so `persistent` is left out rather than sent as `false`: a daemon from before Phase 2
    // refuses unknown body fields (`deny_unknown_fields`), and an explicit `false` would turn every create during a
    // plugin-first rollout into a 400 (#664 P1-3).
    Ok(Value::Object(body))
}

fn insert_some(body: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(v) = value {
        body.insert(key.into(), json!(v));
    }
}

/// The spec's state for one of home-sandboxd's.
pub fn spec_state(state: &str) -> Option<&'static str> {
    match state {
        "starting" => Some("starting"),
        "running" | "stopping" => Some("running"),
        "stopped" | "failed" => Some("stopped"),
        _ => None,
    }
}

const ACTIVE: &[&str] = &["starting", "running", "stopping"];

/// One sandbox as `list` shows it: the declared fields alone.
pub fn list_item(s: &Value) -> Option<Value> {
    let id = s.get("id")?.as_str()?;
    let mut item = Map::new();
    item.insert("id".into(), json!(id));
    for k in ["thread", "project", "image"] {
        if let Some(v) = s.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()) {
            item.insert(k.into(), json!(v));
        }
    }
    if let Some(up) = s.get("up_s").and_then(Value::as_i64) {
        item.insert("up_s".into(), json!(up.max(0)));
    }
    if let Some(c) = s
        .get("vcpu")
        .or_else(|| s.get("cpu"))
        .and_then(Value::as_u64)
        .filter(|c| *c > 0)
    {
        item.insert("vcpu".into(), json!(c));
    }
    if let Some(g) = s
        .get("mem_gb")
        .and_then(Value::as_f64)
        .filter(|g| g.is_finite() && *g > 0.0)
    {
        item.insert(
            "mem_gb".into(),
            if g.fract() == 0.0 {
                json!(g as u64)
            } else {
                json!(g)
            },
        );
    }
    Some(Value::Object(item))
}

/// One warm base as `warm list` shows it: `saved_at` in milliseconds, `id` its name, `state` `ready`.
pub fn base_item(w: &Value) -> Option<Value> {
    let name = w.get("name")?.as_str().filter(|n| !n.is_empty())?;
    let mut item = Map::new();
    item.insert("name".into(), json!(name));
    item.insert("id".into(), json!(name));
    if let Some(gb) = w
        .get("gb")
        .and_then(Value::as_f64)
        .filter(|g| g.is_finite() && *g >= 0.0)
    {
        item.insert("gb".into(), json!(gb));
    }
    if let Some(at) = w.get("saved_at").and_then(Value::as_i64).filter(|a| *a > 0) {
        item.insert("saved_at".into(), json!(at.saturating_mul(1000)));
    }
    item.insert("state".into(), json!("ready"));
    Some(Value::Object(item))
}

/// The handshake: no network, no key needed. `heavy_only` ([`Env::heavy_only`]): no endpoints and no warm bases.
pub fn describe(heavy_only: bool) -> Value {
    let sizes: Vec<Value> = LISTED_SIZES
        .iter()
        .filter_map(|name| {
            preset(name).map(|(vcpu, mem, _)| json!({"name": name, "vcpu": vcpu, "ram_gb": mem / 1024}))
        })
        .collect();
    let (default_vcpu, default_mem, _) = preset("default").unwrap_or_default();
    json!({
        "api": 1,
        "name": "Home Sandbox",
        "secrets": [KEY_VAR],
        "create": ["project", "ttl", "from", "inbound", "isolated", "size", "vcpu", "ram_gb"],
        "fields": {
            "active_count": true,
            "live_sandboxes": true,
            "owning_thread": true,
            "image": true,
            "age": true,
            "resources": true,
            "stop_action": true,
            "warm_bases": !heavy_only
        },
        // v1.1: outside `fields`, which a v1 hub checks against the fields it knows. `closed_inbound`: the
        // tightest `inbound` mode this provider offers (home-sandboxd's `home-only`), which the hub uses for
        // non-owner and isolated sandboxed threads.
        "capabilities": {
            "endpoint": !heavy_only,
            // v1.4: `endpoint-revoke`.
            "endpoint_revoke": !heavy_only,
            "resume": true,
            "closed_inbound": "home-only"
        },
        // v1.2: what `create --size` / `--vcpu` / `--ram-gb` take, sizes smallest first.
        "resources": {
            "sizes": sizes,
            "max_vcpu": MAX_VCPU,
            "max_ram_gb": MAX_RAM_GB,
            "default_vcpu": default_vcpu,
            "default_ram_gb": default_mem / 1024
        }
    })
}

/// The id after `--`, alone or followed by more.
fn after_dashes<'a>(args: &'a [String], what: &str) -> Result<(&'a [String], &'a str, &'a [String]), Fail> {
    let at = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| Fail::usage(format!("`{what}` takes the sandbox's id after `--`")))?;
    let (before, after) = (&args[..at], &args[at + 1..]);
    let id = after
        .first()
        .ok_or_else(|| Fail::usage(format!("`{what}` takes the sandbox's id after `--`")))?;
    Ok((before, sandbox_id(id)?, &after[1..]))
}

/// `--name value` options, each known and given once.
fn options<'a>(args: &'a [String], known: &[&str]) -> Result<Vec<(&'a str, &'a str)>, Fail> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let name = args[i].as_str();
        if !known.contains(&name) {
            return Err(Fail::usage(format!(
                "`{}` is not an option here (known: {})",
                name.chars().take(80).collect::<String>(),
                if known.is_empty() {
                    "none".to_string()
                } else {
                    known.join(", ")
                }
            )));
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| Fail::usage(format!("`{name}` needs a value")))?;
        if out.iter().any(|(n, _)| *n == name) {
            return Err(Fail::usage(format!("`{name}` is given twice")));
        }
        out.push((name, value.as_str()));
        i += 2;
    }
    Ok(out)
}

/// `args` without the bare flag `name`, and whether it was given (once).
fn flag(args: &[String], name: &str) -> Result<(Vec<String>, bool), Fail> {
    let rest: Vec<String> = args.iter().filter(|a| *a != name).cloned().collect();
    match args.len() - rest.len() {
        0 => Ok((rest, false)),
        1 => Ok((rest, true)),
        _ => Err(Fail::usage(format!("`{name}` is given twice"))),
    }
}

fn option<'a>(given: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    given.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

fn no_more(rest: &[String], what: &str) -> Result<(), Fail> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(Fail::usage(format!("`{what}` takes one sandbox id")))
    }
}

/// `-- <id> --port <p> [--public]`, the options before `--` or after the id.
fn endpoint_args<'a>(args: &'a [String], what: &str) -> Result<(&'a str, u16, bool), Fail> {
    let (before, id, more) = after_dashes(args, what)?;
    let opts: Vec<String> = before.iter().chain(more).cloned().collect();
    let (valued, public) = flag(&opts, "--public")?;
    let given = options(&valued, &["--port"])?;
    let raw = option(&given, "--port").ok_or_else(|| Fail::usage(format!("`{what}` needs `--port <p>`")))?;
    Ok((id, port(raw)?, public))
}

/// Runs one command; `exec` streams through `io`.
pub fn run(args: &[String], env: &Env, io: &mut exec::Io) -> Result<Done, Fail> {
    let Some(command) = args.first() else {
        return Err(Fail::usage(
            "name a command: describe, count, list, create, status, exec, sync, stop, kill, destroy, endpoint, \
             endpoint-revoke, resume or warm",
        ));
    };
    let rest = &args[1..];
    match command.as_str() {
        "describe" => Ok(Done::Json(describe(env.heavy_only))),
        // What `describe` does not declare is refused, whatever its arguments, before anything is sent.
        "warm" | "endpoint" | "endpoint-revoke" if env.heavy_only => Err(Fail::new(
            3,
            "unsupported",
            format!("`{command}` is off: this provider only runs heavy jobs ({HEAVY_ONLY_VAR})"),
        )),
        "warm" => warm(rest, env),
        "endpoint" => {
            let (id, port, public) = endpoint_args(rest, command)?;
            endpoint(&env.api()?, env, id, port, public).map(Done::Json)
        }
        "endpoint-revoke" => {
            let (id, port, public) = endpoint_args(rest, command)?;
            endpoint_revoke(&env.api()?, env, id, port, public).map(Done::Json)
        }
        "resume" => {
            let (before, id, more) = after_dashes(rest, "resume")?;
            options(before, &[])?;
            no_more(more, "resume")?;
            resume(&env.api()?, env, id).map(Done::Json)
        }
        "count" => {
            options(rest, &[])?;
            count(&env.api()?, env).map(Done::Json)
        }
        "list" => {
            let given = options(rest, &["--cursor"])?;
            list(&env.api()?, env, option(&given, "--cursor")).map(Done::Json)
        }
        "create" => {
            let (valued, isolated) = flag(rest, "--isolated")?;
            let given = options(
                &valued,
                &[
                    "--image",
                    "--thread",
                    "--project",
                    "--ttl",
                    "--from",
                    "--inbound",
                    "--size",
                    "--vcpu",
                    "--ram-gb",
                ],
            )?;
            let image = option(&given, "--image").ok_or_else(|| Fail::usage("`create` needs `--image`"))?;
            let thread =
                option(&given, "--thread").ok_or_else(|| Fail::usage("`create` needs `--thread`"))?;
            let ttl_s = match option(&given, "--ttl") {
                Some(s) => Some(
                    s.parse::<u64>()
                        .map_err(|_| Fail::usage("`--ttl` is a number of seconds"))?
                        .clamp(TTL_LEAST_S, TTL_MOST_S),
                ),
                None => None,
            };
            let from = option(&given, "--from")
                .map(|f| {
                    base_name(f).map(str::to_owned).map_err(|_| {
                        Fail::invalid_input("`--from` is a warm base's name or id, as `warm list` gives them")
                    })
                })
                .transpose()?;
            let inbound = option(&given, "--inbound").map(inbound_mode).transpose()?;
            let opts = CreateOpts {
                default_image: env.default_image()?.map(str::to_owned),
                project: option(&given, "--project").map(str::to_owned),
                ttl_s,
                from,
                inbound,
                isolated,
                size: option(&given, "--size").map(size_name).transpose()?,
                vcpu: option(&given, "--vcpu")
                    .map(|v| whole("--vcpu", v, MAX_VCPU))
                    .transpose()?,
                ram_gb: option(&given, "--ram-gb")
                    .map(|g| whole("--ram-gb", g, MAX_RAM_GB))
                    .transpose()?,
            };
            let body = create_body(image, thread, &opts)?;
            create(&env.api()?, env, &body).map(Done::Json)
        }
        "status" => {
            let (before, id, more) = after_dashes(rest, "status")?;
            options(before, &[])?;
            no_more(more, "status")?;
            status(&env.api()?, env, id).map(Done::Json)
        }
        "exec" => {
            let (before, id, cmd) = after_dashes(rest, "exec")?;
            options(before, &[])?;
            if cmd.is_empty() {
                return Err(Fail::usage("`exec` takes a command after the sandbox's id"));
            }
            exec::exec(&env.api()?, env, id, cmd, io).map(Done::Exit)
        }
        "sync" => {
            let (before, id, more) = after_dashes(rest, "sync")?;
            no_more(more, "sync")?;
            let given = options(before, &["--to"])?;
            let to = option(&given, "--to").ok_or_else(|| Fail::usage("`sync` needs `--to <path>`"))?;
            sync(&env.api()?, env, id, Path::new(to)).map(Done::Json)
        }
        "stop" | "kill" => {
            let (before, id, more) = after_dashes(rest, command)?;
            options(before, &[])?;
            no_more(more, command)?;
            stop(&env.api()?, env, id, command == "kill").map(Done::Json)
        }
        "destroy" => {
            let (before, id, more) = after_dashes(rest, "destroy")?;
            options(before, &[])?;
            no_more(more, "destroy")?;
            destroy(&env.api()?, env, id).map(Done::Json)
        }
        // Debug builds only (the conformance tests): proves a panic prints one scrubbed JSON error and exits 1.
        #[cfg(debug_assertions)]
        "__panic" => panic!(
            "test panic with {} and https://h/?_token=abc123",
            env.token.clone().unwrap_or_default()
        ),
        other => Err(Fail::new(
            2,
            "unknown_command",
            format!(
                "`{}` is not a command of this plugin",
                other.chars().take(80).collect::<String>()
            ),
        )),
    }
}

fn sandbox_path(id: &str) -> String {
    format!("/v1/sandboxes/{}", segment(id))
}

fn get(api: &Api, id: &str, within: Duration) -> Result<Value, ApiError> {
    api.call("GET", &sandbox_path(id), None, within).map(|(_, v)| v)
}

fn state_of(v: &Value) -> String {
    v.get("state").and_then(Value::as_str).unwrap_or("").to_owned()
}

pub fn count(api: &Api, env: &Env) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "count");
    let (_, v) = api.call("GET", "/v1/sandboxes/count", None, d.request_within(FAST_READ)?)?;
    let n = v
        .get("active")
        .and_then(Value::as_u64)
        .ok_or_else(|| Fail::new(1, "bad_answer", "home-sandboxd's count has no `active`"))?;
    Ok(json!({ "active": n }))
}

fn page_path(base: &str, cursor: Option<&str>) -> String {
    let mut p = format!("{base}?limit=100");
    if let Some(c) = cursor.filter(|c| !c.is_empty()) {
        p.push_str("&cursor=");
        p.push_str(&segment(c));
    }
    p
}

fn next_of(v: &Value) -> Value {
    match v.get("next").and_then(Value::as_str).filter(|n| !n.is_empty()) {
        Some(n) => json!(n),
        None => Value::Null,
    }
}

pub fn list(api: &Api, env: &Env, cursor: Option<&str>) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "list");
    let (_, v) = api.call(
        "GET",
        &page_path("/v1/sandboxes", cursor),
        None,
        d.request_within(FAST_READ)?,
    )?;
    let items = v
        .get("sandboxes")
        .and_then(Value::as_array)
        .ok_or_else(|| Fail::new(1, "bad_answer", "home-sandboxd's list of sandboxes is not a list"))?;
    let sandboxes: Vec<Value> = items
        .iter()
        .filter(|s| ACTIVE.contains(&state_of(s).as_str()))
        .filter_map(list_item)
        .collect();
    Ok(json!({ "sandboxes": sandboxes, "next": next_of(&v) }))
}

/// `create`: the POST and every poll after it are bounded by `create_wait` (#77 #9), so pill's own timeout never cuts
/// the call after the sandbox exists: once home-sandboxd has given its id, the call always answers with it
/// (`starting` when the wait is up).
pub fn create(api: &Api, env: &Env, body: &Value) -> Result<Value, Fail> {
    let d = Deadline::within(env.create_wait, "create");
    let (_, made) = api.call(
        "POST",
        "/v1/sandboxes",
        Some(body),
        d.request_within(FAST_CHANGE)?,
    )?;
    let id = made
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| Fail::new(1, "bad_answer", "home-sandboxd made a sandbox and gave no id"))?
        .to_owned();
    sandbox_id(&id)
        .map_err(|_| Fail::new(1, "bad_answer", "home-sandboxd gave an id pill cannot pass on"))?;
    // Bounds of the calls after the POST: what is left (never an error now that the id is known).
    let left = |cap: Duration| d.left().min(cap).max(Duration::from_millis(100));
    // Waited for, so an `exec` right after works (boots take well under a second).
    let mut state = state_of(&made);
    while state != "running" {
        if matches!(state.as_str(), "failed" | "stopped" | "destroyed") {
            let why = get(api, &id, left(FAST_READ))
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| format!("it is {state}"));
            let _ = api.call("DELETE", &sandbox_path(&id), None, left(FAST_CHANGE));
            return Err(Fail::new(
                1,
                "create_failed",
                format!(
                    "home-sandboxd's sandbox {id} did not start: {}",
                    why.chars().take(400).collect::<String>()
                ),
            ));
        }
        if d.left() < env.poll + Duration::from_millis(100) {
            break;
        }
        std::thread::sleep(env.poll);
        match d.request_within(FAST_READ) {
            Ok(within) => match get(api, &id, within) {
                Ok(now) => state = state_of(&now),
                Err(ApiError::Status { status: 404, .. }) => state = "destroyed".into(),
                // A moment's trouble while it starts: ask again until the wait is over.
                Err(_) => {}
            },
            Err(_) => break,
        }
    }
    if state != "running" {
        return Ok(json!({ "id": id, "state": "starting" }));
    }
    Ok(json!({ "id": id, "state": "running" }))
}

pub fn status(api: &Api, env: &Env, id: &str) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "status");
    let v = get(api, id, d.request_within(FAST_READ)?)?;
    let state =
        spec_state(&state_of(&v)).ok_or_else(|| Fail::new(1, "not_found", format!("no sandbox {id}")))?;
    Ok(json!({ "id": id, "state": state }))
}

pub fn sync(api: &Api, env: &Env, id: &str, to: &Path) -> Result<Value, Fail> {
    let fail = |m: String| Fail::new(1, "sync_failed", m);
    let st = api.stream(
        "POST",
        &format!("{}/sync", sandbox_path(id)),
        Some(&json!({})),
        env.command,
    )?;
    if !(200..300).contains(&st.status) {
        let mut buf = Vec::new();
        let _ = std::io::Read::take(st.body, 64 * 1024).read_to_end(&mut buf);
        return Err(http::status_error(st.status, &buf).into());
    }
    std::fs::create_dir_all(to).map_err(|e| fail(format!("could not make {}: {e}", to.display())))?;
    let root = to
        .canonicalize()
        .map_err(|e| fail(format!("{}: {e}", to.display())))?;
    let mut r = std::io::BufReader::with_capacity(256 * 1024, st.body);
    let gz = {
        use std::io::BufRead;
        let head = r
            .fill_buf()
            .map_err(|e| fail(format!("reading the archive: {e}")))?;
        head.starts_with(&[0x1f, 0x8b])
    };
    let unpacked = if gz {
        untar::unpack(flate2::read::GzDecoder::new(r), &root)
    } else {
        untar::unpack(r, &root)
    }
    .map_err(|e| fail(e.to_string()))?;
    Ok(json!({ "bytes": unpacked.bytes, "files": unpacked.files, "skipped": unpacked.skipped }))
}

use std::io::Read as _;

/// `stop` (the guest syncs its disks and powers off) and `kill` (now) both keep the sandbox's disk; `kill` takes a
/// sandbox already gone as stopped, `stop` reports it not found.
pub fn stop(api: &Api, env: &Env, id: &str, kill: bool) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, if kill { "kill" } else { "stop" });
    let verb = if kill { "kill" } else { "stop" };
    match api.call(
        "POST",
        &format!("{}/{verb}", sandbox_path(id)),
        Some(&json!({})),
        d.request()?,
    ) {
        Ok(_) => {}
        Err(ApiError::Status { status: 404, .. }) if kill => {}
        Err(e) => return Err(e.into()),
    }
    Ok(json!({ "id": id, "state": "stopped" }))
}

/// Idempotent: home-sandboxd answers `200` for a sandbox already gone.
pub fn destroy(api: &Api, env: &Env, id: &str) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "destroy");
    match api.call("DELETE", &sandbox_path(id), None, d.request_within(FAST_CHANGE)?) {
        Ok(_)
        | Err(ApiError::Status {
            status: 404 | 410, ..
        }) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(json!({ "id": id, "state": "destroyed" }))
}

/// The error of an endpoint call, scrubbed of any URL key.
fn endpoint_fail(e: ApiError) -> Fail {
    let f = Fail::from(e);
    Fail {
        message: redact_url_tokens(&f.message),
        ..f
    }
}

/// An endpoint's `lifetime` as home-sandboxd reports it (`until_stopped` from one that predates it).
fn lifetime_of(got: &Value) -> Result<&str, Fail> {
    match got.get("lifetime") {
        None => Ok("until_stopped"),
        Some(Value::String(s)) if (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()) => {
            Ok(s)
        }
        Some(_) => Err(Fail::new(
            1,
            "bad_answer",
            "home-sandboxd gave the endpoint a `lifetime` that is not a short word",
        )),
    }
}

/// An endpoint's `expires_at`, when home-sandboxd gives it one.
fn expires_at_of(got: &Value) -> Result<Option<u64>, Fail> {
    match got.get("expires_at") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().filter(|t| *t > 0).map(Some).ok_or_else(|| {
            Fail::new(
                1,
                "bad_answer",
                "home-sandboxd gave the endpoint an `expires_at` that is not a positive whole number",
            )
        }),
    }
}

/// `endpoint`: an HTTPS URL for guest `port`. Private unless `public`: the URL then carries its key (`?_token=`), so
/// it is printed on stdout alone and every error is scrubbed of it. v1.4: with its `lifetime`, and its `expires_at`
/// if it has one.
pub fn endpoint(api: &Api, env: &Env, id: &str, port: u16, public: bool) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "endpoint");
    let body = json!({ "port": port, "public": public });
    let (_, got) = api
        .call(
            "POST",
            &format!("{}/endpoints", sandbox_path(id)),
            Some(&body),
            d.request_within(FAST_CHANGE)?,
        )
        .map_err(endpoint_fail)?;
    let url = got.get("url").and_then(Value::as_str).unwrap_or("");
    if !url.starts_with("https://")
        || url.contains(char::is_whitespace)
        || url.chars().any(|c| c.is_control())
    {
        return Err(Fail::new(
            1,
            "bad_answer",
            "home-sandboxd opened the endpoint and gave no https:// URL for it",
        ));
    }
    // Private only when home-sandboxd says so and the URL carries its key.
    let private = got.get("private").and_then(Value::as_bool) == Some(true)
        && got.get("public").and_then(Value::as_bool) != Some(true)
        && has_url_token(url);
    if !private && !public {
        return Err(Fail::new(
            1,
            "not_private",
            format!("home-sandboxd did not open port {port} of {id} privately: its URL is not handed on"),
        ));
    }
    let mut out = json!({ "url": url, "port": port, "public": !private, "lifetime": lifetime_of(&got)? });
    if let Some(t) = expires_at_of(&got)? {
        out["expires_at"] = t.into();
    }
    Ok(out)
}

/// v1.4 `endpoint-revoke`: closes the private (or, with `public`, the public) endpoint of guest `port` before its
/// sandbox stops, and no other. Idempotent: `was_open` says whether there was one.
pub fn endpoint_revoke(api: &Api, env: &Env, id: &str, port: u16, public: bool) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "endpoint-revoke");
    let query = if public { "?public=true" } else { "" };
    let (_, got) = api
        .call(
            "DELETE",
            &format!("{}/endpoints/{port}{query}", sandbox_path(id)),
            None,
            d.request_within(FAST_CHANGE)?,
        )
        .map_err(endpoint_fail)?;
    match (got.get("revoked"), got.get("was_open")) {
        (Some(Value::Bool(true)), Some(Value::Bool(was_open))) => {
            Ok(json!({ "port": port, "public": public, "revoked": true, "was_open": was_open }))
        }
        _ => Err(Fail::new(
            1,
            "bad_answer",
            format!("home-sandboxd did not say that port {port} of {id} is revoked"),
        )),
    }
}

/// A sandbox's `error` from GET, as `: <first 300 chars>` (empty without one).
fn why_of(now: &Value) -> String {
    now.get("error")
        .and_then(Value::as_str)
        .map(|e| format!(": {}", e.chars().take(300).collect::<String>()))
        .unwrap_or_default()
}

/// `resume`: wakes a stopped sandbox and waits for it to run. It looks first: running is running, starting is waited
/// for, a stop still going is waited out, and only a stopped (or failed) sandbox is asked to resume (home-sandboxd
/// answers a failed one `409 snapshot_expired`, passed on). A sandbox that fails once it was waking is
/// `snapshot_expired` (#431 PE-1: `failed` is terminal); one that falls back to stopped is `resume_failed` (its upper
/// is still good). Still waking when the call's time is up: `starting`.
pub fn resume(api: &Api, env: &Env, id: &str) -> Result<Value, Fail> {
    let d = Deadline::within(env.resume_wait, "resume");
    let path = format!("{}/resume", sandbox_path(id));
    let mut waking = false;
    let mut stopping: Option<Fail> = None;
    let mut first = true;
    loop {
        if !first {
            if d.left() < env.poll + Duration::from_millis(100) {
                if waking {
                    return Ok(json!({ "id": id, "state": "starting" }));
                }
                return Err(stopping.unwrap_or_else(|| {
                    Fail::new(
                        1,
                        "timeout",
                        format!(
                            "`resume` did not finish within {} ms",
                            env.resume_wait.as_millis()
                        ),
                    )
                }));
            }
            std::thread::sleep(env.poll);
        }
        first = false;
        let within = match d.request_within(FAST_READ) {
            Ok(w) => w,
            Err(f) if waking => {
                let _ = f;
                return Ok(json!({ "id": id, "state": "starting" }));
            }
            Err(f) => return Err(stopping.take().unwrap_or(f)),
        };
        let now = match get(api, id, within) {
            Ok(v) => v,
            // Gone from GET: the resume route tells an expired snapshot from an unknown sandbox.
            Err(ApiError::Status { status: 404, .. }) => {
                let e = match api.call("POST", &path, Some(&json!({})), d.request_within(FAST_CHANGE)?) {
                    Ok(_) => {
                        waking = true;
                        continue;
                    }
                    Err(e) => e,
                };
                return Err(e.into());
            }
            Err(e) if waking => {
                let _ = e; // a moment's trouble while it wakes: look again
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        match state_of(&now).as_str() {
            "running" => return Ok(json!({ "id": id, "state": "running" })),
            "starting" => {
                waking = true;
            }
            "stopping" => {
                stopping = Some(Fail::new(
                    1,
                    "sandbox_stopping",
                    format!("sandbox {id} was still stopping when the call's time ran out"),
                ));
            }
            // #431 PE-1: a waking sandbox that ends `failed` never starts again (home-sandboxd's `failed` is
            // terminal), so `snapshot_expired`: Pill expires and destroys it and carries the thread to a fresh
            // sandbox on the same turn. One that falls back to `stopped` (a concurrent stop or kill) still holds a
            // valid upper, so it stays `resume_failed` and is never expired.
            "failed" if waking => {
                return Err(Fail::new(
                    1,
                    "snapshot_expired",
                    format!("sandbox {id} did not start again (it is failed){}", why_of(&now)),
                ));
            }
            "stopped" if waking => {
                return Err(Fail::new(
                    1,
                    "resume_failed",
                    format!("sandbox {id} did not start again (it is stopped){}", why_of(&now)),
                ));
            }
            "stopped" | "failed" => {
                match api.call("POST", &path, Some(&json!({})), d.request_within(FAST_CHANGE)?) {
                    Ok((_, v)) => {
                        if state_of(&v) == "running" {
                            return Ok(json!({ "id": id, "state": "running" }));
                        }
                        waking = true;
                        stopping = None;
                    }
                    Err(e) if e.code() == "sandbox_stopping" => stopping = Some(e.into()),
                    Err(e) => return Err(e.into()),
                }
            }
            other => return Err(Fail::new(1, "resume_failed", format!("sandbox {id} is {other}"))),
        }
    }
}

/// `warm list`, `warm save` and `warm delete`: home-sandboxd's warm bases.
fn warm(args: &[String], env: &Env) -> Result<Done, Fail> {
    let Some(sub) = args.first() else {
        return Err(Fail::usage("`warm` takes list, save or delete"));
    };
    let rest = &args[1..];
    match sub.as_str() {
        "list" => {
            let given = options(rest, &["--cursor"])?;
            warm_list(&env.api()?, env, option(&given, "--cursor")).map(Done::Json)
        }
        "save" => {
            let (before, id, more) = after_dashes(rest, "warm save")?;
            no_more(more, "warm save")?;
            let given = options(before, &["--name"])?;
            let name = base_name(
                option(&given, "--name").ok_or_else(|| Fail::usage("`warm save` needs `--name <base>`"))?,
            )?;
            warm_save(&env.api()?, env, name, id).map(Done::Json)
        }
        "delete" => {
            let given = options(rest, &["--name", "--id"])?;
            let name = match (option(&given, "--name"), option(&given, "--id")) {
                (Some(n), None) | (None, Some(n)) => base_name(n)?,
                _ => return Err(Fail::usage("`warm delete` takes `--name <base>` or `--id <id>`")),
            };
            warm_delete(&env.api()?, env, name).map(Done::Json)
        }
        other => Err(Fail::new(
            2,
            "unknown_command",
            format!(
                "`warm {}` is not a command of this plugin",
                other.chars().take(80).collect::<String>()
            ),
        )),
    }
}

pub fn warm_list(api: &Api, env: &Env, cursor: Option<&str>) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "warm list");
    let (_, v) = api.call(
        "GET",
        &page_path("/v1/warm-bases", cursor),
        None,
        d.request_within(FAST_CHANGE)?,
    )?;
    let items = v.get("bases").and_then(Value::as_array).ok_or_else(|| {
        Fail::new(
            1,
            "bad_answer",
            "home-sandboxd's list of warm bases is not a list",
        )
    })?;
    let bases: Vec<Value> = items.iter().filter_map(base_item).collect();
    Ok(json!({ "bases": bases, "next": next_of(&v) }))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `warm save`: home-sandboxd saves synchronously (`201` once the base is in the cold store), replacing a base of the
/// same name. Past the call's time it is `timeout` (the save goes on; `warm list` shows it once ready).
pub fn warm_save(api: &Api, env: &Env, name: &str, id: &str) -> Result<Value, Fail> {
    let body = json!({ "name": name, "sandbox_id": id, "replace": true });
    match api.call("POST", "/v1/warm-bases", Some(&body), env.save_wait) {
        Ok((_, v)) => {
            let gb = v
                .get("compressed_bytes")
                .and_then(Value::as_f64)
                .map(|b| (b / (1u64 << 30) as f64 * 100.0).round() / 100.0);
            let mut out = json!({ "name": name, "id": name, "saved_at": now_ms() });
            if let Some(gb) = gb {
                out["gb"] = json!(gb);
            }
            Ok(out)
        }
        Err(ApiError::Timeout(_)) => Err(Fail::new(
            1,
            "timeout",
            format!(
                "`{name}` was still saving after {} s; `warm list` shows it once ready",
                env.save_wait.as_secs()
            ),
        )),
        Err(
            e @ ApiError::Status {
                status: 409 | 404 | 400 | 401 | 403,
                ..
            },
        ) => Err(e.into()),
        Err(ApiError::Status { message, .. }) => Err(Fail::new(
            1,
            "save_failed",
            format!("home-sandboxd could not save {id} as `{name}`: {message}"),
        )),
        Err(e) => Err(e.into()),
    }
}

/// `warm delete`: removes a warm base (its `id` is its name). One that is not there is `not_found`.
pub fn warm_delete(api: &Api, env: &Env, name: &str) -> Result<Value, Fail> {
    let d = Deadline::within(env.overall, "warm delete");
    let (_, v) = api.call(
        "DELETE",
        &format!("/v1/warm-bases/{}", segment(name)),
        None,
        d.request()?,
    )?;
    if v.get("existed").and_then(Value::as_bool) == Some(false) {
        return Err(Fail::new(
            1,
            "not_found",
            format!("no warm base is named `{name}`"),
        ));
    }
    Ok(json!({ "name": name, "deleted": true }))
}

/// Every secret the panic hook scrubs.
static SECRETS: OnceLock<Vec<String>> = OnceLock::new();

/// A panic prints one scrubbed JSON error on stdout (never a stack trace, never a secret) and the call exits 1.
pub fn install_panic_hook(secrets: Vec<String>) {
    let _ = SECRETS.set(secrets);
    std::panic::set_hook(Box::new(|info| {
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic".into());
        let at = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let secrets = SECRETS.get().map(Vec::as_slice).unwrap_or(&[]);
        let f = Fail::new(
            1,
            "internal",
            scrub(&format!("pill-sandbox-home failed{at}: {msg}"), secrets),
        );
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", f.json());
        let _ = out.flush();
    }));
}

/// Runs the plugin as a program would be run: the exit code to leave with.
pub fn main_with(args: &[String], env: &Env, io: &mut exec::Io) -> i32 {
    use std::io::Write as _;
    let secrets = env.secrets();
    // The command's output may stop mid-line (a lost exec): the JSON error then starts a line of its own.
    let mut out = exec::LastByte::new(&mut *io.out);
    let ran = {
        let mut inner = exec::Io {
            stdin: io.stdin.take(),
            out: &mut out,
            err: &mut *io.err,
            signals: io.signals,
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(args, env, &mut inner)))
    };
    let ran = match ran {
        Ok(r) => r,
        // The hook printed the scrubbed error already.
        Err(_) => return 1,
    };
    let code = match ran {
        Ok(Done::Json(v)) => {
            let _ = writeln!(out, "{}", redact(&v.to_string(), &secrets));
            0
        }
        Ok(Done::Exit(code)) => code,
        Err(fail) => {
            let fail = Fail {
                message: scrub(&fail.message, &secrets),
                ..fail
            };
            if out.mid_line() {
                let _ = writeln!(out);
            }
            let _ = writeln!(out, "{}", redact(&fail.json().to_string(), &secrets));
            if fail.exit == 0 {
                1
            } else {
                fail.exit
            }
        }
    };
    let _ = out.flush();
    let _ = io.err.flush();
    code
}

#[cfg(test)]
mod tests;
