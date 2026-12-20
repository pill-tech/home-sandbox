//! Route policy: which `(method, path)` pairs the bridge forwards, and which extra request headers it drops.
//!
//! Two sources:
//! * the built-in **inference profile** ([`Routes::Inference`], `--profile inference`, the default): the standard
//!   OpenAI / Anthropic / Gemini inference endpoints, matched by a hand-written matcher;
//! * a declarative **route table** ([`RouteTable`], `--routes <file>`), a JSON document
//!
//!   ```json
//!   {"allow": [{"method": "GET", "path_exact": "/healthz"},
//!              {"method": "POST", "path_regex_model_action": "^/v1(beta)?/models/<model>:(generateContent|countTokens)$"}],
//!    "strip_headers": ["x-internal-flag"]}
//!   ```
//!
//!   validated strictly at startup: an unknown key, a duplicate route, a method outside the plain set, a path that
//!   is not a clean origin-form path, or a pattern outside the narrow grammar below fails the whole file (the proxy
//!   then refuses to start rather than run with a policy nobody wrote).
//!
//! `path_regex_model_action` is deliberately **not** a regular expression engine (none is in the dependency tree, and
//! an allow-list does not need one). It is a regex-shaped template:
//!
//! ```text
//! pattern := "^" piece* "$"            exactly one <model> among the pieces
//! piece   := literal | group | "<model>"
//! literal := one of [A-Za-z0-9-_~:/@], or the escapes "\." and "\/" (an unescaped "." is refused)
//! group   := "(" alt ("|" alt)* ")" ["?"]    alt: one or more literals; groups do not nest
//! ```
//!
//! `<model>` matches what [`valid_model`] accepts (`[A-Za-z0-9._-]{1,128}` without `..`, never a lone `.`). Groups only
//! ever expand to a finite set of literal strings, so a pattern compiles to a bounded list of `(prefix, suffix)` pairs
//! around the model name and matching is two string comparisons per pair, never backtracking. Every expansion must itself pass the
//! request path check ([`crate::check_path`]), so a table cannot allow a shape (`//`, `..`, `%2f`, ...) the proxy
//! would refuse anyway.

use hyper::header::HeaderName;
use hyper::Method;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

/// A route file larger than this is refused unread (a route table is a few hundred bytes).
pub const MAX_ROUTES_FILE: u64 = 64 * 1024;
/// Routes in one table.
pub const MAX_ROUTES: usize = 256;
/// Extra stripped headers (route file and `--strip-header` together).
pub const MAX_STRIP_HEADERS: usize = 64;
/// Bytes in one `path_exact` or `path_regex_model_action`.
const MAX_PATTERN: usize = 512;
/// Groups in one pattern, and the `(prefix, suffix)` pairs it may expand to.
const MAX_GROUPS: usize = 8;
const MAX_EXPANSIONS: usize = 64;
/// Bytes in one header name.
const MAX_HEADER_NAME: usize = 128;

/// The methods a route may name. `CONNECT` (never origin-form) and `TRACE` (reflects the request) are left out.
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The `(method, path)` pairs the proxy forwards (paths compared byte for byte, no query).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routes {
    /// The built-in inference allow-list (see [`inference_allowed`]).
    Inference,
    /// A validated route table.
    Table(Vec<Route>),
}

impl Routes {
    pub fn allows(&self, method: &Method, path: &str) -> bool {
        match self {
            Routes::Inference => inference_allowed(method, path),
            Routes::Table(routes) => routes.iter().any(|r| r.matches(method, path)),
        }
    }

    /// For the startup log line.
    pub fn describe(&self) -> String {
        match self {
            Routes::Inference => "inference profile".into(),
            Routes::Table(r) => format!("route table, {} route(s)", r.len()),
        }
    }
}

/// One allowed `(method, path)` shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    method: Method,
    path: PathRule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathRule {
    Exact(String),
    /// `prefix <model> suffix`, one pair per expansion of the pattern's groups.
    ModelAction(Vec<(String, String)>),
}

impl Route {
    pub fn matches(&self, method: &Method, path: &str) -> bool {
        if *method != self.method {
            return false;
        }
        match &self.path {
            PathRule::Exact(p) => path == p,
            PathRule::ModelAction(pairs) => pairs.iter().any(|(pre, suf)| {
                path.strip_prefix(pre.as_str())
                    .and_then(|rest| rest.strip_suffix(suf.as_str()))
                    .is_some_and(valid_model)
            }),
        }
    }
}

/// The inference profile: exact `(method, path)` pairs, plus the Gemini model actions with a strictly checked model
/// name.
pub fn inference_allowed(method: &Method, path: &str) -> bool {
    if method == Method::GET {
        matches!(
            path,
            "/healthz" | "/v1/models" | "/v1/capabilities" | "/v1beta/models"
        )
    } else if method == Method::POST {
        matches!(
            path,
            "/v1/chat/completions"
                | "/v1/responses"
                | "/v1/responses/compact"
                | "/v1/messages"
                | "/v1/messages/count_tokens"
                | "/v1/images/generations"
        ) || model_action(path)
    } else {
        false
    }
}

/// `/v1beta/models/<model>:<action>` and `/v1/models/<model>:<action>`, action one of the Gemini three.
fn model_action(path: &str) -> bool {
    let Some(rest) = path
        .strip_prefix("/v1beta/models/")
        .or_else(|| path.strip_prefix("/v1/models/"))
    else {
        return false;
    };
    let Some((model, action)) = rest.split_once(':') else {
        return false;
    };
    matches!(
        action,
        "generateContent" | "streamGenerateContent" | "countTokens"
    ) && valid_model(model)
}

/// `^[A-Za-z0-9._-]{1,128}$` without `..`, and not a lone `.`: a `<model>` that fills a whole path segment would
/// otherwise let `/models/./run` through, a path an upstream may normalize to `/models/run` (P2-12).
pub fn valid_model(m: &str) -> bool {
    (1..=128).contains(&m.len())
        && m.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !m.contains("..")
        && m != "."
}

// ---------------------------------------------------------------------------------------------------------------
// Header names

/// An extra header to strip: lowercased, then it must be an RFC 7230 `token` (1..=128 bytes).
pub fn parse_header_name(s: &str) -> Result<HeaderName, String> {
    let lower = s.to_ascii_lowercase();
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if lower.is_empty() || lower.len() > MAX_HEADER_NAME || !lower.bytes().all(tchar) {
        return Err(format!(
            "header name {s:?} is not an RFC 7230 token (1..={MAX_HEADER_NAME} of A-Z a-z 0-9 !#$%&'*+-.^_`|~)"
        ));
    }
    HeaderName::from_bytes(lower.as_bytes()).map_err(|_| format!("header name {s:?} is not valid"))
}

/// Add `names` to `into`, lowercased and checked, skipping duplicates; at most [`MAX_STRIP_HEADERS`] in all.
pub fn add_strip_headers<S: AsRef<str>>(into: &mut Vec<HeaderName>, names: &[S]) -> Result<(), String> {
    for n in names {
        let h = parse_header_name(n.as_ref())?;
        if !into.contains(&h) {
            into.push(h);
        }
    }
    if into.len() > MAX_STRIP_HEADERS {
        return Err(format!("more than {MAX_STRIP_HEADERS} headers to strip"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Route table files

/// A parsed and validated `--routes` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTable {
    pub routes: Routes,
    /// Lowercased, deduplicated.
    pub strip_headers: Vec<HeaderName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSpec {
    allow: Vec<RouteSpec>,
    #[serde(default)]
    strip_headers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteSpec {
    method: String,
    #[serde(default)]
    path_exact: Option<String>,
    #[serde(default)]
    path_regex_model_action: Option<String>,
}

impl RouteTable {
    /// Read and validate a route file: a regular file (symlinks followed, as for any config file), at most
    /// [`MAX_ROUTES_FILE`] bytes, UTF-8 JSON.
    pub fn load(path: &Path) -> Result<RouteTable, String> {
        let shown = path.display();
        let meta = std::fs::metadata(path).map_err(|e| format!("{shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{shown}: not a regular file"));
        }
        if meta.len() > MAX_ROUTES_FILE {
            return Err(format!("{shown}: larger than {MAX_ROUTES_FILE} bytes"));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{shown}: {e}"))?;
        RouteTable::from_json(&text).map_err(|e| format!("{shown}: {e}"))
    }

    pub fn from_json(text: &str) -> Result<RouteTable, String> {
        let spec: FileSpec = serde_json::from_str(text).map_err(|e| format!("invalid route table: {e}"))?;
        if spec.allow.is_empty() {
            return Err("\"allow\" lists no route (a bridge that forwards nothing is a mistake)".into());
        }
        if spec.allow.len() > MAX_ROUTES {
            return Err(format!("more than {MAX_ROUTES} routes"));
        }
        let mut routes = Vec::with_capacity(spec.allow.len());
        let mut seen = HashSet::new();
        for (i, r) in spec.allow.iter().enumerate() {
            let route = parse_route(r).map_err(|e| format!("allow[{i}]: {e}"))?;
            if !seen.insert((
                r.method.clone(),
                r.path_exact.clone(),
                r.path_regex_model_action.clone(),
            )) {
                return Err(format!("allow[{i}]: duplicate route"));
            }
            routes.push(route);
        }
        let mut strip_headers = Vec::new();
        add_strip_headers(&mut strip_headers, &spec.strip_headers)
            .map_err(|e| format!("strip_headers: {e}"))?;
        Ok(RouteTable {
            routes: Routes::Table(routes),
            strip_headers,
        })
    }
}

fn parse_route(r: &RouteSpec) -> Result<Route, String> {
    if !METHODS.contains(&r.method.as_str()) {
        return Err(format!(
            "method {:?} is not one of {}",
            r.method,
            METHODS.join(" ")
        ));
    }
    let method = Method::from_bytes(r.method.as_bytes()).map_err(|e| e.to_string())?;
    let path = match (&r.path_exact, &r.path_regex_model_action) {
        (Some(p), None) => PathRule::Exact(parse_exact(p).map_err(|e| format!("path_exact {p:?}: {e}"))?),
        (None, Some(p)) => PathRule::ModelAction(
            parse_model_action(p).map_err(|e| format!("path_regex_model_action {p:?}: {e}"))?,
        ),
        _ => return Err("exactly one of \"path_exact\" and \"path_regex_model_action\" is required".into()),
    };
    Ok(Route { method, path })
}

/// An exact origin-form path: `/` then RFC 3986 `pchar`s without percent-encoding, passing the request path check.
fn parse_exact(p: &str) -> Result<String, String> {
    if p.len() > MAX_PATTERN {
        return Err(format!("longer than {MAX_PATTERN} bytes"));
    }
    let pchar = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b);
    if let Some(b) = p.bytes().find(|b| !pchar(*b)) {
        return Err(format!(
            "byte {:?} is not allowed (origin-form path characters only; no query, fragment or %-escapes)",
            b as char
        ));
    }
    crate::check_path(p)?;
    Ok(p.to_string())
}

#[derive(Debug)]
enum Piece {
    Lit(String),
    Group { alts: Vec<String>, optional: bool },
    Model,
}

fn lit_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_~:/@".contains(&b)
}

/// One literal byte at `b[*i]` (with the `\.` / `\/` escapes), advancing `*i`.
fn literal(b: &[u8], i: &mut usize) -> Result<Option<char>, String> {
    match b[*i] {
        b'\\' => match b.get(*i + 1) {
            Some(&c @ (b'.' | b'/')) => {
                *i += 2;
                Ok(Some(c as char))
            }
            _ => Err("only the escapes \\. and \\/ are supported".into()),
        },
        b'.' => Err("an unescaped . matches any byte in a regex; write \\. for a dot".into()),
        c if lit_char(c) => {
            *i += 1;
            Ok(Some(c as char))
        }
        _ => Ok(None),
    }
}

/// Compile a `path_regex_model_action` pattern (grammar in the module docs) to its `(prefix, suffix)` pairs.
fn parse_model_action(p: &str) -> Result<Vec<(String, String)>, String> {
    if p.len() > MAX_PATTERN {
        return Err(format!("longer than {MAX_PATTERN} bytes"));
    }
    let body = p
        .strip_prefix('^')
        .and_then(|s| s.strip_suffix('$'))
        .ok_or("must be anchored: ^...$")?;
    let b = body.as_bytes();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    while i < b.len() {
        if let Some(c) = literal(b, &mut i)? {
            lit.push(c);
            continue;
        }
        match b[i] {
            b'<' => {
                if !body[i..].starts_with("<model>") {
                    return Err("the only placeholder is <model>".into());
                }
                if !lit.is_empty() {
                    pieces.push(Piece::Lit(std::mem::take(&mut lit)));
                }
                pieces.push(Piece::Model);
                i += "<model>".len();
            }
            b'(' => {
                if !lit.is_empty() {
                    pieces.push(Piece::Lit(std::mem::take(&mut lit)));
                }
                i += 1;
                let mut alts = vec![String::new()];
                loop {
                    let Some(&c) = b.get(i) else {
                        return Err("unclosed group".into());
                    };
                    match c {
                        b'|' => {
                            alts.push(String::new());
                            i += 1;
                        }
                        b')' => {
                            i += 1;
                            break;
                        }
                        b'(' => return Err("groups do not nest".into()),
                        _ => match literal(b, &mut i)? {
                            Some(c) => alts.last_mut().expect("never empty").push(c),
                            None => {
                                return Err(format!(
                                    "{:?} is not allowed inside a group",
                                    body[i..].chars().next().unwrap_or('?')
                                ))
                            }
                        },
                    }
                }
                if alts.iter().any(String::is_empty) {
                    return Err("empty alternative in a group (use (...)? for an optional part)".into());
                }
                let optional = b.get(i) == Some(&b'?');
                if optional {
                    i += 1;
                }
                pieces.push(Piece::Group { alts, optional });
            }
            _ => {
                return Err(format!(
                    "{:?} is not allowed (literals [A-Za-z0-9-_~:/@], \\. \\/, groups and <model> only)",
                    body[i..].chars().next().unwrap_or('?')
                ))
            }
        }
    }
    if !lit.is_empty() {
        pieces.push(Piece::Lit(lit));
    }
    if pieces.iter().filter(|p| matches!(p, Piece::Model)).count() != 1 {
        return Err("exactly one <model> placeholder is required".into());
    }
    if pieces.iter().filter(|p| matches!(p, Piece::Group { .. })).count() > MAX_GROUPS {
        return Err(format!("more than {MAX_GROUPS} groups"));
    }
    let at = pieces
        .iter()
        .position(|p| matches!(p, Piece::Model))
        .expect("counted above");
    let prefixes = expand(&pieces[..at])?;
    let suffixes = expand(&pieces[at + 1..])?;
    if prefixes.len() * suffixes.len() > MAX_EXPANSIONS {
        return Err(format!("expands to more than {MAX_EXPANSIONS} paths"));
    }
    let mut pairs = Vec::new();
    for pre in &prefixes {
        for suf in &suffixes {
            // A sample path with a one-byte model must be a clean origin-form path: then so is every match (model
            // names add no `/`, `\`, `%` or control byte, and `..` is refused inside them and checked across the
            // seams below).
            let sample = format!("{pre}m{suf}");
            crate::check_path(&sample).map_err(|e| format!("expansion {sample:?}: {e}"))?;
            if pre.ends_with('.') || suf.starts_with('.') {
                return Err(format!(
                    "expansion {sample:?}: a dot next to <model> could form .. with the model name"
                ));
            }
            if !pairs.contains(&(pre.clone(), suf.clone())) {
                pairs.push((pre.clone(), suf.clone()));
            }
        }
    }
    Ok(pairs)
}

/// Every string a run of pieces (no `<model>`) can spell.
fn expand(pieces: &[Piece]) -> Result<Vec<String>, String> {
    let mut out = vec![String::new()];
    for p in pieces {
        let choices: Vec<&str> = match p {
            Piece::Lit(s) => vec![s.as_str()],
            Piece::Group { alts, optional } => {
                let mut v: Vec<&str> = alts.iter().map(String::as_str).collect();
                if *optional {
                    v.push("");
                }
                v
            }
            Piece::Model => unreachable!("split at the model"),
        };
        let mut next = Vec::with_capacity(out.len() * choices.len());
        for o in &out {
            for c in &choices {
                next.push(format!("{o}{c}"));
            }
        }
        if next.len() > MAX_EXPANSIONS {
            return Err(format!("expands to more than {MAX_EXPANSIONS} paths"));
        }
        out = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The route-table spelling of the inference profile.
    const INFERENCE_TABLE: &str = r#"{"allow": [
        {"method": "GET", "path_exact": "/healthz"},
        {"method": "GET", "path_exact": "/v1/models"},
        {"method": "GET", "path_exact": "/v1/capabilities"},
        {"method": "GET", "path_exact": "/v1beta/models"},
        {"method": "POST", "path_exact": "/v1/chat/completions"},
        {"method": "POST", "path_exact": "/v1/responses"},
        {"method": "POST", "path_exact": "/v1/responses/compact"},
        {"method": "POST", "path_exact": "/v1/messages"},
        {"method": "POST", "path_exact": "/v1/messages/count_tokens"},
        {"method": "POST", "path_exact": "/v1/images/generations"},
        {"method": "POST",
         "path_regex_model_action": "^/v1(beta)?/models/<model>:(generateContent|streamGenerateContent|countTokens)$"}
    ]}"#;

    #[test]
    fn the_table_spelling_of_the_inference_profile_matches_the_built_in_matcher() {
        let t = RouteTable::from_json(INFERENCE_TABLE).unwrap();
        assert!(t.strip_headers.is_empty());
        let models = [
            "gemini-2.5-pro",
            "a",
            "x.y_z-1",
            "a..b",
            "",
            "a/b",
            "a:b",
            "a%2fb",
            "a b",
        ];
        let mut paths: Vec<String> = [
            "/",
            "/healthz",
            "/healthz/",
            "/v1/models",
            "/v1/models/",
            "/v1/capabilities",
            "/v1beta/models",
            "/v1/chat/completions",
            "/v1/chat/completions/",
            "/V1/chat/completions",
            "/v1/responses",
            "/v1/responses/compact",
            "/v1/messages",
            "/v1/messages/count_tokens",
            "/v1/images/generations",
            "/api/accounts",
            "/acp",
            "/mcp",
            "/v2/models/a:generateContent",
            "/v1beta/models/:generateContent",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for pre in [
            "/v1beta/models/",
            "/v1/models/",
            "/v1betamodels/",
            "/v1beta/models",
            "/v3/models/",
        ] {
            for m in models {
                for a in [
                    "generateContent",
                    "streamGenerateContent",
                    "countTokens",
                    "deleteModel",
                    "",
                ] {
                    paths.push(format!("{pre}{m}:{a}"));
                    paths.push(format!("{pre}{m}{a}"));
                }
            }
        }
        paths.push(format!("/v1/models/{}:countTokens", "a".repeat(128)));
        paths.push(format!("/v1/models/{}:countTokens", "a".repeat(129)));
        let mut allowed = 0;
        for m in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::HEAD,
            Method::DELETE,
        ] {
            for p in &paths {
                let builtin = Routes::Inference.allows(&m, p);
                assert_eq!(t.routes.allows(&m, p), builtin, "{m} {p}");
                allowed += usize::from(builtin);
            }
        }
        assert!(
            allowed > 20,
            "the corpus exercises the allowed side too ({allowed})"
        );
    }

    #[test]
    fn patterns_compile_to_prefix_suffix_pairs() {
        let pairs = parse_model_action(r"^/v1(beta)?/models/<model>:(a|b)$").unwrap();
        assert_eq!(
            pairs,
            [
                ("/v1beta/models/", ":a"),
                ("/v1beta/models/", ":b"),
                ("/v1/models/", ":a"),
                ("/v1/models/", ":b")
            ]
            .map(|(p, s)| (p.to_string(), s.to_string()))
        );
        let pairs = parse_model_action(r"^/api/v2\.1/<model>/run$").unwrap();
        assert_eq!(pairs, [("/api/v2.1/".to_string(), "/run".to_string())]);
        let pairs = parse_model_action(r"^/m/<model>$").unwrap();
        assert_eq!(pairs, [("/m/".to_string(), String::new())]);
    }

    #[test]
    fn bad_patterns_are_refused() {
        for p in [
            "/v1/models/<model>:x",                           // not anchored
            "^/v1/models/<model>:x",                          // not anchored at the end
            "^/v1/models/:x$",                                // no <model>
            "^/<model>/<model>$",                             // two
            "^/v1/models/<name>:x$",                          // unknown placeholder
            "^/v1/models/.*:x$",                              // regex syntax
            "^/v1/mod.ls/<model>$",                           // unescaped dot
            "^/v1/models/<model>:x+$",                        // quantifier
            "^/v1/models/<model>:[ab]$",                      // class
            "^/v1/((a|b))/<model>$",                          // nested group
            "^/v1/(a|)/<model>$",                             // empty alternative
            "^/v1/(a/<model>$",                               // unclosed
            "^/v1/models/<model>\\d$",                        // unsupported escape
            "^v1/models/<model>$",                            // not origin-form
            "^/v1//models/<model>$",                          // empty segment
            "^/v1/(\\.\\.)/<model>$",                         // dot-dot via an expansion
            "^/v1/(a|/)/<model>$",                            // // via an expansion
            "^/v1/models/<model>?x$",                         // query
            "^/v1/models/<model>%2f$",                        // percent
            "^/v1/models/<model>#x$",                         // fragment
            "^/v1/models/\\.<model>$",                        // dot before the model can form ..
            "^/v1/models/<model>\\.$",                        // and after
            "^/v1/models/<model> $",                          // space
            "^/v1/\\./<model>$",                              // a lone . segment via a literal
            "^/v1/(a|\\.)/<model>$",                          // or via an expansion
            "^/v1/<model>/\\.$",                              // or at the end
            "^/(a|b)(a|b)(a|b)(a|b)(a|b)(a|b)(a|b)/<model>$", // 128 expansions
        ] {
            assert!(parse_model_action(p).is_err(), "{p:?} must be refused");
        }
        assert!(parse_model_action(&format!("^/{}<model>$", "a".repeat(600))).is_err());
    }

    #[test]
    fn route_tables_are_validated_strictly() {
        let ok = r#"{"allow":[{"method":"POST","path_exact":"/v1/run"},
                    {"method":"GET","path_regex_model_action":"^/v1/models/<model>$"}],
                   "strip_headers":["X-Internal-Flag","x-internal-flag","x-other"]}"#;
        let t = RouteTable::from_json(ok).unwrap();
        assert_eq!(
            t.strip_headers,
            [
                HeaderName::from_static("x-internal-flag"),
                HeaderName::from_static("x-other")
            ]
        );
        assert!(t.routes.allows(&Method::POST, "/v1/run"));
        assert!(!t.routes.allows(&Method::GET, "/v1/run"));
        assert!(!t.routes.allows(&Method::POST, "/v1/run/"));
        assert!(t.routes.allows(&Method::GET, "/v1/models/m-1"));
        assert!(!t.routes.allows(&Method::GET, "/v1/models/a..b"));
        assert!(!t.routes.allows(&Method::GET, "/v1/models/a/b"));
        // P2-12: `<model>` never matches a lone `.` (the whole of a segment), at the end or before a suffix.
        assert!(!t.routes.allows(&Method::GET, "/v1/models/."));
        let t2 = RouteTable::from_json(
            r#"{"allow":[{"method":"POST","path_regex_model_action":"^/v2/models/<model>/run$"}]}"#,
        )
        .unwrap();
        assert!(t2.routes.allows(&Method::POST, "/v2/models/m.1/run"));
        assert!(!t2.routes.allows(&Method::POST, "/v2/models/./run"));
        assert_eq!(t.routes.describe(), "route table, 2 route(s)");
        for bad in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"allow":[]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"extra":1}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a","note":"x"}]}"#,
            r#"{"allow":[{"method":"GET"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a","path_regex_model_action":"^/<model>$"}]}"#,
            r#"{"allow":[{"method":"get","path_exact":"/a"}]}"#,
            r#"{"allow":[{"method":"CONNECT","path_exact":"/a"}]}"#,
            r#"{"allow":[{"method":"TRACE","path_exact":"/a"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"a"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"http://198.51.100.10/a"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a?b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a#b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a%2fb"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a/../b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a/./b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a/."}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"//a"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a\\b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a b"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"},{"method":"GET","path_exact":"/a"}]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"strip_headers":["bad header"]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"strip_headers":[""]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"strip_headers":["x:y"]}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"strip_headers":"x"}"#,
            r#"{"allow":[{"method":"GET","path_exact":"/a"}],"allow":[]}"#,
        ] {
            assert!(RouteTable::from_json(bad).is_err(), "{bad:?} must be refused");
        }
        let many: Vec<String> = (0..=MAX_ROUTES)
            .map(|i| format!(r#"{{"method":"GET","path_exact":"/r{i}"}}"#))
            .collect();
        assert!(RouteTable::from_json(&format!(r#"{{"allow":[{}]}}"#, many.join(","))).is_err());
    }

    #[test]
    fn header_names_are_lowercased_tokens() {
        assert_eq!(parse_header_name("X-Internal").unwrap().as_str(), "x-internal");
        assert_eq!(parse_header_name("x_y.z~1!").unwrap().as_str(), "x_y.z~1!");
        let long = "a".repeat(129);
        for bad in ["", "a b", "a:b", "a\"b", "a(b", "é", long.as_str()] {
            assert!(parse_header_name(bad).is_err(), "{bad:?}");
        }
        let mut v = Vec::new();
        let names: Vec<String> = (0..=MAX_STRIP_HEADERS).map(|i| format!("x-h{i}")).collect();
        assert!(add_strip_headers(&mut v, &names).is_err());
    }

    #[test]
    fn route_files_load_or_fail_closed() {
        let dir = std::env::temp_dir().join(format!("sbx-http-bridge-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(&good, INFERENCE_TABLE).unwrap();
        assert!(RouteTable::load(&good).is_ok());
        let bad = dir.join("bad.json");
        std::fs::write(&bad, r#"{"allow":[{"method":"GET","path_exact":"/a/../b"}]}"#).unwrap();
        let e = RouteTable::load(&bad).unwrap_err();
        assert!(e.contains("bad.json") && e.contains("allow[0]"), "{e}");
        let big = dir.join("big.json");
        std::fs::write(&big, " ".repeat(MAX_ROUTES_FILE as usize + 1)).unwrap();
        assert!(RouteTable::load(&big).unwrap_err().contains("larger than"));
        assert!(RouteTable::load(&dir).unwrap_err().contains("not a regular file"));
        assert!(RouteTable::load(&dir.join("missing.json")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
