//! Bearer-token auth. Only the token's SHA-256 is kept in memory; requests are compared digest to digest
//! in constant time, so neither the token's bytes nor its length leak through timing. The token never
//! appears in logs, errors or `Debug` output.
//!
//! Two kinds of token authenticate a request ([`authenticate`]), each as a [`Principal`]:
//! - the root token (`SBX_TOKEN_FILE`): [`Principal::Root`], everything;
//! - a scoped API token `hsbx_tok_<16 hex>_<64 hex>` minted by root over `/v1/tokens`: [`Principal::Scoped`], only
//!   what its [`Scope`]s name, optionally only on one sandbox and / or on sandboxes with given labels. The state DB
//!   holds `SHA-256("hsbx-token-v1\0" || token)`, never the token. It is read on every request, so a revocation or an
//!   expiry holds from the next request on ([`still_authentic`]: for one that waited for its body, too).
//!
//! What a principal may do on which route is decided in [`crate::api`].

use crate::db::now;
use crate::manager::Manager;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

pub const MIN_TOKEN_LEN: usize = 32;

#[derive(Clone)]
pub struct Token {
    digest: [u8; 32],
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Constant-time equality of two equal-length byte arrays.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // black_box keeps the compiler from short-circuiting the fold.
    std::hint::black_box(d) == 0
}

impl Token {
    pub fn from_secret(secret: &str) -> Result<Token, String> {
        let s = secret.trim_end_matches(['\n', '\r']);
        if s.len() < MIN_TOKEN_LEN {
            return Err(format!("API token must be at least {MIN_TOKEN_LEN} characters"));
        }
        if s.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err("API token must be printable ASCII without spaces".into());
        }
        Ok(Token {
            digest: sha(s.as_bytes()),
        })
    }

    /// Load from a file that must not be readable by group or others.
    pub fn load(path: &Path) -> Result<Token, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} must be mode 0600 (no group/other access)",
                path.display()
            ));
        }
        let body = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Token::from_secret(&body).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Check an `Authorization` header value.
    pub fn check(&self, header: Option<&str>) -> bool {
        let presented = header.and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("");
        // Always hash and compare, also for a missing header, so every path costs the same.
        ct_eq(&self.digest, &sha(presented.as_bytes())) && !presented.is_empty()
    }
}

/// What a scoped token may do. The variants are in the order of their names, so a sorted list of scopes is canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Base image store garbage collection.
    Bases,
    /// Running commands (NDJSON, SSE, WebSocket, PTY) and signalling them.
    Exec,
    /// Reading a sandbox's files (`sync`, `export`).
    Files,
    /// Create, stop, kill, resume, change, rebase and destroy sandboxes; save and delete warm bases.
    Lifecycle,
    /// Opening endpoints for a sandbox's ports.
    Ports,
    /// Health, and listing sandboxes, bases and warm bases.
    Read,
}

impl Scope {
    pub const ALL: [Scope; 6] = [
        Scope::Bases,
        Scope::Exec,
        Scope::Files,
        Scope::Lifecycle,
        Scope::Ports,
        Scope::Read,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Bases => "bases",
            Scope::Exec => "exec",
            Scope::Files => "files",
            Scope::Lifecycle => "lifecycle",
            Scope::Ports => "ports",
            Scope::Read => "read",
        }
    }

    pub fn parse(s: &str) -> Option<Scope> {
        Scope::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// `names` as canonical scopes: sorted, without duplicates, at least one.
pub fn canonical_scopes(names: &[String]) -> Result<Vec<Scope>, String> {
    let mut out = names
        .iter()
        .map(|n| Scope::parse(n))
        .collect::<Option<Vec<Scope>>>()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            let all: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
            format!("scopes must be one or more of {}", all.join(", "))
        })?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The labels a sandbox must have for a token bound to labels to see it.
pub type Selector = BTreeMap<String, String>;

/// Whether `labels` has every `key=value` of `selector`.
pub fn labels_match(selector: &Selector, labels: &BTreeMap<String, String>) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

/// A scoped API token as the state DB describes it (everything but its digest, which stays in [`crate::db`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedToken {
    /// `tok_<16 hex>`: names the token, authenticates nothing.
    pub id: String,
    pub name: String,
    pub scopes: Vec<Scope>,
    /// Only this sandbox.
    pub sandbox_id: Option<String>,
    /// Only sandboxes with all of these labels (never empty).
    pub label_selector: Option<Selector>,
    pub created_at: i64,
    /// Unix seconds; `None`: never expires.
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

impl ScopedToken {
    /// Neither revoked nor expired at `at`.
    pub fn active(&self, at: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.map_or(true, |t| t > at)
    }
}

/// Who is asking.
#[derive(Clone, Debug)]
pub enum Principal {
    Root,
    Scoped(Arc<ScopedToken>),
}

impl Principal {
    pub fn is_root(&self) -> bool {
        matches!(self, Principal::Root)
    }

    pub fn has_scope(&self, s: Scope) -> bool {
        match self {
            Principal::Root => true,
            Principal::Scoped(t) => t.scopes.contains(&s),
        }
    }

    /// The only sandbox it may touch, when it is bound to one.
    pub fn sandbox_id(&self) -> Option<&str> {
        match self {
            Principal::Root => None,
            Principal::Scoped(t) => t.sandbox_id.as_deref(),
        }
    }

    /// The labels a sandbox must have for it to touch it, when it is bound to some.
    pub fn label_selector(&self) -> Option<&Selector> {
        match self {
            Principal::Root => None,
            Principal::Scoped(t) => t.label_selector.as_ref(),
        }
    }

    /// Bound to one sandbox or to labels.
    pub fn restricted(&self) -> bool {
        self.sandbox_id().is_some() || self.label_selector().is_some()
    }

    /// Whether the sandbox `id` with `labels` is one it may see at all.
    pub fn sees(&self, id: &str, labels: &BTreeMap<String, String>) -> bool {
        self.sandbox_id().map_or(true, |only| only == id)
            && self
                .label_selector()
                .map_or(true, |sel| labels_match(sel, labels))
    }
}

const TOKEN_PREFIX: &str = "hsbx_tok_";
const TOKEN_ID_HEX: usize = 16;
const TOKEN_SECRET_HEX: usize = 64;
/// Domain separation: a scoped token's stored digest is never the plain SHA-256 of anything.
const TOKEN_DOMAIN: &[u8] = b"hsbx-token-v1\0";

fn lower_hex(b: &[u8]) -> bool {
    b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// `tok_<16 lowercase hex>`.
pub fn valid_token_id(s: &str) -> bool {
    s.strip_prefix("tok_")
        .is_some_and(|h| h.len() == TOKEN_ID_HEX && lower_hex(h.as_bytes()))
}

/// The id of a well-formed `hsbx_tok_<16 hex>_<64 hex>`; `None` for anything else.
fn scoped_token_id(presented: &str) -> Option<String> {
    let (id, secret) = presented.strip_prefix(TOKEN_PREFIX)?.split_once('_')?;
    let ok = id.len() == TOKEN_ID_HEX
        && secret.len() == TOKEN_SECRET_HEX
        && lower_hex(id.as_bytes())
        && lower_hex(secret.as_bytes());
    ok.then(|| format!("tok_{id}"))
}

/// What the state DB keeps of a scoped token.
fn scoped_digest(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TOKEN_DOMAIN);
    h.update(token.as_bytes());
    h.finalize().into()
}

/// A new scoped token: the only moment its plaintext exists on this side.
pub struct Minted {
    pub id: String,
    pub token: String,
    pub digest: [u8; 32],
}

impl fmt::Debug for Minted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Minted({}, <redacted>)", self.id)
    }
}

/// A fresh token from the kernel's CSPRNG. There is no fallback: without `/dev/urandom` nothing is minted.
pub fn mint() -> Result<Minted, String> {
    use std::io::Read;
    let mut b = [0u8; (TOKEN_ID_HEX + TOKEN_SECRET_HEX) / 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let (id, secret) = hex.split_at(TOKEN_ID_HEX);
    let token = format!("{TOKEN_PREFIX}{id}_{secret}");
    Ok(Minted {
        id: format!("tok_{id}"),
        digest: scoped_digest(&token),
        token,
    })
}

/// Who an `Authorization` header value authenticates, or `None`: missing, malformed, unknown, wrong, expired and
/// revoked are one and the same answer. Any doubt (the state DB fails, a stored token does not read back) is `None`.
pub fn authenticate(root: &Token, mgr: &Manager, header: Option<&str>) -> Option<Principal> {
    if root.check(header) {
        return Some(Principal::Root);
    }
    let presented = header.and_then(|h| h.strip_prefix("Bearer "))?;
    let id = scoped_token_id(presented)?;
    let digest = scoped_digest(presented);
    let at = now();
    let found = stored(mgr, &id)?;
    // Compared for an unknown id too (against a digest nothing has).
    let (tok, want) = match found {
        Some((t, d)) => (Some(t), d),
        None => (None, [0u8; 32]),
    };
    let same = ct_eq(&want, &digest);
    let tok = tok.filter(|t| same && t.active(at))?;
    mgr.token_uses.record(&tok, at);
    Some(Principal::Scoped(Arc::new(tok)))
}

/// `who`, authenticated a while ago, as it stands now: `None` once its token is revoked, expired or no longer reads
/// back. For a request that waited for its client in between.
pub fn still_authentic(mgr: &Manager, who: &Principal) -> Option<Principal> {
    match who {
        Principal::Root => Some(Principal::Root),
        Principal::Scoped(t) => {
            let (tok, _) = stored(mgr, &t.id)??;
            tok.active(now()).then(|| Principal::Scoped(Arc::new(tok)))
        }
    }
}

/// The stored token `id` and its digest (`Some(None)`: no such token); `None`, logged, when the state DB cannot say.
fn stored(mgr: &Manager, id: &str) -> Option<Option<(ScopedToken, [u8; 32])>> {
    mgr.db()
        .token_for_auth(id)
        .map_err(|e| eprintln!("home-sandboxd: {id}: token lookup failed: {e}"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const T: &str = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"; // secret-scan: allow

    #[test]
    fn checks_bearer() {
        let t = Token::from_secret(&format!("{T}\n")).unwrap();
        assert!(t.check(Some(&format!("Bearer {T}"))));
        assert!(!t.check(Some(T)));
        assert!(!t.check(Some(&format!("Bearer {T}x"))));
        assert!(!t.check(Some("Bearer ")));
        assert!(!t.check(None));
        assert!(!format!("{t:?}").contains(T));
        assert!(Token::from_secret("short").is_err());
        assert!(Token::from_secret(&format!("{T} with space")).is_err());
    }

    #[test]
    fn ct_eq_is_exact() {
        let a = sha(b"a");
        let mut b = a;
        assert!(ct_eq(&a, &b));
        b[31] ^= 1;
        assert!(!ct_eq(&a, &b));
    }

    #[test]
    fn load_requires_0600_and_never_echoes_the_secret() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("api-token");
        std::fs::File::create(&p)
            .unwrap()
            .write_all(T.as_bytes())
            .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = Token::load(&p).unwrap_err();
        assert!(e.contains("0600") && !e.contains(T));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Token::load(&p).unwrap().check(Some(&format!("Bearer {T}"))));
        std::fs::write(&p, "tiny").unwrap();
        let e = Token::load(&p).unwrap_err();
        assert!(!e.contains("tiny"));
    }

    #[test]
    fn minted_tokens_are_well_formed_unique_and_redacted() {
        let (a, b) = (mint().unwrap(), mint().unwrap());
        assert_ne!(a.token, b.token);
        assert_ne!(a.id, b.id);
        assert_eq!(a.token.len(), TOKEN_PREFIX.len() + 16 + 1 + 64);
        assert!(valid_token_id(&a.id));
        assert_eq!(scoped_token_id(&a.token).as_deref(), Some(a.id.as_str()));
        assert_eq!(a.digest, scoped_digest(&a.token));
        // Domain separated: not the plain SHA-256 of the token.
        assert_ne!(a.digest, sha(a.token.as_bytes()));
        let secret = &a.token[a.token.len() - 64..];
        let shown = format!("{a:?}");
        assert!(shown.contains(&a.id) && !shown.contains(secret), "{shown}");
    }

    #[test]
    fn only_the_exact_token_format_parses() {
        let id = "0123456789abcdef";
        let secret = "ab".repeat(32);
        let good = format!("hsbx_tok_{id}_{secret}");
        assert_eq!(scoped_token_id(&good), Some(format!("tok_{id}")));
        for bad in [
            String::new(),
            "hsbx_tok_".into(),
            format!("tok_{id}_{secret}"),
            format!("hsbx_tok_{id}{secret}"),
            format!("hsbx_tok_{id}_{}", &secret[1..]),
            format!("{good}0"),
            format!("{good} "),
            format!(" {good}"),
            format!("{good}\n"),
            format!("hsbx_tok_{}_{secret}", id.to_uppercase()),
            format!("hsbx_tok_{id}_{}", secret.to_uppercase()),
            format!("hsbx_tok_{}_{secret}", &id[1..]),
            format!("hsbx_tok_{id}_{}é", &secret[2..]),
        ] {
            assert_eq!(scoped_token_id(&bad), None, "{bad:?}");
        }
        for bad in [
            "",
            "tok_",
            "tok_0123456789ABCDEF",
            "tok_0123456789abcde",
            "sbx_0123456789abcdef",
        ] {
            assert!(!valid_token_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn scopes_are_canonical() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            canonical_scopes(&names(&["read", "exec", "read"])).unwrap(),
            [Scope::Exec, Scope::Read]
        );
        for bad in [
            &[][..],
            &["admin"],
            &["read", "nope"],
            &["Read"],
            &[""],
            &["read,exec"],
        ] {
            assert!(canonical_scopes(&names(bad)).is_err(), "{bad:?}");
        }
        let mut sorted: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
        sorted.sort_unstable();
        assert_eq!(sorted, Scope::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>());
    }

    #[test]
    fn a_principal_sees_only_what_it_is_bound_to() {
        let map = |v: &[(&str, &str)]| -> BTreeMap<String, String> {
            v.iter().map(|(k, x)| (k.to_string(), x.to_string())).collect()
        };
        let tok = |sandbox: Option<&str>, sel: Option<BTreeMap<String, String>>| {
            Principal::Scoped(Arc::new(ScopedToken {
                id: "tok_0123456789abcdef".into(),
                name: "t".into(),
                scopes: vec![Scope::Read],
                sandbox_id: sandbox.map(str::to_string),
                label_selector: sel,
                created_at: 0,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
            }))
        };
        let labels = map(&[("env", "ci"), ("team", "core")]);
        assert!(Principal::Root.sees("sbx_a", &labels) && !Principal::Root.restricted());
        assert!(tok(None, None).sees("sbx_a", &labels) && !tok(None, None).restricted());
        let one = tok(Some("sbx_a"), None);
        assert!(one.restricted() && one.sees("sbx_a", &map(&[])) && !one.sees("sbx_b", &labels));
        let ci = tok(None, Some(map(&[("env", "ci")])));
        assert!(ci.restricted() && ci.sees("sbx_b", &labels));
        assert!(!ci.sees("sbx_b", &map(&[("env", "prod")])) && !ci.sees("sbx_b", &map(&[])));
        // Both: both must hold.
        let both = tok(Some("sbx_a"), Some(map(&[("env", "ci"), ("team", "core")])));
        assert!(both.sees("sbx_a", &labels));
        assert!(!both.sees("sbx_b", &labels) && !both.sees("sbx_a", &map(&[("env", "ci")])));
    }
}
