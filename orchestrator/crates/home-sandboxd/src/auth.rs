//! Bearer-token auth. Only the token's SHA-256 is kept in memory; requests are compared digest to digest
//! in constant time, so neither the token's bytes nor its length leak through timing. The token never
//! appears in logs, errors or `Debug` output.

use sha2::{Digest, Sha256};
use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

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
}
