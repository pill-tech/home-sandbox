//! OCI image references (`[<registry>/]<repository>[:<tag>][@sha256:<64 hex>]`), parsed the same way by the daemon
//! (which only checks the syntax) and by the guest agent's image builder (which pulls it).

use std::fmt;

/// The registry a reference without one (or with `docker.io`) is pulled from.
pub const DOCKER_HUB: &str = "registry-1.docker.io";
/// The first bytes of the file system UUID of every base built from an image, and where they are in its EROFS image: the
/// daemon can tell such a base by its header alone, also one that came without its record.
pub const BASE_UUID_TAG: [u8; 6] = *b"hsboci";
pub const BASE_UUID_AT: u64 = 1024 + 48;
/// The longest reference accepted.
pub const MAX_REF: usize = 512;

/// A parsed image reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    /// `host[:port]`.
    pub registry: String,
    /// The repository path, `library/` included for Docker Hub's official images.
    pub repository: String,
    /// The tag; `latest` when neither a tag nor a digest was given, `None` when only a digest was.
    pub tag: Option<String>,
    /// `sha256:<64 lowercase hex>`.
    pub digest: Option<String>,
}

/// `sha256:` and exactly 64 lowercase hex digits.
pub fn valid_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn valid_registry(s: &str) -> bool {
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    host.len() <= 253
        && host.split('.').all(label)
        && port.map_or(true, |p| {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)
        })
}

/// One path component of a repository: lowercase letters, digits and inner `.`, `_`, `-` (so never `.` or `..`).
fn valid_component(s: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let b = s.as_bytes();
    !b.is_empty()
        && alnum(b[0])
        && alnum(b[b.len() - 1])
        && b.iter().all(|&c| alnum(c) || matches!(c, b'.' | b'_' | b'-'))
        && !s.contains("..")
}

fn valid_tag(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && !matches!(b[0], b'.' | b'-')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl ImageRef {
    /// Parse `s`. Anything outside the grammar (control characters, whitespace, `?`, `#`, `..`, a scheme, uppercase
    /// repositories, other digest algorithms) is an error that never repeats the input.
    pub fn parse(s: &str) -> Result<ImageRef, String> {
        if s.is_empty() || s.len() > MAX_REF {
            return Err(format!("an image reference must be 1..={MAX_REF} characters"));
        }
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) if valid_digest(d) => (r, Some(d.to_string())),
            Some(_) => return Err("the image digest must be sha256:<64 lowercase hex>".into()),
            None => (s, None),
        };
        // The first component is a registry when it looks like a host: a dot, a port or `localhost`.
        let (registry, path) = match rest.split_once('/') {
            Some((h, p)) if h.contains('.') || h.contains(':') || h == "localhost" => (Some(h), p),
            _ => (None, rest),
        };
        let (path, tag) = match path.split_once(':') {
            Some((p, t)) if valid_tag(t) => (p, Some(t.to_string())),
            Some(_) => return Err("the image tag is not valid".into()),
            None => (path, None),
        };
        if !path.split('/').all(valid_component) {
            return Err("the image repository is not valid".into());
        }
        if let Some(r) = registry {
            if !valid_registry(r) {
                return Err("the image registry is not valid".into());
            }
        }
        let hub = matches!(registry, None | Some("docker.io" | "index.docker.io"));
        let tag = match (&tag, &digest) {
            (None, None) => Some("latest".to_string()),
            _ => tag,
        };
        Ok(ImageRef {
            registry: match registry {
                Some(r) if !hub => r.to_string(),
                _ => DOCKER_HUB.to_string(),
            },
            repository: if hub && !path.contains('/') {
                format!("library/{path}")
            } else {
                path.to_string()
            },
            tag,
            digest,
        })
    }

    /// What names the manifest in the registry's API: the digest when there is one, else the tag.
    pub fn reference(&self) -> &str {
        self.digest.as_deref().or(self.tag.as_deref()).unwrap_or("latest")
    }

    /// Whether the registry is this machine or a private-network address literal: the only ones plain HTTP may ever
    /// be used for (and then only when the operator allowed it).
    pub fn is_local_registry(&self) -> bool {
        is_local_host(self.registry.split(':').next().unwrap_or(""))
    }
}

/// Whether `host` is `localhost` or a loopback or private (RFC 1918) IPv4 literal. Link-local addresses are not.
pub fn is_local_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_private())
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(t) = &self.tag {
            write!(f, ":{t}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(s: &str) -> String {
        ImageRef::parse(s)
            .unwrap_or_else(|e| panic!("{s}: {e}"))
            .to_string()
    }

    #[test]
    fn references_resolve_like_docker_does() {
        let d = format!("sha256:{}", "a".repeat(64));
        for (s, want) in [
            (
                "python:3.13",
                "registry-1.docker.io/library/python:3.13".to_string(),
            ),
            ("alpine", "registry-1.docker.io/library/alpine:latest".into()),
            (
                "docker.io/library/python:3.13",
                "registry-1.docker.io/library/python:3.13".into(),
            ),
            (
                "index.docker.io/alpine",
                "registry-1.docker.io/library/alpine:latest".into(),
            ),
            ("grafana/loki:3", "registry-1.docker.io/grafana/loki:3".into()),
            (
                "gcr.io/distroless/python3-debian12:nonroot",
                "gcr.io/distroless/python3-debian12:nonroot".into(),
            ),
            ("localhost/x", "localhost/x:latest".into()),
            ("127.0.0.1:5000/a/b:t", "127.0.0.1:5000/a/b:t".into()),
        ] {
            assert_eq!(full(s), want, "{s}");
        }
        let r = ImageRef::parse(&format!("alpine@{d}")).unwrap();
        assert_eq!((r.tag.as_deref(), r.reference()), (None, d.as_str()));
        let r = ImageRef::parse(&format!("alpine:3.21@{d}")).unwrap();
        assert_eq!((r.tag.as_deref(), r.reference()), (Some("3.21"), d.as_str()));
    }

    #[test]
    fn malformed_references_are_refused_without_echoing_them() {
        let long = "a".repeat(MAX_REF + 1);
        for s in [
            "",
            " alpine",
            "alpine ",
            "al\npine",
            "alpine\0",
            "https://gcr.io/x",
            "gcr.io/../x",
            "gcr.io/a/../b",
            "a..b",
            "../etc",
            "/etc",
            "gcr.io/",
            "gcr.io//x",
            "alpine?x=1",
            "alpine#f",
            "Alpine",
            "alpine:",
            "alpine:-x",
            "alpine:a/b",
            "alpine@sha256:abc",
            "alpine@md5:d41d8cd98f00b204e9800998ecf8427e",
            "gcr.io:0/x",
            "gcr.io:99999/x",
            "-evil.io/x",
            "user@registry/x",
            "--config/x",
            &long,
        ] {
            let e = ImageRef::parse(s).expect_err(s);
            assert!(s.len() < 3 || !e.contains(s), "{s:?} echoed in {e:?}");
        }
    }

    #[test]
    fn only_local_addresses_may_ever_be_plain_http() {
        for (s, local) in [
            ("localhost:5000/x", true),
            ("127.0.0.1:5000/x", true),
            ("10.200.0.1:5000/x", true),
            ("192.168.1.9/x", true),
            ("8.8.8.8:5000/x", false),
            ("169.254.169.254/x", false),
            ("gcr.io/x", false),
            ("10.evil.io/x", false),
            ("localhost.evil.io/x", false),
            ("alpine", false),
        ] {
            assert_eq!(ImageRef::parse(s).unwrap().is_local_registry(), local, "{s}");
        }
    }
}
