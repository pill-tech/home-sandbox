//! Where the daemon is and which token to send (spec §2.7A), first match wins:
//!
//! 1. flags: `--url`, `--token`, `--token-file` (`--profile` picks the config profile);
//! 2. environment: `HSBX_URL`, `HSBX_TOKEN`, `HSBX_TOKEN_FILE`;
//! 3. the config file, `$XDG_CONFIG_HOME/hsbx/config.toml` or `~/.config/hsbx/config.toml`: the profile named by
//!    `--profile`, else `default_profile`, else a profile called `default`, then the file's top-level keys;
//! 4. local defaults: `http://127.0.0.1:7420` and `/etc/home-sandbox/api-token` when it is readable.
//!
//! The config file is a small TOML subset: `default_profile = "..."`, top-level `url` / `token` / `token_file`, and
//! `[profiles.<name>]` tables holding the same three keys (strings, basic or literal). A config file that group or
//! others can access draws a warning: it may hold a token.

use crate::fail::Fail;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_URL: &str = "http://127.0.0.1:7420";
pub const DEFAULT_TOKEN_FILE: &str = "/etc/home-sandbox/api-token";

/// The global flags, wherever they stood on the command line.
#[derive(Debug, Default, Clone)]
pub struct Globals {
    pub url: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub profile: Option<String>,
    pub json: bool,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Profile {
    pub url: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ConfigFile {
    pub default_profile: Option<String>,
    pub top: Profile,
    pub profiles: BTreeMap<String, Profile>,
}

/// The connection settings and where each came from (for `doctor`). `Debug` never shows the token.
#[derive(Clone)]
pub struct Resolved {
    pub url: String,
    pub url_source: String,
    pub token: Option<String>,
    pub token_source: String,
    pub config_path: Option<PathBuf>,
    pub profile: Option<String>,
    /// `(code, message)` warnings met while resolving (a config file others can read).
    pub warnings: Vec<(String, String)>,
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("url", &self.url)
            .field("url_source", &self.url_source)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_source", &self.token_source)
            .finish()
    }
}

/// A TOML string value: basic (`"..."` with escapes) or literal (`'...'`); the rest of the line must be blank or a
/// comment.
fn parse_string(v: &str) -> Result<Option<String>, String> {
    let mut chars = v.chars();
    let (out, rest): (String, String) = match chars.next() {
        Some('"') => {
            let mut s = String::new();
            loop {
                match chars.next() {
                    None => return Err("unterminated string".into()),
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some('"') => s.push('"'),
                        Some('\\') => s.push('\\'),
                        Some('n') => s.push('\n'),
                        Some('t') => s.push('\t'),
                        Some('r') => s.push('\r'),
                        Some('u') => {
                            let hex: String = chars.by_ref().take(4).collect();
                            let c = u32::from_str_radix(&hex, 16)
                                .ok()
                                .and_then(char::from_u32)
                                .ok_or("bad \\u escape")?;
                            s.push(c);
                        }
                        _ => return Err("bad escape".into()),
                    },
                    Some(c) => s.push(c),
                }
            }
            (s, chars.collect())
        }
        Some('\'') => {
            let body: String = chars.collect();
            let end = body.find('\'').ok_or("unterminated string")?;
            (body[..end].to_string(), body[end + 1..].to_string())
        }
        // Not a string (a number, a bool, an array): not one of ours.
        _ => return Ok(None),
    };
    let rest = rest.trim();
    if !rest.is_empty() && !rest.starts_with('#') {
        return Err(format!("unexpected `{rest}` after the value"));
    }
    Ok(Some(out))
}

/// A bare or quoted key.
fn parse_key(k: &str) -> Result<String, String> {
    let k = k.trim();
    if let Some(q) = k.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return Ok(q.to_string());
    }
    if !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Ok(k.to_string())
    } else {
        Err(format!("bad key `{k}`"))
    }
}

pub fn parse_toml(text: &str) -> Result<ConfigFile, String> {
    let mut cfg = ConfigFile::default();
    // `None`: the top level; `Some(Some(name))`: `[profiles.name]`; `Some(None)`: another table (ignored).
    let mut section: Option<Option<String>> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let at = |m: String| format!("line {}: {m}", n + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(head) = line.strip_prefix('[') {
            let end = head
                .find(']')
                .ok_or_else(|| at("unterminated table header".into()))?;
            let after = head[end + 1..].trim();
            if !after.is_empty() && !after.starts_with('#') {
                return Err(at(format!("unexpected `{after}` after the table header")));
            }
            let name = head[..end].trim();
            section = Some(match name.strip_prefix("profiles.") {
                Some(p) => {
                    let p = parse_key(p).map_err(at)?;
                    cfg.profiles.entry(p.clone()).or_default();
                    Some(p)
                }
                None => None,
            });
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| at("expected `key = value`".into()))?;
        let key = parse_key(k).map_err(at)?;
        let value = parse_string(v.trim()).map_err(at)?;
        let target = match &section {
            None => {
                if key == "default_profile" {
                    cfg.default_profile =
                        Some(value.ok_or_else(|| at("default_profile must be a string".into()))?);
                    continue;
                }
                &mut cfg.top
            }
            Some(Some(p)) => cfg.profiles.get_mut(p).expect("made with the header"),
            Some(None) => continue,
        };
        let slot = match key.as_str() {
            "url" => &mut target.url,
            "token" => &mut target.token,
            "token_file" => &mut target.token_file,
            _ => continue,
        };
        *slot = Some(value.ok_or_else(|| at(format!("{key} must be a string")))?);
    }
    Ok(cfg)
}

/// `~/...` under `$HOME`.
fn expand(p: &str, home: Option<&str>) -> PathBuf {
    match (p.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => Path::new(h).join(rest),
        _ => PathBuf::from(p),
    }
}

/// The config file's path: `$XDG_CONFIG_HOME/hsbx/config.toml`, else `$HOME/.config/hsbx/config.toml`.
pub fn config_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(x) = env("XDG_CONFIG_HOME").filter(|x| x.starts_with('/')) {
        return Some(Path::new(&x).join("hsbx/config.toml"));
    }
    env("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| Path::new(&h).join(".config/hsbx/config.toml"))
}

/// A token file's token (its first line, trimmed).
pub fn read_token_file(p: &Path) -> Result<String, String> {
    let body = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let t = body.lines().next().unwrap_or("").trim().to_string();
    if !crate::http::valid_token(&t) {
        return Err(format!("{}: no valid token in it", p.display()));
    }
    Ok(t)
}

/// Resolves the URL and token. `env` reads the environment (tests pass their own); `default_token_file` is
/// [`DEFAULT_TOKEN_FILE`] outside tests.
pub fn resolve(
    g: &Globals,
    env: &dyn Fn(&str) -> Option<String>,
    default_token_file: &Path,
) -> Result<Resolved, Fail> {
    let home = env("HOME");
    let mut warnings = Vec::new();
    let path = config_path(env);
    let file = match &path {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(m) = std::fs::metadata(p) {
                    let mode = m.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        warnings.push((
                            "config_permissions".to_string(),
                            format!("{} is mode {mode:04o}; expected 0600", p.display()),
                        ));
                    }
                }
                Some(
                    parse_toml(&text)
                        .map_err(|e| Fail::usage("config_invalid", format!("{}: {e}", p.display())))?,
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Fail::usage("config_unreadable", format!("{}: {e}", p.display()))),
        },
        None => None,
    };
    let file = file.unwrap_or_default();
    let profile_name = g.profile.clone().or_else(|| file.default_profile.clone());
    let profile = match &profile_name {
        Some(n) => Some(file.profiles.get(n).cloned().ok_or_else(|| {
            Fail::usage(
                "unknown_profile",
                format!(
                    "no [profiles.{n}] in {}",
                    path.as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "the config file".into())
                ),
            )
        })?),
        None => file.profiles.get("default").cloned(),
    };
    let profile_label = profile_name
        .clone()
        .or_else(|| profile.as_ref().map(|_| "default".to_string()));
    let from_file = |pick: fn(&Profile) -> Option<String>| -> Option<(String, String)> {
        if let Some(v) = profile.as_ref().and_then(pick) {
            return Some((
                v,
                format!("profile:{}", profile_label.clone().unwrap_or_default()),
            ));
        }
        pick(&file.top).map(|v| (v, "config".to_string()))
    };
    let (url, url_source) = if let Some(u) = &g.url {
        (u.clone(), "flag:--url".to_string())
    } else if let Some(u) = env("HSBX_URL").filter(|u| !u.is_empty()) {
        (u, "env:HSBX_URL".to_string())
    } else if let Some(x) = from_file(|p| p.url.clone()) {
        x
    } else {
        (DEFAULT_URL.to_string(), "default".to_string())
    };
    crate::http::parse_url(&url).map_err(|e| Fail::usage("bad_url", e))?;
    let named_file = |p: &str, src: String| -> Result<(Option<String>, String), Fail> {
        read_token_file(&expand(p, home.as_deref()))
            .map(|t| (Some(t), src))
            .map_err(|e| Fail::usage("token_file", e))
    };
    let direct = |t: &str, src: String| -> Result<(Option<String>, String), Fail> {
        if crate::http::valid_token(t) {
            Ok((Some(t.to_string()), src))
        } else {
            Err(Fail::usage(
                "bad_token",
                format!("the token from {src} is not printable ASCII without spaces"),
            ))
        }
    };
    let (token, token_source) = if let Some(t) = &g.token {
        direct(t, "flag:--token".into())?
    } else if let Some(f) = &g.token_file {
        named_file(f, "flag:--token-file".into())?
    } else if let Some(t) = env("HSBX_TOKEN").filter(|t| !t.is_empty()) {
        direct(&t, "env:HSBX_TOKEN".into())?
    } else if let Some(f) = env("HSBX_TOKEN_FILE").filter(|f| !f.is_empty()) {
        named_file(&f, "env:HSBX_TOKEN_FILE".into())?
    } else if let Some((t, src)) = profile.as_ref().and_then(|p| {
        p.token.clone().map(|t| {
            (
                t,
                format!("profile:{}", profile_label.clone().unwrap_or_default()),
            )
        })
    }) {
        direct(&t, src)?
    } else if let Some((f, src)) = profile.as_ref().and_then(|p| {
        p.token_file.clone().map(|f| {
            (
                f,
                format!("profile:{}", profile_label.clone().unwrap_or_default()),
            )
        })
    }) {
        named_file(&f, src)?
    } else if let Some(t) = file.top.token.clone() {
        direct(&t, "config".into())?
    } else if let Some(f) = file.top.token_file.clone() {
        named_file(&f, "config".into())?
    } else {
        match read_token_file(default_token_file) {
            Ok(t) => (Some(t), format!("file:{}", default_token_file.display())),
            Err(_) => (None, "none".to_string()),
        }
    };
    Ok(Resolved {
        url,
        url_source,
        token,
        token_source,
        config_path: path,
        profile: profile_label,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_toml_subset_parses() {
        let c = parse_toml(
            r#"
# hsbx config
default_profile = "lab"
url = 'http://127.0.0.1:7420'

[profiles.lab]
url = "http://198.51.100.10:7420"   # the lab box
token_file = "~/.config/hsbx/lab-token"

[profiles."edge-1"]
token = "tok\u0041en"
retries = 3

[other]
url = "ignored"
"#,
        )
        .unwrap();
        assert_eq!(c.default_profile.as_deref(), Some("lab"));
        assert_eq!(c.top.url.as_deref(), Some("http://127.0.0.1:7420"));
        assert_eq!(
            c.profiles["lab"].url.as_deref(),
            Some("http://198.51.100.10:7420")
        );
        assert_eq!(
            c.profiles["lab"].token_file.as_deref(),
            Some("~/.config/hsbx/lab-token")
        );
        assert_eq!(c.profiles["edge-1"].token.as_deref(), Some("tokAen"));
        for bad in [
            "url = \"open",
            "[profiles.x",
            "just words",
            "url = \"a\" b",
            "url = 3",
        ] {
            assert!(parse_toml(bad).is_err(), "{bad}");
        }
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn precedence_flag_env_profile_default() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".config/hsbx");
        std::fs::create_dir_all(&dir).unwrap();
        let tf = home.path().join("tok");
        std::fs::write(&tf, "file-token-0123456789\n").unwrap();
        std::fs::write(
            dir.join("config.toml"),
            format!(
                "default_profile = \"a\"\n[profiles.a]\nurl = \"http://198.51.100.10:1\"\ntoken_file = \"{}\"\n\
                 [profiles.b]\nurl = \"http://198.51.100.10:2\"\ntoken = \"b-token\"\n",
                tf.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("config.toml"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let h = home.path().to_str().unwrap();
        let none = Path::new("/nonexistent/api-token");
        let r = resolve(&Globals::default(), &env_of(&[("HOME", h)]), none).unwrap();
        assert_eq!(
            (r.url.as_str(), r.url_source.as_str()),
            ("http://198.51.100.10:1", "profile:a")
        );
        assert_eq!(r.token.as_deref(), Some("file-token-0123456789"));
        assert!(r.warnings.is_empty());
        assert!(!format!("{r:?}").contains("file-token"));
        let g = Globals {
            profile: Some("b".into()),
            ..Default::default()
        };
        let r = resolve(&g, &env_of(&[("HOME", h)]), none).unwrap();
        assert_eq!(
            (r.url.as_str(), r.token.as_deref()),
            ("http://198.51.100.10:2", Some("b-token"))
        );
        let r = resolve(
            &g,
            &env_of(&[
                ("HOME", h),
                ("HSBX_URL", "http://100.64.0.10:3"),
                ("HSBX_TOKEN", "env-token"),
            ]),
            none,
        )
        .unwrap();
        assert_eq!(
            (r.url_source.as_str(), r.token_source.as_str()),
            ("env:HSBX_URL", "env:HSBX_TOKEN")
        );
        let g = Globals {
            url: Some("http://100.64.0.10:4".into()),
            token: Some("flag-token".into()),
            ..g
        };
        let r = resolve(&g, &env_of(&[("HOME", h), ("HSBX_TOKEN", "env-token")]), none).unwrap();
        assert_eq!(
            (r.url.as_str(), r.token.as_deref()),
            ("http://100.64.0.10:4", Some("flag-token"))
        );
        let missing = Globals {
            profile: Some("nope".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve(&missing, &env_of(&[("HOME", h)]), none).unwrap_err().code,
            "unknown_profile"
        );
        // Group/other access warns.
        std::fs::set_permissions(dir.join("config.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let r = resolve(&Globals::default(), &env_of(&[("HOME", h)]), none).unwrap();
        assert_eq!(r.warnings[0].0, "config_permissions");
        // No config and no token file: the local defaults.
        let empty = tempfile::tempdir().unwrap();
        let r = resolve(
            &Globals::default(),
            &env_of(&[("HOME", empty.path().to_str().unwrap())]),
            none,
        )
        .unwrap();
        assert_eq!((r.url.as_str(), r.token.is_none()), (DEFAULT_URL, true));
        let r = resolve(
            &Globals::default(),
            &env_of(&[("HOME", empty.path().to_str().unwrap())]),
            &tf,
        )
        .unwrap();
        assert_eq!(r.token.as_deref(), Some("file-token-0123456789"));
    }
}
