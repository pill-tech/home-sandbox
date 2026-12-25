//! Environment variables that move a tool's sign-ins (or a shell's history) out of the home directory, and where they
//! then are. The image builder in the guest records those paths of an OCI base ([`moved`]); the daemon checks them
//! ([`valid_paths`]) and has the isolation pass remove them. Exact files and directories only, never the directory a
//! variable names: `CARGO_HOME=/usr/local/cargo` (the official `rust` images) also holds `cargo` itself.

/// What a variable's value names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names {
    /// A directory, with the sign-ins at these paths in it.
    Dir(&'static [&'static str]),
    /// One file.
    File,
    /// Files, separated by colons.
    Files,
}

/// A variable, and what it moves away from the home.
#[derive(Clone, Copy, Debug)]
pub struct CredVar {
    pub name: &'static str,
    /// The home-relative paths used without it: entries of the isolation pass's own list.
    pub moves: &'static [&'static str],
    pub names: Names,
}

const fn var(name: &'static str, moves: &'static [&'static str], names: Names) -> CredVar {
    CredVar { name, moves, names }
}

/// The version of [`CRED_VARS`], on record with every base built from an image: a base knows only the places that the
/// table it was built with names. Add one whenever the table names more, and the daemon has older bases built again.
pub const CRED_TABLE_VERSION: u32 = 1;

/// Every variable that moves something the isolation pass removes from a home.
pub const CRED_VARS: &[CredVar] = &[
    var(
        "CARGO_HOME",
        &[".cargo/credentials", ".cargo/credentials.toml"],
        Names::Dir(&["credentials.toml", "credentials"]),
    ),
    var(
        "DOCKER_CONFIG",
        &[".docker/config.json"],
        Names::Dir(&["config.json"]),
    ),
    // `config.yml` held the token before `hosts.yml` did, and its aliases may run commands.
    var(
        "GH_CONFIG_DIR",
        &[".config/gh"],
        Names::Dir(&["hosts.yml", "config.yml"]),
    ),
    var("KUBECONFIG", &[".kube/config"], Names::Files),
    var(
        "GNUPGHOME",
        &[".gnupg"],
        Names::Dir(&[
            "private-keys-v1.d",
            "openpgp-revocs.d",
            "secring.gpg",
            "trustdb.gpg",
            "pubring.kbx",
            "pubring.gpg",
        ]),
    ),
    // Exactly what the isolation pass removes under `~/.config`.
    var(
        "XDG_CONFIG_HOME",
        &[
            ".config/gh",
            ".config/gcloud",
            ".config/containers/auth.json",
            ".config/git/credentials",
            ".config/op",
            ".config/composer/auth.json",
        ],
        Names::Dir(&[
            "gh",
            "gcloud",
            "containers/auth.json",
            "git/credentials",
            "op",
            "composer/auth.json",
        ]),
    ),
    // RubyGems' key, where there is no `~/.gem/credentials` from before.
    var(
        "XDG_DATA_HOME",
        &[".local/share/gem/credentials"],
        Names::Dir(&["gem/credentials"]),
    ),
    // The official `ruby` images: `/usr/local/bundle`, where the gems are too.
    var("BUNDLE_APP_CONFIG", &[".bundle/config"], Names::Dir(&["config"])),
    var("BUNDLE_USER_HOME", &[".bundle/config"], Names::Dir(&["config"])),
    var("BUNDLE_USER_CONFIG", &[".bundle/config"], Names::File),
    // The official `composer` images: `/tmp`.
    var(
        "COMPOSER_HOME",
        &[".composer/auth.json", ".config/composer/auth.json"],
        Names::Dir(&["auth.json"]),
    ),
    var("AWS_SHARED_CREDENTIALS_FILE", &[".aws"], Names::File),
    var("AWS_CONFIG_FILE", &[".aws"], Names::File),
    var("NETRC", &[".netrc"], Names::File),
    // npm reads its variables in either case.
    var("NPM_CONFIG_USERCONFIG", &[".npmrc"], Names::File),
    var(
        "REGISTRY_AUTH_FILE",
        &[".config/containers/auth.json"],
        Names::File,
    ),
    var(
        "CLOUDSDK_CONFIG",
        &[".config/gcloud"],
        Names::Dir(&[
            "credentials.db",
            "access_tokens.db",
            "application_default_credentials.json",
            "legacy_credentials",
            "configurations",
        ]),
    ),
    var(
        "AZURE_CONFIG_DIR",
        &[".azure"],
        Names::Dir(&[
            "azureProfile.json",
            "accessTokens.json",
            "msal_token_cache.json",
            "msal_token_cache.bin",
            "service_principal_entries.json",
            "service_principal_entries.bin",
        ]),
    ),
    var(
        "CLAUDE_CONFIG_DIR",
        &[".claude", ".claude.json"],
        Names::Dir(&[
            ".credentials.json",
            ".claude.json",
            "settings.json",
            "settings.local.json",
            "history.jsonl",
            "projects",
            // Copies of `.claude.json`.
            "backups",
        ]),
    ),
    var(
        "CODEX_HOME",
        &[".codex"],
        Names::Dir(&[
            "auth.json",
            ".credentials.json",
            "config.toml",
            "history.jsonl",
            "sessions",
        ]),
    ),
    var("GEMINI_CLI_HOME", &[".gemini"], Names::Dir(&[".gemini"])),
    var(
        "PI_CODING_AGENT_DIR",
        &[".pi"],
        Names::Dir(&["auth.json", "models.json", "settings.json", "sessions"]),
    ),
    var(
        "HISTFILE",
        &[".bash_history", ".zsh_history", ".ash_history"],
        Names::File,
    ),
    var("PYTHON_HISTORY", &[".python_history"], Names::File),
    var("PSQL_HISTORY", &[".psql_history"], Names::File),
    var("NODE_REPL_HISTORY", &[".node_repl_history"], Names::File),
    var("LESSHISTFILE", &[".lesshst"], Names::File),
];

/// The most paths one base may have on record, and the most bytes they may have together.
pub const MAX_PATHS: usize = 256;
pub const MAX_PATHS_LEN: usize = 32 * 1024;
const MAX_PATH_LEN: usize = 4096;

/// Kernel file systems: nothing there is on a sandbox's disk (`HISTFILE=/dev/null` is common).
const KERNEL_DIRS: [&str; 3] = ["dev", "proc", "sys"];
/// Directories of the system itself, never a sign-in: in `/`, and in `/usr` and `/usr/local`. The isolation pass has the
/// same two lists, and asks where a path really leads.
pub const SYSTEM_DIRS: [&str; 24] = [
    "bin",
    "boot",
    "dev",
    "etc",
    "home",
    "lib",
    "lib32",
    "lib64",
    "libexec",
    "local",
    "media",
    "mnt",
    "opt",
    "proc",
    "root",
    "run",
    "sbin",
    "share",
    "srv",
    "sys",
    "tmp",
    "usr",
    "var",
    "workspace",
];
/// The same in `/var`.
pub const SYSTEM_VAR_DIRS: [&str; 5] = ["lib", "run", "cache", "log", "tmp"];

fn is_system(parts: &[&str]) -> bool {
    let in_system = match parts {
        [] => return true,
        [one] | ["usr", one] | ["usr", "local", one] => SYSTEM_DIRS.contains(one),
        ["var", one] => SYSTEM_VAR_DIRS.contains(one),
        _ => false,
    };
    in_system || KERNEL_DIRS.contains(&parts[0])
}

/// Whether the plain absolute path `p` is `/`, a directory of the system or in `/dev`, `/proc` or `/sys`: never a sign-in,
/// whatever led there.
pub fn system_path(p: &str) -> bool {
    let parts: Vec<&str> = p.split('/').filter(|c| !c.is_empty()).collect();
    is_system(&parts)
}

/// An absolute path the isolation pass may remove: plain, with no empty, `.` or `..` name in it, and neither `/`, a
/// directory of the system nor anything in `/dev`, `/proc` or `/sys`.
pub fn valid_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    p.len() <= MAX_PATH_LEN
        && !p.chars().any(char::is_control)
        && !parts.iter().any(|c| matches!(*c, "" | "." | ".."))
        && !is_system(&parts)
}

/// What one base has on record: only [`valid_path`]s, and not too many.
pub fn valid_paths(l: &[String]) -> bool {
    l.len() <= MAX_PATHS
        && l.iter().map(String::len).sum::<usize>() <= MAX_PATHS_LEN
        && l.iter().all(|p| valid_path(p))
}

/// A path a variable moves something to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    pub path: String,
    /// The variable names this very file: a directory there is not one of its sign-ins.
    pub file: bool,
}

/// Where `name=value` puts sign-ins; nothing for any other variable, an empty value (as if unset), a system directory
/// or a place that is on no disk. `None` when that cannot be said: the path is relative (it depends on where a command
/// runs), or is not a plain one.
pub fn moved(name: &str, value: &str) -> Option<Vec<Moved>> {
    let known = |v: &&CredVar| v.name == name || is_npm(v.name) && name.eq_ignore_ascii_case(v.name);
    let Some(v) = CRED_VARS.iter().find(known) else {
        return Some(vec![]);
    };
    // `less` keeps none then.
    if v.name == "LESSHISTFILE" && value == "-" {
        return Some(vec![]);
    }
    let values: Vec<&str> = match v.names {
        Names::Files => value.split(':').collect(),
        _ => vec![value],
    };
    let mut out = vec![];
    for at in values.into_iter().filter(|s| !s.is_empty()) {
        // A replacement character stands for bytes that are not known any more.
        let odd = |c: char| c.is_control() || c == char::REPLACEMENT_CHARACTER;
        if !at.starts_with('/') || at.len() > MAX_PATH_LEN - 64 || at.chars().any(odd) {
            return None;
        }
        let parts: Vec<&str> = at.split('/').filter(|c| !matches!(*c, "" | ".")).collect();
        // Past a symlink, `..` leads somewhere else than the text says.
        if parts.contains(&"..") {
            return None;
        }
        let dir: String = parts.iter().map(|c| format!("/{c}")).collect();
        match v.names {
            Names::Dir(l) => out.extend(l.iter().map(|n| Moved {
                path: format!("{dir}/{n}"),
                file: false,
            })),
            Names::File | Names::Files => out.push(Moved {
                path: dir,
                file: true,
            }),
        }
    }
    out.retain(|m| valid_path(&m.path));
    Some(out)
}

fn is_npm(name: &str) -> bool {
    name.starts_with("NPM_CONFIG_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(name: &str, value: &str) -> Option<Vec<String>> {
        moved(name, value).map(|l| l.into_iter().map(|m| m.path).collect())
    }

    fn some(l: &[&str]) -> Option<Vec<String>> {
        Some(l.iter().map(|p| p.to_string()).collect())
    }

    #[test]
    fn a_variable_moves_exact_paths_and_never_its_own_directory() {
        for (name, value, want) in [
            (
                "CARGO_HOME",
                "/usr/local/cargo",
                &[
                    "/usr/local/cargo/credentials.toml",
                    "/usr/local/cargo/credentials",
                ][..],
            ),
            ("DOCKER_CONFIG", "//cfg/./docker/", &["/cfg/docker/config.json"]),
            ("DOCKER_CONFIG", "/", &["/config.json"]),
            ("GH_CONFIG_DIR", "/etc", &["/etc/hosts.yml", "/etc/config.yml"]),
            (
                "KUBECONFIG",
                "/a/one::/two:/:/etc:/usr/local/bin:/dev/null",
                &["/a/one", "/two"],
            ),
            (
                "XDG_CONFIG_HOME",
                "/xdg",
                &[
                    "/xdg/gh",
                    "/xdg/gcloud",
                    "/xdg/containers/auth.json",
                    "/xdg/git/credentials",
                    "/xdg/op",
                    "/xdg/composer/auth.json",
                ],
            ),
            (
                "BUNDLE_APP_CONFIG",
                "/usr/local/bundle",
                &["/usr/local/bundle/config"],
            ),
            ("XDG_DATA_HOME", "/data", &["/data/gem/credentials"]),
            ("BUNDLE_USER_HOME", "/b", &["/b/config"]),
            ("BUNDLE_USER_CONFIG", "/b/my-config", &["/b/my-config"]),
            ("COMPOSER_HOME", "/tmp", &["/tmp/auth.json"]),
            (
                "CLAUDE_CONFIG_DIR",
                "/srv/claude",
                &[
                    "/srv/claude/.credentials.json",
                    "/srv/claude/.claude.json",
                    "/srv/claude/settings.json",
                    "/srv/claude/settings.local.json",
                    "/srv/claude/history.jsonl",
                    "/srv/claude/projects",
                    "/srv/claude/backups",
                ],
            ),
            ("npm_config_userconfig", "/n/rc", &["/n/rc"]),
            ("NPM_CONFIG_USERCONFIG", "/n/rc", &["/n/rc"]),
            // Off, unset, or nothing of ours.
            ("HISTFILE", "/dev/null", &[]),
            ("LESSHISTFILE", "-", &[]),
            ("CARGO_HOME", "", &[]),
            ("cargo_home", "/x", &[]),
            ("PATH", "bin:/usr/bin", &[]),
            ("RUSTUP_HOME", "rel", &[]),
        ] {
            assert_eq!(paths(name, value), some(want), "{name}={value}");
        }
        for v in CRED_VARS {
            for at in ["/", "/etc", "/usr", "/usr/local", "/usr/local/cargo", "/var/lib"] {
                let l = moved(v.name, at).unwrap();
                assert!(l.iter().all(|m| valid_path(&m.path)), "{} {at}", v.name);
                assert!(
                    !matches!(v.names, Names::Dir(_)) || l.iter().all(|m| m.path != at && !m.file),
                    "{} {at}",
                    v.name
                );
            }
        }
    }

    /// A base's record says which table it was made with. This one changed: give it a new [`CRED_TABLE_VERSION`], then put
    /// the new sum here.
    #[test]
    fn a_changed_table_has_a_new_version() {
        let text: String = CRED_VARS
            .iter()
            .map(|v| format!("{}={:?}\n", v.name, v.names))
            .collect();
        // FNV-1a.
        let sum = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        assert_eq!(
            (CRED_TABLE_VERSION, format!("{sum:016x}")),
            (1, "b5ffd6b8650579ff".to_string())
        );
    }

    #[test]
    fn system_places_are_told_from_sign_ins() {
        for p in [
            "/",
            "/dev",
            "/dev/null",
            "/proc/self/x",
            "/usr/bin",
            "/var/lib",
            "/etc",
        ] {
            assert!(system_path(p) && !valid_path(p), "{p}");
        }
        for p in ["/etc/x", "/usr/local/cargo/credentials", "/devel/null"] {
            assert!(!system_path(p) && valid_path(p), "{p}");
        }
    }

    #[test]
    fn a_place_that_cannot_be_said_is_none() {
        for v in [
            "rel",
            "./x",
            "~/.cargo",
            "$HOME/.cargo",
            "/a/../b",
            "/a\nb",
            "/a\u{fffd}",
        ] {
            for name in ["CARGO_HOME", "XDG_CONFIG_HOME", "KUBECONFIG", "NETRC"] {
                assert_eq!(paths(name, v), None, "{name}={v:?}");
            }
        }
        assert_eq!(paths("KUBECONFIG", "/ok:rel"), None);
        assert_eq!(paths("CARGO_HOME", &format!("/{}", "a".repeat(5000))), None);
    }

    #[test]
    fn only_plain_paths_outside_the_system_are_valid() {
        for good in [
            "/usr/local/cargo/credentials.toml",
            "/config.json",
            "/etc/gh",
            "/var/lib/x",
            "/srv/a b/c",
            "/workspace/kube",
        ] {
            assert!(valid_path(good), "{good}");
        }
        for bad in [
            "",
            "/",
            "//",
            "x",
            "/a/",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "/a\nb",
            "/usr",
            "/etc",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/var",
            "/root",
            "/home",
            "/workspace",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/var/lib",
            "/dev/null",
            "/proc/1/x",
        ] {
            assert!(!valid_path(bad), "{bad:?}");
        }
        assert!(!valid_path(&format!("/{}", "a".repeat(MAX_PATH_LEN))));
        assert!(valid_paths(&[]));
        assert!(!valid_paths(&["/ok".into(), "/usr".into()]));
        let many = |n: usize| (0..n).map(|i| format!("/k/{i}")).collect::<Vec<_>>();
        assert!(valid_paths(&many(MAX_PATHS)) && !valid_paths(&many(MAX_PATHS + 1)));
        let long: Vec<String> = (0..9).map(|i| format!("/{i}{}", "a".repeat(4000))).collect();
        assert!(!valid_paths(&long));
    }
}
