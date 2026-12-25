//! The command line: `hsbx [GLOBALS] <command> [OPTIONS] [ARGS] [-- CMD...]`. Global flags (`--url`, `--token`,
//! `--token-file`, `--profile`, `--json`) may stand anywhere before a command's own argv; a command's option of the
//! same name wins (`init --profile` is the autosize profile). `exec`, `run` and `shell` stop reading options at the
//! command's first word (or `--`), so the guest command's own flags pass through untouched.

use crate::config::Globals;
use crate::fail::Fail;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// A boolean flag.
    Flag,
    /// An option with one value (the last one given wins).
    Value,
    /// An option that may repeat (`--label K=V`...).
    Multi,
}

/// Whether a command takes a guest command, and after how many positionals it starts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cmd {
    None,
    Required(usize),
    Optional(usize),
    /// Only when the first positional is this word; without it, `None`.
    After(&'static str, usize),
}

impl Cmd {
    /// What holds with these positionals so far.
    fn given(self, pos: &[String]) -> Cmd {
        match self {
            Cmd::After(word, n) if pos.first().is_some_and(|p| p == word) => Cmd::Required(n),
            Cmd::After(..) => Cmd::None,
            c => c,
        }
    }
}

#[derive(Debug)]
pub struct Spec {
    pub name: &'static str,
    /// `(name, short alias, kind)`.
    pub opts: &'static [(&'static str, Option<&'static str>, Kind)],
    pub pos: (usize, usize),
    pub cmd: Cmd,
    pub usage: &'static str,
}

const SIZE: [(&str, Option<&str>, Kind); 4] = [
    ("--base", None, Kind::Value),
    ("--vcpu", None, Kind::Value),
    ("--mem", None, Kind::Value),
    ("--disk", None, Kind::Value),
];

pub const SPECS: &[Spec] = &[
    Spec {
        name: "status",
        opts: &[],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx status",
    },
    Spec {
        name: "doctor",
        opts: &[("--smoke", None, Kind::Flag), ("--base", None, Kind::Value)],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx doctor [--smoke [--base NAME]]",
    },
    Spec {
        name: "up",
        opts: &[
            SIZE[0],
            SIZE[1],
            SIZE[2],
            SIZE[3],
            ("--ephemeral", None, Kind::Flag),
            ("--label", None, Kind::Multi),
        ],
        pos: (0, 1),
        cmd: Cmd::None,
        usage: "hsbx up [NAME] [--base B] [--vcpu N] [--mem MIB] [--disk GIB] [--ephemeral] [--label K=V]...",
    },
    Spec {
        name: "create",
        opts: &[
            ("--name", None, Kind::Value),
            SIZE[0],
            ("--from", None, Kind::Value),
            SIZE[1],
            SIZE[2],
            SIZE[3],
            ("--persistent", None, Kind::Flag),
            ("--isolated", None, Kind::Flag),
            ("--ttl", None, Kind::Value),
            ("--inbound", None, Kind::Value),
            ("--label", None, Kind::Multi),
            ("--wait", None, Kind::Flag),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx create [--name N] [--base B] [--from WARM] [--vcpu N] [--mem MIB] [--disk GIB] [--persistent] \
                [--isolated] [--ttl S] [--inbound MODE] [--label K=V]... [--wait]",
    },
    Spec {
        name: "run",
        opts: &[
            SIZE[0],
            SIZE[1],
            SIZE[2],
            SIZE[3],
            ("--keep", None, Kind::Flag),
            ("--timeout", None, Kind::Value),
        ],
        pos: (0, 0),
        cmd: Cmd::Required(0),
        usage: "hsbx run [--base B] [--vcpu N] [--mem MIB] [--disk GIB] [--keep] [--timeout S] [--] <CMD...>",
    },
    Spec {
        name: "ls",
        opts: &[
            ("--state", None, Kind::Value),
            ("--persistent", None, Kind::Flag),
            ("--ephemeral", None, Kind::Flag),
            ("--base", None, Kind::Value),
            ("--label", None, Kind::Multi),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx ls [--state S] [--persistent] [--ephemeral] [--base B] [--label K=V]",
    },
    Spec {
        name: "exec",
        opts: &[
            ("--cwd", None, Kind::Value),
            ("--env", None, Kind::Multi),
            ("--timeout", None, Kind::Value),
            ("--sse", None, Kind::Flag),
            ("--stdin", Some("-i"), Kind::Flag),
        ],
        pos: (1, 1),
        cmd: Cmd::Required(1),
        usage: "hsbx exec <ID|NAME> [--cwd DIR] [--env K=V]... [--timeout S] [--sse] [-i|--stdin] [--] <CMD...>",
    },
    Spec {
        name: "shell",
        opts: &[("--cwd", None, Kind::Value), ("--env", None, Kind::Multi)],
        pos: (1, 1),
        cmd: Cmd::Optional(1),
        usage: "hsbx shell <ID|NAME> [--cwd DIR] [--env K=V]... [-- <CMD...>]",
    },
    Spec {
        name: "stop",
        opts: &[],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx stop <ID|NAME>",
    },
    Spec {
        name: "kill",
        opts: &[],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx kill <ID|NAME>",
    },
    Spec {
        name: "resume",
        opts: &[("--wait", None, Kind::Flag)],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx resume <ID|NAME> [--wait]",
    },
    Spec {
        name: "destroy",
        opts: &[("--force", None, Kind::Flag)],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx destroy <ID|NAME> [--force]",
    },
    Spec {
        name: "bulk-kill",
        opts: &[
            ("--label", None, Kind::Multi),
            ("--state", None, Kind::Multi),
            ("--dry-run", None, Kind::Flag),
            ("--force", None, Kind::Flag),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx bulk-kill --label K=V [--label K=V]... [--state S]... [--dry-run] [--force]",
    },
    Spec {
        name: "persist",
        opts: &[],
        pos: (1, 2),
        cmd: Cmd::None,
        usage: "hsbx persist <ID|NAME> [on|off]",
    },
    Spec {
        name: "rebase",
        opts: &[("--to", None, Kind::Value), ("--in-place", None, Kind::Flag)],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx rebase <ID|NAME> --to <BASE> [--in-place]",
    },
    Spec {
        name: "export",
        opts: &[("--output", Some("-o"), Kind::Value), ("--path", None, Kind::Value)],
        pos: (1, 1),
        cmd: Cmd::None,
        usage: "hsbx export <ID|NAME> [-o FILE|-] [--path P]",
    },
    Spec {
        name: "cp",
        opts: &[],
        pos: (2, 2),
        cmd: Cmd::None,
        usage: "hsbx cp <ID|NAME>:<REMOTE_PATH> <LOCAL_DIR> (lands in LOCAL_DIR/<name> for a named REMOTE_PATH, the \
                entries themselves for the whole workspace) | hsbx cp <LOCAL_SRC> <ID|NAME>:<REMOTE_DIR>",
    },
    Spec {
        name: "fs",
        opts: &[
            ("--follow", None, Kind::Flag),
            ("--recursive", Some("-r"), Kind::Flag),
            ("--max-depth", None, Kind::Value),
            ("--limit", None, Kind::Value),
            ("--cursor", None, Kind::Value),
            ("--offset", None, Kind::Value),
            ("--output", Some("-o"), Kind::Value),
            ("--input", Some("-i"), Kind::Value),
            ("--mode", None, Kind::Value),
            ("--parents", Some("-p"), Kind::Flag),
            ("--append", None, Kind::Flag),
            ("--exclusive", None, Kind::Flag),
            ("--overwrite", None, Kind::Flag),
            ("--force", Some("-f"), Kind::Flag),
        ],
        pos: (2, 4),
        cmd: Cmd::None,
        usage: "hsbx fs stat <ID|NAME> <PATH> [--follow] \
                | fs ls <ID|NAME> [PATH] [--recursive] [--max-depth N] [--limit N] [--cursor C] \
                | fs read <ID|NAME> <PATH> [--offset N] [--limit N] [-o FILE|-] \
                | fs write <ID|NAME> <PATH> [-i FILE|-] [--mode OCTAL] [--parents] [--append] [--exclusive] \
                | fs mkdir <ID|NAME> <PATH> [--parents] [--mode OCTAL] \
                | fs mv <ID|NAME> <FROM> <TO> [--overwrite] \
                | fs rm <ID|NAME> <PATH> [--recursive] [--force] \
                | fs watch <ID|NAME> [PATH] [--recursive] [--max-depth N]",
    },
    Spec {
        name: "proc",
        opts: &[
            ("--cwd", None, Kind::Value),
            ("--env", None, Kind::Multi),
            ("--buffer", None, Kind::Value),
            ("--retain", None, Kind::Value),
            ("--no-stdin", None, Kind::Flag),
            ("--running", None, Kind::Flag),
            ("--cursor", None, Kind::Value),
            ("--no-follow", None, Kind::Flag),
            ("--eof", None, Kind::Flag),
            ("--input", Some("-i"), Kind::Value),
            ("--force", Some("-f"), Kind::Flag),
        ],
        pos: (2, 4),
        cmd: Cmd::After("start", 2),
        usage: "hsbx proc start <ID|NAME> [--cwd DIR] [--env K=V]... [--buffer BYTES] [--retain S] [--no-stdin] [--] \
                <CMD...> \
                | proc ls <ID|NAME> [--running] \
                | proc status <ID|NAME> <PROC_ID> \
                | proc attach <ID|NAME> <PROC_ID> [--cursor N] [--no-follow] \
                | proc stdin <ID|NAME> <PROC_ID> [--eof] [-i FILE|-] \
                | proc signal <ID|NAME> <PROC_ID> <SIGNAL> \
                | proc rm <ID|NAME> <PROC_ID> [--force]",
    },
    Spec {
        name: "bases",
        opts: &[
            ("--from-image", None, Kind::Value),
            ("--replace", None, Kind::Flag),
            ("--builder-base", None, Kind::Value),
            ("--platform", None, Kind::Value),
            SIZE[1],
            SIZE[2],
            SIZE[3],
            ("--timeout", None, Kind::Value),
            ("--registry-user", None, Kind::Value),
            ("--registry-pass-stdin", None, Kind::Flag),
            ("--registry-token-stdin", None, Kind::Flag),
        ],
        pos: (0, 2),
        cmd: Cmd::None,
        usage: "hsbx bases [list | gc | build [NAME] --from-image <OCI_REF> [--replace] [--builder-base B] \
                [--platform P] [--vcpu N] [--mem MIB] [--disk GIB] [--timeout S] [--registry-user U] \
                [--registry-pass-stdin] [--registry-token-stdin]]",
    },
    Spec {
        name: "warm",
        opts: &[("--replace", None, Kind::Flag), ("--allow-slow-freeze", None, Kind::Flag)],
        pos: (0, 3),
        cmd: Cmd::None,
        usage: "hsbx warm [list | save <ID|NAME> <WARM_NAME> [--replace] [--allow-slow-freeze] | delete <WARM_NAME>]",
    },
    Spec {
        name: "bench",
        opts: &[
            ("--suite", None, Kind::Value),
            SIZE[0],
            SIZE[1],
            SIZE[2],
            SIZE[3],
            ("--iterations", None, Kind::Value),
            ("--concurrency", None, Kind::Value),
            ("--density-count", None, Kind::Value),
            ("--active-cmd", None, Kind::Value),
            ("--out", None, Kind::Value),
            ("--keep-on-error", None, Kind::Flag),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx bench [--suite lifecycle|burst|density|all] [--base NAME] [--vcpu N] [--mem MIB] [--disk GIB] \
                [--iterations N] [--concurrency N] [--density-count N] [--active-cmd CMD] [--out PATH] \
                [--keep-on-error] [--json]",
    },
    Spec {
        name: "token",
        opts: &[
            ("--name", None, Kind::Value),
            ("--scope", None, Kind::Multi),
            ("--sandbox", None, Kind::Value),
            ("--label", None, Kind::Multi),
            ("--ttl", None, Kind::Value),
            ("--never-expires", None, Kind::Flag),
            ("--all", None, Kind::Flag),
        ],
        pos: (0, 2),
        cmd: Cmd::None,
        usage: "hsbx token [ls [--all] | create --name NAME --scope SCOPE[,SCOPE]... [--sandbox ID|NAME] \
                [--label K=V]... [--ttl SECONDS|30m|24h|7d] [--never-expires] | revoke <TOKEN_ID>]",
    },
    Spec {
        name: "mcp",
        opts: &[
            ("--read-only", None, Kind::Flag),
            ("--allow-tools", None, Kind::Multi),
            ("--deny-tools", None, Kind::Multi),
            ("--sandbox", None, Kind::Value),
            ("--max-output-bytes", None, Kind::Value),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx mcp [--read-only] [--allow-tools A,B]... [--deny-tools A,B]... [--sandbox ID|NAME] \
                [--max-output-bytes N]",
    },
    Spec {
        name: "init",
        opts: &[
            ("--profile", None, Kind::Value),
            ("--pool", None, Kind::Value),
            ("--egress", None, Kind::Value),
            ("--bind", None, Kind::Value),
            ("--output-dir", None, Kind::Value),
            ("--yes", None, Kind::Flag),
            ("--dry-run", None, Kind::Flag),
        ],
        pos: (0, 0),
        cmd: Cmd::None,
        usage: "hsbx init [--profile balanced|thread-tier|workstation] [--pool DIR] [--egress MODE] [--bind ADDR] \
                [--output-dir DIR] [--yes] [--dry-run]",
    },
];

pub const GLOBAL_USAGE: &str =
    "global: [--url URL] [--token TOKEN] [--token-file PATH] [--profile NAME] [--json]";

/// The usage table: every command's synopsis and the global flags.
pub fn usage() -> String {
    let mut s = String::from("usage: hsbx <command> ...\n");
    for spec in SPECS {
        s.push_str("  ");
        s.push_str(spec.usage);
        s.push('\n');
    }
    s.push_str("  ");
    s.push_str(GLOBAL_USAGE);
    s.push('\n');
    s
}

/// One parsed invocation.
#[derive(Debug, Default)]
pub struct Opts {
    pub flags: BTreeMap<&'static str, Vec<String>>,
    pub pos: Vec<String>,
    pub cmd: Vec<String>,
}

impl Opts {
    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.flags.get(name).and_then(|v| v.last()).map(String::as_str)
    }

    pub fn values(&self, name: &str) -> &[String] {
        self.flags.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    /// A numeric option.
    pub fn number<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, Fail> {
        self.value(name)
            .map(|v| {
                v.parse::<T>()
                    .map_err(|_| Fail::usage("bad_value", format!("{name} {v}: not a number")))
            })
            .transpose()
    }
}

#[derive(Debug)]
pub enum Parsed {
    Help(Option<&'static str>),
    Version,
    Run {
        globals: Globals,
        spec: &'static Spec,
        opts: Opts,
    },
}

/// A global flag at `args[*i]` (with its value, inline or next), consumed into `g`. `Ok(false)`: not a global.
fn global(args: &[String], i: &mut usize, g: &mut Globals) -> Result<bool, Fail> {
    let a = &args[*i];
    let (name, inline) = match a.split_once('=') {
        Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
        _ => (a.as_str(), None),
    };
    let slot = match name {
        "--json" => {
            if inline.is_some() {
                return Err(Fail::usage("bad_option", "--json takes no value"));
            }
            g.json = true;
            *i += 1;
            return Ok(true);
        }
        "--url" => &mut g.url,
        "--token" => &mut g.token,
        "--token-file" => &mut g.token_file,
        "--profile" => &mut g.profile,
        _ => return Ok(false),
    };
    let v = match inline {
        Some(v) => v,
        None => {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| Fail::usage("missing_value", format!("{name} needs a value")))?
        }
    };
    *slot = Some(v);
    *i += 1;
    Ok(true)
}

/// Whether `--json` was asked for anywhere before a `--` (so even a usage error can be reported as JSON).
pub fn wants_json(args: &[String]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| a == "--json")
}

pub fn parse(args: &[String]) -> Result<Parsed, Fail> {
    let mut g = Globals::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                let topic = args.get(i + 1).and_then(|t| SPECS.iter().find(|s| s.name == t));
                return Ok(Parsed::Help(topic.map(|s| s.name)));
            }
            "-V" | "--version" | "version" => return Ok(Parsed::Version),
            a if a.starts_with('-') => {
                if !global(args, &mut i, &mut g)? {
                    return Err(Fail::usage("unknown_option", format!("{a}; see hsbx --help")));
                }
            }
            _ => break,
        }
    }
    let Some(name) = args.get(i) else {
        return Err(Fail::usage("no_command", "name a command; see hsbx --help"));
    };
    let spec = SPECS
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| Fail::usage("unknown_command", format!("{name}; see hsbx --help")))?;
    i += 1;
    let mut o = Opts::default();
    let mut dashes = false;
    while i < args.len() {
        let a = &args[i];
        if !o.cmd.is_empty() {
            o.cmd.push(a.clone());
            i += 1;
            continue;
        }
        if dashes {
            match spec.cmd.given(&o.pos) {
                Cmd::Required(_) | Cmd::Optional(_) => o.cmd.push(a.clone()),
                _ => o.pos.push(a.clone()),
            }
            i += 1;
            continue;
        }
        if a == "--" {
            dashes = true;
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let (n, inline) = match a.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
                _ => (a.as_str(), None),
            };
            if let Some(&(long, _, kind)) = spec.opts.iter().find(|(l, s, _)| *l == n || *s == Some(n)) {
                match kind {
                    Kind::Flag => {
                        if inline.is_some() {
                            return Err(Fail::usage("bad_option", format!("{long} takes no value")));
                        }
                        o.flags.entry(long).or_default();
                        i += 1;
                    }
                    Kind::Value | Kind::Multi => {
                        let v = match inline {
                            Some(v) => v,
                            None => {
                                i += 1;
                                args.get(i).cloned().ok_or_else(|| {
                                    Fail::usage("missing_value", format!("{long} needs a value"))
                                })?
                            }
                        };
                        let slot = o.flags.entry(long).or_default();
                        if kind == Kind::Value {
                            slot.clear();
                        }
                        slot.push(v);
                        i += 1;
                    }
                }
                continue;
            }
            if n == "-h" || n == "--help" {
                return Ok(Parsed::Help(Some(spec.name)));
            }
            if global(args, &mut i, &mut g)? {
                continue;
            }
            return Err(Fail::usage(
                "unknown_option",
                format!("{n} for {}; usage: {}", spec.name, spec.usage),
            ));
        }
        match spec.cmd.given(&o.pos) {
            Cmd::Required(after) | Cmd::Optional(after) if o.pos.len() == after => o.cmd.push(a.clone()),
            _ => o.pos.push(a.clone()),
        }
        i += 1;
    }
    let (lo, hi) = spec.pos;
    if o.pos.len() < lo || o.pos.len() > hi {
        return Err(Fail::usage("bad_args", format!("usage: {}", spec.usage)));
    }
    if matches!(spec.cmd.given(&o.pos), Cmd::Required(_)) && o.cmd.is_empty() {
        return Err(Fail::usage("no_command", format!("usage: {}", spec.usage)));
    }
    Ok(Parsed::Run {
        globals: g,
        spec,
        opts: o,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Parsed, Fail> {
        let v: Vec<String> = s.split_whitespace().map(str::to_owned).collect();
        parse(&v)
    }

    fn run(s: &str) -> (Globals, &'static str, Opts) {
        match p(s).unwrap() {
            Parsed::Run { globals, spec, opts } => (globals, spec.name, opts),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn globals_anywhere_and_command_words_untouched() {
        let (g, name, o) = run("--json exec box --env A=1 --url http://h:1 ls -la --json");
        assert_eq!(name, "exec");
        assert!(g.json);
        assert_eq!(g.url.as_deref(), Some("http://h:1"));
        assert_eq!(o.pos, vec!["box"]);
        assert_eq!(o.values("--env"), ["A=1"]);
        // The guest command's own flags stay its own, `--json` included.
        assert_eq!(o.cmd, vec!["ls", "-la", "--json"]);
        let (_, _, o) = run("exec box -- --weird");
        assert_eq!(o.cmd, vec!["--weird"]);
        let (_, _, o) = run("run --keep echo hi");
        assert_eq!(
            (o.flag("--keep"), o.cmd.clone()),
            (true, vec!["echo".to_string(), "hi".to_string()])
        );
        let (_, _, o) = run("shell box");
        assert!(o.cmd.is_empty());
        let (_, _, o) = run("shell box -- top -b");
        assert_eq!(o.cmd, vec!["top", "-b"]);
    }

    #[test]
    fn init_profile_is_its_own() {
        let (g, _, o) = run("--profile lab init --profile workstation --dry-run");
        assert_eq!(g.profile.as_deref(), Some("lab"));
        assert_eq!(o.value("--profile"), Some("workstation"));
        let (g, _, o) = run("ls --profile lab --label a=b --label c=d --state=running");
        assert_eq!(g.profile.as_deref(), Some("lab"));
        assert_eq!(o.values("--label"), ["a=b", "c=d"]);
        assert_eq!(o.value("--state"), Some("running"));
        let (_, _, o) = run("export box -o out.tar.zst");
        assert_eq!(o.value("--output"), Some("out.tar.zst"));
    }

    /// `proc start` ends its own options at the command; the other `proc` actions take no command at all.
    #[test]
    fn only_proc_start_takes_a_command() {
        let (g, _, o) = run("proc start box --env A=1 make --json -j4");
        assert_eq!((g.json, o.pos.len()), (false, 2));
        assert_eq!(o.cmd, ["make", "--json", "-j4"]);
        let (_, _, o) = run("proc start box -- --weird");
        assert_eq!(o.cmd, ["--weird"]);
        let (g, _, o) = run("proc signal box proc_1 TERM --json");
        assert_eq!((g.json, o.cmd.len()), (true, 0));
        assert_eq!(o.pos, ["signal", "box", "proc_1", "TERM"]);
        let (_, _, o) = run("fs rm box -- -file");
        assert_eq!(o.pos, ["rm", "box", "-file"]);
        assert_eq!(p("proc start box").unwrap_err().code, "no_command");
        assert_eq!(p("proc ls").unwrap_err().code, "bad_args");
    }

    #[test]
    fn doctor_smoke_flags() {
        let (_, name, o) = run("doctor");
        assert_eq!(
            (name, o.flag("--smoke"), o.value("--base")),
            ("doctor", false, None)
        );
        let (_, _, o) = run("doctor --smoke --base dev");
        assert_eq!((o.flag("--smoke"), o.value("--base")), (true, Some("dev")));
        assert!(p("doctor extra").is_err());
    }

    #[test]
    fn usage_errors() {
        for (s, code) in [
            ("", "no_command"),
            ("frob", "unknown_command"),
            ("ls --nope", "unknown_option"),
            ("stop", "bad_args"),
            ("stop a b", "bad_args"),
            ("exec box", "no_command"),
            ("run", "no_command"),
            ("ls --state", "missing_value"),
            ("destroy x --force=yes", "bad_option"),
            ("bases build a b", "bad_args"),
            ("bases build --registry-pass x", "unknown_option"),
        ] {
            match p(s) {
                Err(f) => assert_eq!((f.code.as_str(), f.exit), (code, 2), "{s}"),
                Ok(other) => panic!("{s}: {other:?}"),
            }
        }
        assert!(matches!(p("--help").unwrap(), Parsed::Help(None)));
        assert!(matches!(p("ls -h").unwrap(), Parsed::Help(Some("ls"))));
        assert!(matches!(p("help cp").unwrap(), Parsed::Help(Some("cp"))));
        assert!(wants_json(&["ls".into(), "--json".into()]));
        assert!(!wants_json(&[
            "exec".into(),
            "b".into(),
            "--".into(),
            "--json".into()
        ]));
    }
}
