//! `hsbx proc`: detached processes (`/v1/sandboxes/{id}/processes...`), which go on when this client is gone.

use crate::args::Opts;
use crate::cli::{bad_args, check_args, pairs, sb, text, Ctx, LONG_WAIT};
use crate::fail::Fail;
use crate::http::{one_line, segment};
use crate::out::{self, Done};
use crate::{fs, sse, term};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::io::{Read, Write};

/// The most one stdin write takes.
const MAX_STDIN: usize = 256 * 1024;

const SIGNALS: &[(&str, i32)] = &[
    ("HUP", libc::SIGHUP),
    ("INT", libc::SIGINT),
    ("QUIT", libc::SIGQUIT),
    ("KILL", libc::SIGKILL),
    ("USR1", libc::SIGUSR1),
    ("USR2", libc::SIGUSR2),
    ("TERM", libc::SIGTERM),
    ("STOP", libc::SIGSTOP),
    ("CONT", libc::SIGCONT),
];

pub(crate) fn run(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let action = o.pos[0].as_str();
    let (n, takes): (_, &[&str]) = match action {
        "start" => (1..=1, &["--cwd", "--env", "--buffer", "--retain", "--no-stdin"]),
        "ls" => (1..=1, &["--running"]),
        "status" => (2..=2, &[]),
        "attach" => (2..=2, &["--cursor", "--no-follow"]),
        "stdin" => (2..=2, &["--eof", "--input"]),
        "signal" => (3..=3, &[]),
        "rm" => (2..=2, &["--force"]),
        _ => return Err(bad_args("proc")),
    };
    check_args("proc", o, n, takes)?;
    let procs = format!("{}/processes", sb(&o.pos[1]));
    let one = format!("{procs}/{}", segment(o.pos.get(2).map_or("", String::as_str)));
    match action {
        "start" => {
            let mut b = Map::new();
            b.insert("cmd".into(), json!(o.cmd));
            b.insert("env".into(), json!(pairs("--env", o.values("--env"))?));
            b.insert("stdin_open".into(), json!(!o.flag("--no-stdin")));
            if let Some(d) = o.value("--cwd") {
                b.insert("cwd".into(), json!(d));
            }
            for (flag, key) in [("--buffer", "buffer_bytes"), ("--retain", "retain_s")] {
                if let Some(n) = o.number::<u32>(flag)? {
                    b.insert(key.into(), json!(n));
                }
            }
            Ok(show(c.call("POST", &procs, Some(&Value::Object(b)))?))
        }
        "ls" => {
            let q = if o.flag("--running") {
                "?include_exited=false"
            } else {
                ""
            };
            Ok(list(c.call("GET", &format!("{procs}{q}"), None)?))
        }
        "status" => Ok(show(c.call("GET", &one, None)?)),
        "attach" => attach(c, o, &one),
        "stdin" => stdin(c, o, &one),
        "signal" => {
            let b = json!({"signal": signal(&o.pos[3])?});
            let v = c.call("POST", &format!("{one}/signal"), Some(&b))?;
            Ok(fields(&["proc_id", "signal", "delivered"], v))
        }
        _ => {
            let q = if o.flag("--force") { "?force=true" } else { "" };
            let (_, v) = c.api.call("DELETE", &format!("{one}{q}"), None, LONG_WAIT)?;
            Ok(fields(&["proc_id", "killed"], v))
        }
    }
}

/// `1..=64`, or a name with or without `SIG`.
fn signal(s: &str) -> Result<i32, Fail> {
    let name = s.to_ascii_uppercase();
    let name = name.strip_prefix("SIG").unwrap_or(&name);
    SIGNALS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .or_else(|| s.parse().ok().filter(|n| (1..=64).contains(n)))
        .ok_or_else(|| {
            let names: Vec<&str> = SIGNALS.iter().map(|(n, _)| *n).collect();
            Fail::usage(
                "bad_value",
                format!("{s}: expected 1..=64 or {}", names.join(" ")),
            )
        })
}

fn fields(keys: &[&str], v: Value) -> Done {
    Done::kv(
        keys.iter()
            .map(|k| (k.to_string(), out::scalar(&v[*k])))
            .collect(),
        v,
    )
}

fn command(v: &Value) -> String {
    let words = v["cmd"].as_array().into_iter().flatten();
    one_line(&words.filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
}

fn show(v: Value) -> Done {
    let mut rows: Vec<(String, String)> = [
        "id",
        "state",
        "pid",
        "exit_code",
        "signal",
        "cwd",
        "buffer_bytes",
        "buffered_bytes",
        "tail_cursor",
        "head_cursor",
        "dropped_bytes",
        "stdin_open",
    ]
    .iter()
    .map(|k| (k.to_string(), out::scalar(&v[*k])))
    .collect();
    rows.push(("cmd".into(), command(&v)));
    Done::kv(rows, v)
}

fn list(v: Value) -> Done {
    let rows: Vec<Vec<String>> = v["processes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let cell = |k: &str| out::scalar(&p[k]);
            vec![
                cell("id"),
                cell("state"),
                cell("pid"),
                cell("exit_code"),
                cell("buffered_bytes"),
                cell("dropped_bytes"),
                command(p),
            ]
        })
        .collect();
    let head = ["ID", "STATE", "PID", "EXIT", "BUFFERED", "DROPPED", "CMD"];
    Done::Show {
        human: out::table(&head, &rows),
        json: v,
        code: 0,
    }
}

/// The process's output to this one's stdout and stderr; with `--json`, the events themselves. Its exit code is passed
/// on when it was followed to its end.
fn attach(c: &Ctx, o: &Opts, one: &str) -> Result<Done, Fail> {
    let follow = !o.flag("--no-follow");
    let mut next = o.number::<u64>("--cursor")?.unwrap_or(0);
    let uri = format!("{one}/output?cursor={next}&follow={follow}");
    let mut events = sse::open(&c.api, &uri)?;
    let (mut so, mut se) = (std::io::stdout().lock(), std::io::stderr().lock());
    let failed = |e: std::io::Error| Fail::general("output_failed", e.to_string());
    loop {
        let v = events.next_event().map_err(|mut f| {
            // Where to go on from.
            f.message.push_str(&format!(" (next --cursor {next})"));
            f.extra.insert("next_cursor".into(), json!(next));
            f
        })?;
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        if c.json {
            writeln!(so, "{v}").and_then(|_| so.flush()).map_err(failed)?;
        }
        let ty = text(&v, "type");
        let gap = match ty {
            "attached" if v["truncated"] == true => Some((n("requested_cursor"), n("start_cursor"))),
            "truncated" => Some((n("from_cursor"), n("to_cursor"))),
            _ => None,
        };
        if let Some((from, to)) = gap {
            next = to;
            if !c.json {
                writeln!(
                    se,
                    "hsbx: output truncated: dropped {} bytes (cursor {from}..{to})",
                    n("dropped_bytes")
                )
                .map_err(failed)?;
            }
        }
        match ty {
            "output" => {
                if !c.json {
                    let bytes = STANDARD
                        .decode(text(&v, "b64"))
                        .map_err(|_| Fail::general("bad_response", "an output event is not base64"))?;
                    let to: &mut dyn Write = if v["stream"] == "stderr" { &mut se } else { &mut so };
                    to.write_all(&bytes).and_then(|_| to.flush()).map_err(failed)?;
                }
                next = n("next_offset");
            }
            "exit" if follow => {
                return Ok(Done::Exit(crate::ws::exit_code(
                    v["exit_code"].as_i64().unwrap_or(1),
                )))
            }
            "exit" | "end" => return Ok(Done::Exit(0)),
            _ => {}
        }
    }
}

/// All of the input, piece by piece as it comes and as the process takes it.
fn stdin(c: &Ctx, o: &Opts, one: &str) -> Result<Done, Fail> {
    let uri = format!("{one}/stdin");
    // `--eof` alone at a terminal only closes it.
    let nothing = o.flag("--eof") && o.value("--input").is_none() && term::isatty(0);
    let mut from: Box<dyn Read> = if nothing {
        Box::new(std::io::empty())
    } else {
        fs::input(o)?
    };
    let mut total = 0u64;
    let mut send = |b: Value| -> Result<Value, Fail> {
        let v = c.call("POST", &uri, Some(&b)).map_err(|mut f| {
            f.message.push_str(&format!(" (written={total})"));
            f.extra.insert("written".into(), json!(total));
            f
        })?;
        total += v["written"].as_u64().unwrap_or(0);
        Ok(v)
    };
    let mut buf = vec![0u8; MAX_STDIN];
    loop {
        // As it comes, so that a slow producer's output is passed on at once.
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::general("local_io", format!("reading the input: {e}"))),
        };
        let mut left = &buf[..n];
        while !left.is_empty() {
            // The process may take a part of it only.
            let v = send(json!({"b64": STANDARD.encode(left)}))?;
            match v["written"].as_u64() {
                Some(n) if n > 0 && n <= left.len() as u64 => left = &left[n as usize..],
                _ => return Err(Fail::general("bad_response", "a stdin write took nothing")),
            }
        }
    }
    let closed = o.flag("--eof") && send(json!({"eof": true}))?["eof"] == true;
    Ok(fields(
        &["written", "eof"],
        json!({"written": total, "eof": closed}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_by_number_and_name() {
        for (s, n) in [
            ("9", 9),
            ("64", 64),
            ("TERM", 15),
            ("sigterm", 15),
            ("SIGUSR1", 10),
            ("cont", 18),
        ] {
            assert_eq!(signal(s).unwrap(), n, "{s}");
        }
        for s in ["0", "65", "-1", "", "SIG", "WINCH", "9x"] {
            assert_eq!(signal(s).unwrap_err().code, "bad_value", "{s}");
        }
    }
}
