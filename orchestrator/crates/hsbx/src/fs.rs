//! `hsbx fs`: single files and directories of a running sandbox's workspace (`/v1/sandboxes/{id}/files...`).

use crate::args::Opts;
use crate::cli::{bad_args, check_args, sb, text, Ctx, CALL_WAIT, LONG_WAIT};
use crate::fail::Fail;
use crate::http::{one_line, segment};
use crate::out::{self, Done};
use crate::sse;
use base64::Engine;
use serde_json::{json, Value};
use std::io::{Read, Write};

/// The most the daemon takes in one write.
const MAX_WRITE: u64 = 16 * 1024 * 1024;

pub(crate) fn run(c: &Ctx, o: &Opts) -> Result<Done, Fail> {
    let action = o.pos[0].as_str();
    let (n, takes): (_, &[&str]) = match action {
        "stat" => (2..=2, &["--follow"]),
        "ls" => (1..=2, &["--recursive", "--max-depth", "--limit", "--cursor"]),
        "read" => (2..=2, &["--offset", "--limit", "--output"]),
        "write" => (
            2..=2,
            &["--input", "--mode", "--parents", "--append", "--exclusive"],
        ),
        "mkdir" => (2..=2, &["--parents", "--mode"]),
        "mv" => (3..=3, &["--overwrite"]),
        "rm" => (2..=2, &["--recursive", "--force"]),
        "watch" => (1..=2, &["--recursive", "--max-depth"]),
        _ => return Err(bad_args("fs")),
    };
    check_args("fs", o, n, takes)?;
    let files = format!("{}/files", sb(&o.pos[1]));
    let path = o.pos.get(2).map_or(".", String::as_str);
    match action {
        "stat" => {
            let q = Query::new(path).flag("follow_symlinks", o.flag("--follow"));
            entry(c.call("GET", &format!("{files}/stat{q}"), None)?)
        }
        "ls" => {
            let q = tree(path, o)?
                .value("limit", o.number::<u32>("--limit")?)
                .value("cursor", o.value("--cursor").map(segment));
            list(c.call("GET", &format!("{files}/list{q}"), None)?)
        }
        "read" => read(c, o, &files, path),
        "write" => write(c, o, &files, path),
        "mkdir" => {
            let mut b = json!({"path": path, "parents": o.flag("--parents")});
            if let Some(m) = o.value("--mode") {
                b["mode"] = json!(m);
            }
            entry(c.call("POST", &format!("{files}/mkdir"), Some(&b))?)
        }
        "mv" => {
            let b = json!({"from": path, "to": o.pos[3], "overwrite": o.flag("--overwrite")});
            entry(c.call("POST", &format!("{files}/move"), Some(&b))?)
        }
        "rm" => {
            let q = Query::new(path)
                .flag("recursive", o.flag("--recursive"))
                .flag("force", o.flag("--force"));
            let (_, v) = c.api.call("DELETE", &format!("{files}{q}"), None, LONG_WAIT)?;
            let rows = [("path", &v["path"]), ("removed", &v["removed"])];
            Ok(Done::kv(
                rows.map(|(k, v)| (k.to_string(), out::scalar(v))).to_vec(),
                v,
            ))
        }
        _ => watch(c, &format!("{files}/watch{}", tree(path, o)?)),
    }
}

/// A query string that starts with `path`.
struct Query(String);

impl Query {
    fn new(path: &str) -> Query {
        Query(format!("?path={}", segment(path)))
    }

    fn flag(self, k: &str, on: bool) -> Query {
        self.value(k, on.then_some(true))
    }

    fn value(mut self, k: &str, v: Option<impl std::fmt::Display>) -> Query {
        if let Some(v) = v {
            self.0.push_str(&format!("&{k}={v}"));
        }
        self
    }
}

impl std::fmt::Display for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn tree(path: &str, o: &Opts) -> Result<Query, Fail> {
    Ok(Query::new(path)
        .flag("recursive", o.flag("--recursive"))
        .value("max_depth", o.number::<u32>("--max-depth")?))
}

fn mode(v: &Value) -> String {
    v["mode"].as_u64().map_or("-".into(), |m| format!("{m:04o}"))
}

/// UTC, to the second.
fn mtime(v: &Value) -> String {
    let Some(ms) = v["mtime_ms"].as_i64() else {
        return "-".into();
    };
    let (days, s) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000) / 1000);
    // Days since the epoch as a civil date (the proleptic Gregorian calendar, in eras of 400 years from March 1st).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn entry(v: Value) -> Result<Done, Fail> {
    let mut rows = vec![
        ("path".to_string(), out::scalar(&v["path"])),
        ("kind".into(), out::scalar(&v["kind"])),
        ("size".into(), out::scalar(&v["size"])),
        ("mode".into(), mode(&v)),
        ("mtime".into(), mtime(&v)),
    ];
    if !v["link_target"].is_null() {
        rows.push(("target".into(), out::scalar(&v["link_target"])));
    }
    Ok(Done::kv(rows, v))
}

fn list(v: Value) -> Result<Done, Fail> {
    let rows: Vec<Vec<String>> = v["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let mut path = out::scalar(&e["path"]);
            if let Some(t) = e["link_target"].as_str() {
                path.push_str(&format!(" -> {}", one_line(t)));
            }
            vec![
                out::scalar(&e["kind"]),
                mode(e),
                out::scalar(&e["size"]),
                mtime(e),
                path,
            ]
        })
        .collect();
    let mut human = out::table(&["KIND", "MODE", "SIZE", "MTIME", "PATH"], &rows);
    if !v["next_cursor"].is_null() {
        human.push_str(&format!("next_cursor  {}\n", out::scalar(&v["next_cursor"])));
    }
    if v["truncated"] == true {
        human.push_str("truncated  true\n");
    }
    Ok(Done::Show {
        human,
        json: v,
        code: 0,
    })
}

fn read(c: &Ctx, o: &Opts, files: &str, path: &str) -> Result<Done, Fail> {
    let q = Query::new(path)
        .value("offset", o.number::<u64>("--offset")?)
        .value("limit", o.number::<u64>("--limit")?);
    let st = c
        .api
        .stream(
            "GET",
            &format!("{files}/content{q}"),
            None,
            "application/octet-stream",
            CALL_WAIT,
        )?
        .ok()?;
    let number = |h: &str| st.header(h).and_then(|v| v.parse::<u64>().ok());
    let mut meta = json!({
        "path": path,
        "size": number("x-file-size"),
        "offset": number("x-file-offset"),
        "truncated": st.header("x-file-truncated") == Some("true"),
    });
    // At most 16 MiB: whole before any of it is used, so a broken answer leaves neither half a file nor half an output.
    let mut bytes = Vec::new();
    st.body
        .take(MAX_WRITE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Fail::general("read_failed", format!("the answer broke off: {e}")))?;
    meta["bytes"] = json!(bytes.len());
    match o.value("--output").filter(|f| *f != "-") {
        Some(file) => {
            std::fs::write(file, &bytes).map_err(|e| Fail::general("local_io", format!("{file}: {e}")))?;
            meta["output"] = json!(file);
            let rows = ["output", "bytes", "size", "offset", "truncated"];
            Ok(Done::kv(
                rows.map(|k| (k.to_string(), out::scalar(&meta[k]))).to_vec(),
                meta,
            ))
        }
        None if c.json => {
            meta["b64"] = json!(base64::engine::general_purpose::STANDARD.encode(&bytes));
            Ok(Done::kv(vec![], meta))
        }
        None => {
            let mut so = std::io::stdout().lock();
            so.write_all(&bytes)
                .and_then(|_| so.flush())
                .map_err(|e| Fail::general("output_failed", e.to_string()))?;
            Ok(Done::Exit(0))
        }
    }
}

/// `-i FILE`, or stdin.
pub(crate) fn input(o: &Opts) -> Result<Box<dyn Read>, Fail> {
    match o.value("--input").filter(|f| *f != "-") {
        Some(f) => std::fs::File::open(f)
            .map(|f| Box::new(f) as Box<dyn Read>)
            .map_err(|e| Fail::general("local_io", format!("{f}: {e}"))),
        None => Ok(Box::new(std::io::stdin().lock())),
    }
}

fn write(c: &Ctx, o: &Opts, files: &str, path: &str) -> Result<Done, Fail> {
    let mut bytes = Vec::new();
    input(o)?
        .take(MAX_WRITE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Fail::general("local_io", format!("reading the input: {e}")))?;
    if bytes.len() as u64 > MAX_WRITE {
        return Err(Fail::usage(
            "input_too_large",
            format!("max_bytes={MAX_WRITE}; hsbx cp takes larger files"),
        ));
    }
    let q = Query::new(path)
        .value("mode", o.value("--mode").map(segment))
        .flag("parents", o.flag("--parents"))
        .flag("append", o.flag("--append"))
        .flag("exclusive", o.flag("--exclusive"));
    let body = ("application/octet-stream", &bytes[..]);
    let uri = format!("{files}/content{q}");
    let st = c
        .api
        .stream_raw("PUT", &uri, Some(body), "application/json", CALL_WAIT)?;
    entry(st.json()?.1)
}

/// One line per change until the directory goes; overflows stand out.
fn watch(c: &Ctx, uri: &str) -> Result<Done, Fail> {
    let mut events = sse::open(&c.api, uri)?;
    let mut so = std::io::stdout().lock();
    loop {
        let v = events.next_event()?;
        let line = if c.json {
            Some(v.to_string())
        } else {
            watch_line(&v)
        };
        if let Some(l) = line {
            writeln!(so, "{l}")
                .and_then(|_| so.flush())
                .map_err(|e| Fail::general("output_failed", e.to_string()))?;
        }
        if v["type"] == "root_removed" {
            return Ok(Done::Exit(0));
        }
    }
}

fn watch_line(v: &Value) -> Option<String> {
    let path = one_line(text(v, "path"));
    match text(v, "type") {
        "ready" => None,
        "overflow" => Some(format!(
            "OVERFLOW\t{}\t{path}\tdropped={}",
            one_line(text(v, "reason")),
            out::scalar(&v["dropped"])
        )),
        _ => Some(format!("{}\t{}\t{path}", v["seq"], one_line(text(v, "kind")))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_civil_utc() {
        for (ms, want) in [
            (0i64, "1970-01-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (951_782_400_000, "2000-02-29T00:00:00Z"),
            (1_798_059_845_999, "2026-12-23T21:04:05Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(mtime(&json!({ "mtime_ms": ms })), want);
        }
    }

    #[test]
    fn a_path_cannot_break_out_of_its_line_or_query() {
        let v = json!({"type": "change", "seq": 3, "kind": "create", "path": "a\n\u{1b}[31mb"});
        assert_eq!(watch_line(&v).unwrap(), "3\tcreate\ta  [31mb");
        let v = json!({"type": "overflow", "reason": "kernel_queue_overflow", "path": "."});
        assert_eq!(
            watch_line(&v).unwrap(),
            "OVERFLOW\tkernel_queue_overflow\t.\tdropped=-"
        );
        let q = Query::new("a b&force=true").flag("x", false).value("n", Some(1));
        assert_eq!(q.to_string(), "?path=a%20b%26force%3Dtrue&n=1");
    }
}
