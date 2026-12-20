//! Output discipline (spec §2.7B). Human output is aligned key-value rows or tables of plain values (no sentences),
//! so it reads at a glance and still splits on whitespace; `--json` prints the daemon's answer (or a structured CLI
//! object) as one JSON document. Errors go to stderr as `error: <code>: <detail>` (or `{"error":{...}}` with
//! `--json`), warnings as `warning: <code>: <detail>` (or `{"warning":{...}}`).

use crate::fail::Fail;
use serde_json::{json, Value};
use std::io::Write;

/// Key-value rows, keys padded to one column.
pub fn kv(rows: &[(String, String)]) -> String {
    let w = rows.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
    let mut s = String::new();
    for (k, v) in rows {
        let v = if v.is_empty() { "-" } else { v.as_str() };
        s.push_str(&format!("{k:<w$}  {v}\n"));
    }
    s
}

/// A table: a header row and its rows, every column padded to its widest cell (the last one is not padded).
pub fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell(c).chars().count());
            }
        }
    }
    let line = |cells: Vec<&str>| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c);
            } else {
                s.push_str(&format!("{c:<w$}  ", w = widths[i]));
            }
        }
        s.trim_end().to_string() + "\n"
    };
    let mut s = line(head.to_vec());
    for r in rows {
        s.push_str(&line(r.iter().map(|c| cell(c)).collect()));
    }
    s
}

/// An empty cell shows as `-`, so columns never collapse.
fn cell(c: &str) -> &str {
    if c.is_empty() {
        "-"
    } else {
        c
    }
}

/// Bytes in binary units, one decimal, no space (`512B`, `1.5KiB`, `40.0GiB`).
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n}B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1}{}", UNITS[u])
}

/// A duration in its two largest units (`45s`, `3m12s`, `5h03m`, `2d04h`).
pub fn age(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        3600..=86_399 => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
        _ => format!("{}d{:02}h", s / 86_400, (s % 86_400) / 3600),
    }
}

/// `part/whole` with its percentage (`1.2GiB/40.0GiB 3%`).
pub fn ratio_bytes(part: u64, whole: u64) -> String {
    if whole == 0 {
        return format!("{}/{}", bytes(part), bytes(whole));
    }
    format!(
        "{}/{} {:.0}%",
        bytes(part),
        bytes(whole),
        part as f64 * 100.0 / whole as f64
    )
}

/// A JSON scalar as a cell (`-` for null or absent).
pub fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => crate::http::one_line(s),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// What a command prints on success.
pub enum Done {
    /// Human text (already formatted rows), its `--json` form, and the exit code (non-zero: `doctor` found a
    /// failing check).
    Show { human: String, json: Value, code: i32 },
    /// Nothing more to print (the command streamed its own output); the process exit code.
    Exit(i32),
}

impl Done {
    pub fn kv(rows: Vec<(String, String)>, json: Value) -> Done {
        Done::Show {
            human: kv(&rows),
            json,
            code: 0,
        }
    }
}

/// Prints a [`Done`]; the exit code.
pub fn finish(done: Done, as_json: bool) -> i32 {
    match done {
        Done::Show { human, json, code } => {
            let mut o = std::io::stdout().lock();
            let r = if as_json {
                writeln!(o, "{json}")
            } else {
                o.write_all(human.as_bytes())
            };
            let _ = r.and_then(|_| o.flush());
            code
        }
        Done::Exit(code) => code,
    }
}

pub fn error(as_json: bool, f: &Fail) {
    let mut e = std::io::stderr().lock();
    let _ = if as_json {
        writeln!(e, "{}", f.to_json())
    } else {
        writeln!(e, "error: {}: {}", f.code, crate::http::one_line(&f.message))
    };
}

pub fn warn(as_json: bool, code: &str, message: &str) {
    let mut e = std::io::stderr().lock();
    let _ = if as_json {
        writeln!(e, "{}", json!({"warning": {"code": code, "message": message}}))
    } else {
        writeln!(e, "warning: {code}: {}", crate::http::one_line(message))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_and_tables_align() {
        let s = kv(&[("id".into(), "sbx_1".into()), ("state".into(), String::new())]);
        assert_eq!(s, "id     sbx_1\nstate  -\n");
        let t = table(
            &["ID", "STATE", "AGE"],
            &[
                vec!["sbx_1".into(), "running".into(), "3s".into()],
                vec!["b".into(), String::new(), "1h00m".into()],
            ],
        );
        assert_eq!(
            t,
            "ID     STATE    AGE\nsbx_1  running  3s\nb      -        1h00m\n"
        );
    }

    #[test]
    fn units() {
        assert_eq!(bytes(512), "512B");
        assert_eq!(bytes(1536), "1.5KiB");
        assert_eq!(bytes(40 * 1024 * 1024 * 1024), "40.0GiB");
        assert_eq!(age(5), "5s");
        assert_eq!(age(192), "3m12s");
        assert_eq!(age(3 * 3600 + 5 * 60), "3h05m");
        assert_eq!(age(2 * 86_400 + 4 * 3600), "2d04h");
        assert_eq!(ratio_bytes(1024, 4096), "1.0KiB/4.0KiB 25%");
        assert_eq!(scalar(&Value::Null), "-");
    }
}
