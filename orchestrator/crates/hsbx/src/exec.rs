//! `POST /v1/sandboxes/{id}/exec`: the command's output streamed as NDJSON (`{"type":"stdout"|"stderr","b64"}`, then
//! `{"type":"exit","code","timed_out"}`, or `{"type":"timeout"}` / `{"type":"error","code","message"}`), or as SSE
//! (`event: <type>` / `data: <json>`) with `--sse`. Output goes to the local stdout / stderr as it arrives and the
//! guest's exit code is passed on (`128 + n` for a signal). With `--json` the events are passed through as NDJSON.

use crate::fail::Fail;
use crate::http::{segment, Api, ApiError};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

/// The largest single NDJSON line or SSE data block read (one output chunk is far smaller).
const MAX_LINE: u64 = 16 * 1024 * 1024;
/// What the daemon allows when no `timeout_s` is given (its own default, 3600 s).
const DAEMON_DEFAULT_TIMEOUT_S: u64 = 3600;

#[derive(Debug, Clone, Default)]
pub struct ExecReq {
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
    pub timeout_s: Option<u64>,
    pub stdin: Option<Vec<u8>>,
}

impl ExecReq {
    pub fn body(&self) -> Value {
        let mut b = json!({ "cmd": self.cmd, "env": self.env });
        if let Some(c) = &self.cwd {
            b["cwd"] = json!(c);
        }
        if let Some(t) = self.timeout_s {
            b["timeout_s"] = json!(t);
        }
        if let Some(s) = &self.stdin {
            b["stdin_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(s));
        }
        b
    }
}

/// Where an exec's output, and its warnings, go.
pub struct Sink<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub warn: &'a mut dyn FnMut(&str, &str),
}

/// How one exec event ends the stream, if it does.
enum Step {
    More,
    Exit(i32),
}

fn handle(v: &Value, passthrough: bool, sink: &mut Sink<'_>) -> Result<Step, Fail> {
    let Sink { out, err, warn } = sink;
    let write_fail =
        |e: std::io::Error| Fail::general("output_failed", format!("writing the command's output: {e}"));
    if passthrough {
        writeln!(out, "{v}")
            .and_then(|_| out.flush())
            .map_err(write_fail)?;
    }
    let b64 = |v: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(v["b64"].as_str().unwrap_or(""))
            .map_err(|_| Fail::general("bad_response", "an exec output chunk is not base64"))
    };
    match v["type"].as_str() {
        Some("stdout") if !passthrough => {
            out.write_all(&b64(v)?)
                .and_then(|_| out.flush())
                .map_err(write_fail)?;
        }
        Some("stderr") if !passthrough => {
            err.write_all(&b64(v)?)
                .and_then(|_| err.flush())
                .map_err(write_fail)?;
        }
        Some("exit") => return Ok(Step::Exit(crate::ws::exit_code(v["code"].as_i64().unwrap_or(1)))),
        Some("timeout") if !passthrough => warn(
            "exec_timeout",
            &format!("after_s={}", v["after_s"].as_u64().unwrap_or(0)),
        ),
        Some("error") => {
            return Err(Fail::general(
                v["code"].as_str().unwrap_or("exec_failed").to_string(),
                v["message"].as_str().unwrap_or("the exec failed").to_string(),
            ))
        }
        _ => {}
    }
    Ok(Step::More)
}

/// Runs `req` in sandbox `id`; the exit code to pass on.
pub fn exec(
    api: &Api,
    id: &str,
    req: &ExecReq,
    sse: bool,
    passthrough: bool,
    sink: &mut Sink<'_>,
) -> Result<i32, Fail> {
    let accept = if sse {
        "text/event-stream"
    } else {
        "application/x-ndjson"
    };
    // Every read may wait for the whole command (it can be silent throughout), plus the daemon's kill grace.
    let wait = Duration::from_secs(
        req.timeout_s
            .unwrap_or(DAEMON_DEFAULT_TIMEOUT_S)
            .saturating_add(120),
    );
    let path = format!("/v1/sandboxes/{}/exec", segment(id));
    let st = api.stream("POST", &path, Some(&req.body()), accept, wait)?.ok()?;
    let mut r = BufReader::with_capacity(64 * 1024, st.body);
    let lost = |e: std::io::Error| -> Fail {
        match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                ApiError::Timeout("the exec stream went silent".into()).into()
            }
            _ => Fail::general("exec_lost", format!("the exec stream broke: {e}")),
        }
    };
    let mut data = String::new();
    loop {
        let mut line = String::new();
        let n = Read::by_ref(&mut r)
            .take(MAX_LINE)
            .read_line(&mut line)
            .map_err(lost)?;
        if n == 0 {
            return Err(Fail::general(
                "exec_lost",
                "the exec stream ended without an exit code",
            ));
        }
        let line = line.trim_end_matches(['\n', '\r']);
        let event = if sse {
            // `data:` lines gather until the blank line that ends the event; `event:` repeats the JSON's `type`.
            if let Some(d) = line.strip_prefix("data:") {
                data.push_str(d.strip_prefix(' ').unwrap_or(d));
                continue;
            }
            if !line.is_empty() || data.is_empty() {
                continue;
            }
            std::mem::take(&mut data)
        } else {
            if line.trim().is_empty() {
                continue;
            }
            line.to_string()
        };
        let v: Value = serde_json::from_str(&event)
            .map_err(|e| Fail::general("bad_response", format!("an exec event is not JSON: {e}")))?;
        if let Step::Exit(code) = handle(&v, passthrough, sink)? {
            return Ok(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_carry_only_what_was_given() {
        let r = ExecReq {
            cmd: vec!["ls".into()],
            ..Default::default()
        };
        assert_eq!(r.body(), json!({"cmd": ["ls"], "env": {}}));
        let r = ExecReq {
            cmd: vec!["cat".into()],
            cwd: Some("/tmp".into()),
            timeout_s: Some(5),
            stdin: Some(b"hi".to_vec()),
            ..Default::default()
        };
        let b = r.body();
        assert_eq!(
            (
                b["cwd"].as_str(),
                b["timeout_s"].as_u64(),
                b["stdin_b64"].as_str()
            ),
            (Some("/tmp"), Some(5), Some("aGk="))
        );
    }

    #[test]
    fn events_write_output_and_end_with_the_code() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut warned = Vec::new();
        let mut w = |c: &str, m: &str| warned.push(format!("{c}:{m}"));
        let mut sink = Sink {
            out: &mut out,
            err: &mut err,
            warn: &mut w,
        };
        let s = handle(&json!({"type":"stdout","b64":"aGk="}), false, &mut sink).unwrap();
        assert!(matches!(s, Step::More));
        handle(&json!({"type":"stderr","b64":"eA=="}), false, &mut sink).unwrap();
        handle(&json!({"type":"timeout","after_s":3}), false, &mut sink).unwrap();
        let s = handle(&json!({"type":"exit","code":-9}), false, &mut sink).unwrap();
        assert!(matches!(s, Step::Exit(137)));
        let e = handle(
            &json!({"type":"error","code":"agent_lost","message":"m"}),
            false,
            &mut sink,
        );
        assert_eq!(e.err().unwrap().code, "agent_lost");
        assert_eq!((out, err), (b"hi".to_vec(), b"x".to_vec()));
        assert_eq!(warned, vec!["exec_timeout:after_s=3"]);
    }
}
