//! The daemon's long-lived Server-Sent Events streams (`fs watch`, `proc attach`): one JSON object per event, its
//! `type` the event's name. The daemon sends a comment at least every 15 seconds, so silence means it is gone.

use crate::fail::Fail;
use crate::http::{Api, ApiError};
use serde_json::Value;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::time::Duration;

/// The largest single line read (an output event holds at most 64 KiB, in base64).
const MAX_LINE: u64 = 16 * 1024 * 1024;
/// How long the stream may be silent.
const SILENCE: Duration = Duration::from_secs(60);

pub struct Events<R: Read> {
    r: BufReader<R>,
}

/// Opens the stream `GET path`.
pub fn open(api: &Api, path: &str) -> Result<Events<Box<dyn Read + Send>>, Fail> {
    let st = api
        .stream("GET", path, None, "text/event-stream", SILENCE)?
        .ok()?;
    Ok(Events::new(st.body))
}

impl<R: Read> Events<R> {
    pub fn new(r: R) -> Self {
        Events {
            r: BufReader::with_capacity(64 * 1024, r),
        }
    }

    /// The next event; an `error` event is a failure with its code, and so is a stream that just ends: every stream
    /// says how it ends.
    pub fn next_event(&mut self) -> Result<Value, Fail> {
        let lost = |m: String| Fail::general("stream_lost", m);
        let mut data = String::new();
        loop {
            let mut line = String::new();
            let n = self
                .r
                .by_ref()
                .take(MAX_LINE)
                .read_line(&mut line)
                .map_err(|e| match e.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                        ApiError::Timeout("the stream went silent".into()).into()
                    }
                    _ => lost(format!("the stream broke: {e}")),
                })?;
            if n == 0 {
                return Err(lost("the stream ended without saying why".into()));
            }
            let line = line.trim_end_matches(['\n', '\r']);
            if let Some(d) = line.strip_prefix("data:") {
                data.push_str(d.strip_prefix(' ').unwrap_or(d));
                continue;
            }
            if !line.is_empty() || data.is_empty() {
                continue; // `event:` repeats the JSON's `type`; the rest are comments.
            }
            let v: Value = serde_json::from_str(&data)
                .map_err(|e| Fail::general("bad_response", format!("an event is not JSON: {e}")))?;
            if v["type"] == "error" {
                let text = |k: &str, or: &str| v[k].as_str().unwrap_or(or).to_string();
                return Err(Fail::general(
                    text("code", "stream_failed"),
                    text("message", "the stream failed"),
                ));
            }
            return Ok(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_comments_errors_and_a_missing_end() {
        let s = ": keepalive\n\nevent: a\ndata: {\"type\":\"a\"}\n\n: x\n\nevent: b\r\ndata:{\"type\":\"b\",\"n\":1}\r\n\r\n\
                 event: error\ndata: {\"type\":\"error\",\"code\":\"unauthorized\",\"message\":\"m\"}\n\n";
        let mut e = Events::new(s.as_bytes());
        assert_eq!(e.next_event().unwrap()["type"], "a");
        assert_eq!(e.next_event().unwrap()["n"], 1);
        let f = e.next_event().unwrap_err();
        assert_eq!((f.code.as_str(), f.message.as_str()), ("unauthorized", "m"));
        assert_eq!(e.next_event().unwrap_err().code, "stream_lost");
        // An event cut short is not an event.
        let mut e = Events::new(&b"event: a\ndata: {\"type\":\"a\"}\n"[..]);
        assert_eq!(e.next_event().unwrap_err().code, "stream_lost");
    }
}
