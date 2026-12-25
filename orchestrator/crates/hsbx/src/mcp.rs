//! `hsbx mcp`: sandboxes as tools for an agent, over the Model Context Protocol on stdin / stdout (one JSON-RPC 2.0
//! message per line; versions 2025-03-26 and 2024-11-05). No listener, no state: one request after the other, until
//! stdin ends.
//!
//! What the client may do is decided when the server starts ([`Policy`]) and checked again on every call, before the
//! daemon is asked anything: hiding a tool from `tools/list` alone would protect nothing. API tokens, base builds and
//! bulk-kill are no tools at all. Nothing but protocol messages goes to stdout, and the API token goes nowhere: every
//! text of an answer is searched for it.

use crate::args::Opts;
use crate::cli::{post_create, sb, wait_running, CALL_WAIT, LONG_WAIT, RUNNING_WAIT};
use crate::exec::{self, ExecReq, Sink};
use crate::fail::Fail;
use crate::http::{segment, Api, ApiError, Streamed};
use crate::out::Done;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};

/// The largest message read. A longer line is refused and skipped, never held in memory.
pub const MAX_MCP_LINE: usize = 4 * 1024 * 1024;
/// Newest first: what a client that asks for another version is offered.
const VERSIONS: [&str; 2] = ["2025-03-26", "2024-11-05"];
const DEFAULT_OUTPUT: usize = 65_536;
const OUTPUT_RANGE: std::ops::RangeInclusive<usize> = 1024..=1_048_576;
const DEFAULT_BASE: &str = "dev";
/// A command's limit unless the call names one: nothing else is answered meanwhile.
const EXEC_TIMEOUT_S: u64 = 300;
/// The largest single line of an output stream.
const MAX_SSE_LINE: u64 = 16 * 1024 * 1024;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const NO_METHOD: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

type Args = Map<String, Value>;

/// Why a call has no result: the call itself was wrong (a JSON-RPC error), or doing it failed (a tool result with
/// `isError`, which the model gets to see).
enum Refusal {
    Params(String),
    Failed(Fail),
}

impl From<Fail> for Refusal {
    fn from(f: Fail) -> Self {
        Refusal::Failed(f)
    }
}

impl From<ApiError> for Refusal {
    fn from(e: ApiError) -> Self {
        Refusal::Failed(e.into())
    }
}

type Answer = Result<Value, Refusal>;

struct Server<'a> {
    api: &'a Api,
    policy: &'a Policy,
}

struct Tool {
    name: &'static str,
    about: &'static str,
    /// Not `readOnlyHint`: refused with `--read-only`.
    mutates: bool,
    destroys: bool,
    scope: Scope,
    /// The arguments' JSON Schema properties (beside `sandbox`), and which of them are required.
    props: fn() -> Value,
    required: &'static [&'static str],
    run: fn(&Server, &str, &Args) -> Answer,
}

#[derive(PartialEq)]
enum Scope {
    /// One sandbox: takes `sandbox`.
    Sandbox,
    /// The host as such: also there when the server is pinned to a sandbox.
    Host,
    /// All sandboxes, or new ones: not there then.
    Fleet,
}

// ---------------------------------------------------------------------------------------------------------------
// The policy.
// ---------------------------------------------------------------------------------------------------------------

/// What this server lets its client do.
#[derive(Debug)]
pub struct Policy {
    tools: BTreeSet<&'static str>,
    sandbox: Option<String>,
    max_output: usize,
}

impl Policy {
    /// From the flags of `hsbx mcp`. Fails closed: whatever cannot be meant (an unknown tool, `--read-only` with a tool
    /// that writes, nothing left) is a usage error, before a byte of stdin is read.
    pub fn from_opts(o: &Opts) -> Result<Policy, Fail> {
        let bad = |m: String| Fail::usage("bad_policy", m);
        let read_only = o.flag("--read-only");
        let allow = tool_names(o, "--allow-tools")?;
        let deny = tool_names(o, "--deny-tools")?.unwrap_or_default();
        let sandbox = match o.value("--sandbox") {
            Some(s) if !valid_sandbox(s) => {
                return Err(bad(format!("--sandbox {s:?}: not a sandbox id or name")));
            }
            s => s.map(str::to_owned),
        };
        for t in allow.iter().flatten().filter_map(|n| find(n)) {
            if read_only && t.mutates {
                return Err(bad(format!("--allow-tools {}: not a read-only tool", t.name)));
            }
            if sandbox.is_some() && t.scope == Scope::Fleet {
                return Err(bad(format!("--allow-tools {}: not with --sandbox", t.name)));
            }
        }
        let tools: BTreeSet<&'static str> = TOOLS
            .iter()
            .filter(|t| !(read_only && t.mutates) && !(sandbox.is_some() && t.scope == Scope::Fleet))
            .map(|t| t.name)
            .filter(|n| allow.as_ref().map_or(true, |a| a.contains(n)) && !deny.contains(n))
            .collect();
        if tools.is_empty() {
            return Err(bad("no tool is left".into()));
        }
        let max_output = o.number::<usize>("--max-output-bytes")?.unwrap_or(DEFAULT_OUTPUT);
        if !OUTPUT_RANGE.contains(&max_output) {
            return Err(bad(format!(
                "--max-output-bytes {max_output}: expected {} to {}",
                OUTPUT_RANGE.start(),
                OUTPUT_RANGE.end()
            )));
        }
        Ok(Policy {
            tools,
            sandbox,
            max_output,
        })
    }
}

/// The tools a list flag names, comma-separated and repeated; `None` when it was not given. A flag without a name in it
/// is an error, not an empty list (`--allow-tools "$UNSET"` must not mean "all").
fn tool_names(o: &Opts, flag: &str) -> Result<Option<BTreeSet<&'static str>>, Fail> {
    if !o.flag(flag) {
        return Ok(None);
    }
    o.values(flag)
        .iter()
        .flat_map(|v| v.split(','))
        .map(|n| match find(n.trim()) {
            Some(t) => Ok(t.name),
            None => Err(Fail::usage("bad_policy", format!("{flag} {n:?}: no such tool"))),
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

/// The daemon's own rule for `{id}`, without the names its routes take. It also keeps `..` out of a path.
fn valid_sandbox(s: &str) -> bool {
    let b = s.as_bytes();
    let word = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=64).contains(&b.len())
        && word(&b[0])
        && b.iter().all(|c| word(c) || matches!(c, b'.' | b'_' | b'-'))
        && !matches!(s, "count" | "bulk-kill")
}

fn valid_proc(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

// ---------------------------------------------------------------------------------------------------------------
// The protocol.
// ---------------------------------------------------------------------------------------------------------------

/// Serves stdin until it ends (or nobody reads stdout any more).
pub fn serve(api: &Api, policy: &Policy) -> Result<Done, Fail> {
    let server = Server { api, policy };
    let mut input = BufReader::with_capacity(64 * 1024, io::stdin().lock());
    let mut output = io::stdout().lock();
    loop {
        let answer = match read_line(&mut input, MAX_MCP_LINE)
            .map_err(|e| Fail::general("stdin_failed", format!("reading stdin: {e}")))?
        {
            Line::End => return Ok(Done::Exit(0)),
            Line::TooLong => Some(error(
                Value::Null,
                INVALID_REQUEST,
                &format!("a message has at most {MAX_MCP_LINE} bytes"),
            )),
            Line::Whole(line) if line.iter().all(u8::is_ascii_whitespace) => None,
            Line::Whole(line) => server.message(&line),
        };
        let Some(answer) = answer else { continue };
        if writeln!(output, "{answer}").and_then(|_| output.flush()).is_err() {
            return Ok(Done::Exit(0));
        }
    }
}

#[derive(Debug, PartialEq)]
enum Line {
    Whole(Vec<u8>),
    TooLong,
    End,
}

/// The next line without its line feed (a last one may lack it). One over `max` bytes is read past, not kept.
fn read_line(r: &mut impl BufRead, max: usize) -> io::Result<Line> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = buf.iter().position(|&b| b == b'\n');
        let part = &buf[..end.unwrap_or(buf.len())];
        too_long = too_long || line.len() + part.len() > max;
        if too_long {
            line = Vec::new();
        } else {
            line.extend_from_slice(part);
        }
        let (used, eof) = (part.len() + usize::from(end.is_some()), buf.is_empty());
        r.consume(used);
        if end.is_some() || eof {
            return Ok(match (too_long, eof && line.is_empty()) {
                (true, _) => Line::TooLong,
                (_, true) => Line::End,
                _ => Line::Whole(line),
            });
        }
    }
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

impl Server<'_> {
    /// The answer to one line, if it gets one.
    fn message(&self, line: &[u8]) -> Option<Value> {
        match serde_json::from_slice(line) {
            Err(_) => Some(error(Value::Null, PARSE_ERROR, "not JSON")),
            Ok(Value::Array(batch)) if batch.is_empty() => {
                Some(error(Value::Null, INVALID_REQUEST, "an empty batch"))
            }
            Ok(Value::Array(batch)) => {
                let answers: Vec<Value> = batch.into_iter().filter_map(|m| self.one(m, true)).collect();
                (!answers.is_empty()).then_some(Value::Array(answers))
            }
            Ok(m) => self.one(m, false),
        }
    }

    fn one(&self, m: Value, batched: bool) -> Option<Value> {
        let invalid = |id: Value, what: &str| Some(error(id, INVALID_REQUEST, what));
        let Value::Object(mut m) = m else {
            return invalid(Value::Null, "a message is an object");
        };
        let id = m.remove("id");
        if !matches!(id, None | Some(Value::String(_) | Value::Number(_))) {
            return invalid(Value::Null, "an id is a string or a number");
        }
        let known = id.clone().unwrap_or(Value::Null);
        if m.get("jsonrpc") != Some(&json!("2.0")) {
            return invalid(known, "jsonrpc must be \"2.0\"");
        }
        let method = match m.get("method") {
            Some(Value::String(s)) => s.clone(),
            // An answer to a request: this server sends none.
            None if m.contains_key("result") || m.contains_key("error") => return None,
            _ => return invalid(known, "method must be a string"),
        };
        // A notification gets no answer and does nothing here, `tools/call` as one included.
        let id = id?;
        let params = match m.remove("params") {
            None => Map::new(),
            Some(Value::Object(p)) => p,
            Some(_) => return Some(error(id, INVALID_PARAMS, "params must be an object")),
        };
        let result = match method.as_str() {
            "initialize" if batched => return invalid(id, "initialize cannot be part of a batch"),
            "initialize" => self.initialize(&params),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": self.list()})),
            "tools/call" => self.call(&params),
            _ => return Some(error(id, NO_METHOD, "no such method")),
        };
        let token = self.api.token().unwrap_or("");
        Some(match result {
            Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": redact(v, token)}),
            Err(why) => error(id, INVALID_PARAMS, &hide(&why, token)),
        })
    }

    fn initialize(&self, params: &Args) -> Result<Value, String> {
        let asked = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .ok_or("initialize needs protocolVersion")?;
        let version = VERSIONS.into_iter().find(|v| *v == asked).unwrap_or(VERSIONS[0]);
        let mut about = String::from(
            "Home Sandbox: Firecracker microVMs. Commands run as given, without a shell; file paths are relative to \
             /workspace. Use process_start for what should go on running.",
        );
        if let Some(s) = &self.policy.sandbox {
            about.push_str(&format!(
                " Every tool works on the sandbox {s}: leave `sandbox` out."
            ));
        }
        Ok(json!({
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hsbx", "version": env!("CARGO_PKG_VERSION")},
            "instructions": about,
        }))
    }

    fn list(&self) -> Vec<Value> {
        TOOLS
            .iter()
            .filter(|t| self.policy.tools.contains(t.name))
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.about,
                    "inputSchema": self.schema(t),
                    "annotations": {"readOnlyHint": !t.mutates, "destructiveHint": t.destroys},
                })
            })
            .collect()
    }

    fn schema(&self, t: &Tool) -> Value {
        let mut props = (t.props)();
        let mut required: Vec<&str> = t.required.to_vec();
        if t.scope == Scope::Sandbox {
            props["sandbox"] = json!({"type": "string", "description": "Its id or name."});
            if self.policy.sandbox.is_none() {
                required.insert(0, "sandbox");
            }
        }
        json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
    }

    /// `Err` is a wrong call; a tool that failed is a result.
    fn call(&self, params: &Args) -> Result<Value, String> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tools/call needs the name of a tool")?;
        let shown = shown(name);
        let tool = find(name).ok_or_else(|| format!("unknown tool '{shown}'"))?;
        if !self.policy.tools.contains(tool.name) {
            return Err(format!("tool '{shown}' is not enabled in this MCP server policy"));
        }
        let empty = Map::new();
        let args = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(a)) => a,
            Some(_) => return Err("arguments must be an object".into()),
        };
        check(&self.schema(tool), &Value::Object(args.clone()), "arguments")?;
        let sandbox = match tool.scope {
            Scope::Sandbox => self.sandbox(args)?,
            _ => String::new(),
        };
        let (value, failed) = match (tool.run)(self, &sandbox, args) {
            Ok(v) => (v, false),
            Err(Refusal::Failed(f)) => (f.to_json(), true),
            Err(Refusal::Params(why)) => return Err(why),
        };
        // Hidden here, before it becomes text: JSON would escape a token's quotes and backslashes.
        let text = redact(value, self.api.token().unwrap_or("")).to_string();
        Ok(json!({"content": [{"type": "text", "text": text}], "isError": failed}))
    }

    /// The sandbox a call is about: the pinned one, and no other.
    fn sandbox(&self, args: &Args) -> Result<String, String> {
        match (&self.policy.sandbox, args.get("sandbox").and_then(Value::as_str)) {
            (Some(pin), None) => Ok(pin.clone()),
            (Some(pin), Some(s)) if s == pin => Ok(pin.clone()),
            (Some(pin), Some(_)) => Err(format!("this MCP server is pinned to the sandbox '{pin}'")),
            (None, Some(s)) if valid_sandbox(s) => Ok(s.to_owned()),
            _ => Err("arguments.sandbox: not a sandbox id or name".into()),
        }
    }

    fn json(&self, method: &str, path: &str, body: Option<Value>) -> Answer {
        Ok(self.api.call(method, path, body.as_ref(), CALL_WAIT)?.1)
    }

    fn slow(&self, method: &str, path: &str, body: Option<Value>) -> Answer {
        Ok(self.api.call(method, path, body.as_ref(), LONG_WAIT)?.1)
    }
}

/// A name the client sent, for a message: whole or not at all, since a part of a token would not be known as one.
fn shown(name: &str) -> &str {
    if name.chars().any(char::is_control) || name.len() > 128 {
        "..."
    } else {
        name
    }
}

/// `text` without the API token.
fn hide(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_owned();
    }
    text.replace(token, "<redacted>")
}

fn redact(v: Value, token: &str) -> Value {
    match v {
        Value::String(s) if !token.is_empty() && s.contains(token) => Value::String(hide(&s, token)),
        Value::Array(a) => a.into_iter().map(|x| redact(x, token)).collect(),
        Value::Object(o) => o
            .into_iter()
            .map(|(k, x)| (hide(&k, token), redact(x, token)))
            .collect(),
        v => v,
    }
}

/// Whether `v` is what `schema` says, for the keywords the tools' schemas use. What a client is told in `tools/list` is
/// so exactly what it is held to.
fn check(schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let one = |t: &str| match t {
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "boolean" => v.is_boolean(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "null" => v.is_null(),
        _ => false,
    };
    let (ok, want) = match &schema["type"] {
        Value::String(t) => (one(t), t.clone()),
        Value::Array(ts) => {
            let ts: Vec<&str> = ts.iter().filter_map(Value::as_str).collect();
            (ts.iter().any(|t| one(t)), ts.join(" or "))
        }
        _ => (false, "nothing".into()),
    };
    if !ok {
        return Err(format!("{at}: expected {want}"));
    }
    if let Some(all) = schema["enum"].as_array() {
        if !all.contains(v) {
            let all: Vec<&str> = all.iter().filter_map(Value::as_str).collect();
            return Err(format!("{at}: expected one of {}", all.join(", ")));
        }
    }
    if let Some(n) = v.as_i64().or_else(|| v.as_u64().map(|_| i64::MAX)) {
        let (min, max) = (schema["minimum"].as_i64(), schema["maximum"].as_i64());
        if min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m) {
            let bound = |b: Option<i64>| b.map_or(String::new(), |b| b.to_string());
            return Err(format!("{at}: expected {}..={}", bound(min), bound(max)));
        }
    }
    if let Some(items) = v.as_array() {
        if schema["minItems"]
            .as_u64()
            .is_some_and(|n| (items.len() as u64) < n)
        {
            return Err(format!("{at}: must not be empty"));
        }
        for (i, x) in items.iter().enumerate() {
            check(&schema["items"], x, &format!("{at}[{i}]"))?;
        }
    }
    if let Some(o) = v.as_object() {
        for k in schema["required"].as_array().into_iter().flatten() {
            let k = k.as_str().unwrap_or("");
            if !o.contains_key(k) {
                return Err(format!("{at}.{k}: missing"));
            }
        }
        for (k, x) in o {
            let shown = shown(k);
            match (schema["properties"].get(k), &schema["additionalProperties"]) {
                (Some(s), _) => check(s, x, &format!("{at}.{shown}"))?,
                (None, s @ Value::Object(_)) => check(s, x, &format!("{at}.{shown}"))?,
                _ => return Err(format!("{at}.{shown}: no such argument")),
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// The tools.
// ---------------------------------------------------------------------------------------------------------------

fn none() -> Value {
    json!({})
}

/// `max` is the API's own limit for that list.
fn page(max: u64, props: Value) -> Value {
    let mut p = props;
    p["limit"] = json!({"type": "integer", "minimum": 1, "maximum": max, "description": "Page size."});
    p["cursor"] = json!({"type": "string", "description": "Where the page before says the next one starts."});
    p
}

fn text_map(about: &str) -> Value {
    json!({"type": "object", "additionalProperties": {"type": "string"}, "description": about})
}

fn command(more: Value) -> Value {
    let mut p = more;
    p["cmd"] = json!({"type": "array", "items": {"type": "string"}, "minItems": 1,
        "description": "The program and its arguments. For a shell: [\"sh\", \"-c\", \"...\"]."});
    p["env"] = text_map("Environment variables.");
    p["cwd"] = json!({"type": "string", "description": "Default /workspace."});
    p
}

fn path_and(more: Value) -> Value {
    let mut p = more;
    p["path"] = json!({"type": "string", "description": "Relative to /workspace, or absolute under it."});
    p
}

fn proc_and(more: Value) -> Value {
    let mut p = more;
    p["proc_id"] = json!({"type": "string", "description": "The id process_start gave."});
    p
}

fn flag(about: &str) -> Value {
    json!({"type": "boolean", "default": false, "description": about})
}

fn wait_flag() -> Value {
    json!({"type": "boolean", "default": true, "description": "Answer once it runs."})
}

macro_rules! tool {
    ($name:literal, $kind:ident, $scope:ident, $about:literal, $props:expr, $required:expr, $run:expr) => {
        Tool {
            name: $name,
            about: $about,
            mutates: tool!(@mutates $kind),
            destroys: tool!(@destroys $kind),
            scope: Scope::$scope,
            props: $props,
            required: &$required,
            run: $run,
        }
    };
    (@mutates reads) => { false };
    (@mutates $k:ident) => { true };
    (@destroys destroys) => { true };
    (@destroys $k:ident) => { false };
}

/// Every tool there is. `reads` is a promise: it changes nothing, so `--read-only` keeps it.
static TOOLS: &[Tool] = &[
    tool!(
        "health",
        reads,
        Host,
        "The daemon's state and capacity; `ok` when it can admit a sandbox now.",
        none,
        [],
        |s, _, _| s.json("GET", "/v1/health", None)
    ),
    tool!(
        "sandbox_list",
        reads,
        Fleet,
        "Sandboxes, optionally filtered; every filter must match.",
        || page(500, json!({
            "state": {"type": "string", "enum": ["starting", "running", "stopping", "stopped", "failed"]},
            "persistent": {"type": "boolean"},
            "base": {"type": "string"},
            "name": {"type": "string"},
            "labels": text_map("Labels it must have."),
        })),
        [],
        sandbox_list
    ),
    tool!(
        "sandbox_count",
        reads,
        Fleet,
        "How many sandboxes there are, and how many there may be.",
        none,
        [],
        |s, _, _| s.json("GET", "/v1/sandboxes/count", None)
    ),
    tool!(
        "sandbox_get",
        reads,
        Sandbox,
        "One sandbox: its state, size, base and labels.",
        none,
        [],
        |s, id, _| s.json("GET", &sb(id), None)
    ),
    tool!(
        "bases_list",
        reads,
        Host,
        "The base images a sandbox can boot on.",
        none,
        [],
        bases_list
    ),
    tool!(
        "warm_bases_list",
        reads,
        Host,
        "Saved sandboxes a new one can start from.",
        || page(500, json!({})),
        [],
        |s, _, a| s.json(
            "GET",
            &format!("/v1/warm-bases{}", query(a, &["limit", "cursor"])),
            None
        )
    ),
    tool!(
        "files_stat",
        reads,
        Sandbox,
        "One file, directory or symlink.",
        || path_and(json!({"follow_symlinks": flag("Describe what a symlink leads to.")})),
        ["path"],
        |s, id, a| s.json(
            "GET",
            &format!("{}/files/stat{}", sb(id), query(a, &["path", "follow_symlinks"])),
            None
        )
    ),
    tool!(
        "files_list",
        reads,
        Sandbox,
        "A directory's entries, sorted by path. Go on with `cursor` while `next_cursor` is not null.",
        || page(2000, path_and(json!({
            "recursive": flag("Subdirectories too."),
            "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "description": "With `recursive`."},
        }))),
        [],
        files_list
    ),
    tool!(
        "files_read",
        reads,
        Sandbox,
        "A file as `text`, or as `b64` when it is not UTF-8. While `truncated`, go on at `next_offset`.",
        || path_and(json!({
            "offset": {"type": "integer", "minimum": 0, "description": "The first byte."},
            "limit": {"type": "integer", "minimum": 1, "description": "How many bytes; capped by the server."},
        })),
        ["path"],
        files_read
    ),
    tool!(
        "process_list",
        reads,
        Sandbox,
        "The sandbox's detached processes, oldest first.",
        || json!({"include_exited": {"type": "boolean", "default": true, "description": "Exited ones too."}}),
        [],
        |s, id, a| s.json(
            "GET",
            &format!("{}/processes{}", sb(id), query(a, &["include_exited"])),
            None
        )
    ),
    tool!(
        "process_get",
        reads,
        Sandbox,
        "One detached process: whether it runs, and its exit code.",
        || proc_and(json!({})),
        ["proc_id"],
        |s, id, a| s.json("GET", &proc_path(id, a)?, None)
    ),
    tool!(
        "process_output",
        reads,
        Sandbox,
        "A detached process's output so far, from `cursor` on. Ask again at `next_cursor` for more; `dropped_bytes` were \
         gone before they were read.",
        || proc_and(json!({
            "cursor": {"type": "integer", "minimum": 0, "description": "Default 0, the first byte of output."},
        })),
        ["proc_id"],
        process_output
    ),
    tool!(
        "sandbox_create",
        changes,
        Fleet,
        "Creates a sandbox and waits until it runs. An ephemeral one is gone when it stops: delete it when done.",
        || json!({
            "base": {"type": "string", "description": "A base image. Default dev."},
            "from_warm": {"type": "string", "description": "A warm base to start from, instead of `base`."},
            "name": {"type": "string"},
            "vcpu": {"type": "integer", "minimum": 1},
            "mem_mib": {"type": "integer", "minimum": 1},
            "disk_gib": {"type": "integer", "minimum": 4, "maximum": 256},
            "labels": text_map("Labels to find it by."),
            "ttl_s": {"type": "integer", "minimum": 60, "maximum": 86400, "description": "Longest lifetime."},
            "persistent": flag("Keep it and its disk until it is deleted."),
            "isolated": flag("Remove a warm base's credential files first."),
            "inbound": {"type": "string", "enum": ["home-only", "open", "closed"], "description": "Endpoints it may have."},
            "wait": wait_flag(),
        }),
        [],
        sandbox_create
    ),
    tool!(
        "sandbox_update",
        changes,
        Sandbox,
        "Changes what is given: persistence, name, labels (all of them) or lifetime. null clears a name or lifetime.",
        || json!({
            "persistent": {"type": "boolean"},
            "name": {"type": ["string", "null"]},
            "labels": text_map("Replaces every label."),
            "ttl_s": {"type": ["integer", "null"], "minimum": 60, "maximum": 86400},
        }),
        [],
        sandbox_update
    ),
    tool!(
        "sandbox_stop",
        changes,
        Sandbox,
        "Stops a sandbox gracefully; sandbox_resume boots it again on its disk.",
        none,
        [],
        |s, id, _| s.slow("POST", &format!("{}/stop", sb(id)), None)
    ),
    tool!(
        "sandbox_kill",
        destroys,
        Sandbox,
        "Cuts a sandbox's power, for one that does not stop. Unsaved data may be lost; the disk stays.",
        none,
        [],
        |s, id, _| s.slow("POST", &format!("{}/kill", sb(id)), None)
    ),
    tool!(
        "sandbox_resume",
        changes,
        Sandbox,
        "Boots a stopped sandbox again and waits until it runs.",
        || json!({"wait": wait_flag()}),
        [],
        sandbox_resume
    ),
    tool!(
        "sandbox_delete",
        destroys,
        Sandbox,
        "Destroys a sandbox and its disk, for good. A persistent one needs `force`.",
        || json!({"force": flag("Destroy a persistent sandbox too.")}),
        [],
        |s, id, a| s.slow("DELETE", &format!("{}{}", sb(id), query(a, &["force"])), None)
    ),
    tool!(
        "sandbox_exec",
        destroys,
        Sandbox,
        "Runs a command to its end and returns its exit code and output (`stdout_b64` / `stderr_b64` when not UTF-8).",
        || command(json!({
            "timeout_s": {"type": "integer", "minimum": 1, "maximum": 86400,
                "description": "It is killed then. Default 300; use process_start for longer work."},
            "stdin": {"type": "string"},
        })),
        ["cmd"],
        sandbox_exec
    ),
    tool!(
        "files_write",
        destroys,
        Sandbox,
        "Writes a file from `text` or `b64`, replacing it in one step or adding to it with `append`.",
        || path_and(json!({
            "text": {"type": "string"},
            "b64": {"type": "string", "description": "Bytes in base64, instead of `text`."},
            "mode": {"type": "string", "description": "Octal permissions, like 644."},
            "parents": flag("Create missing directories."),
            "append": flag("Add to the end of the file."),
            "exclusive": flag("Refuse a file that exists."),
        })),
        ["path"],
        files_write
    ),
    tool!(
        "files_mkdir",
        changes,
        Sandbox,
        "Creates a directory.",
        || path_and(json!({
            "parents": flag("Create missing parents, and accept one that exists."),
            "mode": {"type": "string", "description": "Octal permissions, like 755."},
        })),
        ["path"],
        |s, id, a| s.json("POST", &format!("{}/files/mkdir", sb(id)), Some(body(a, &[])))
    ),
    tool!(
        "files_move",
        destroys,
        Sandbox,
        "Renames or moves a file or directory.",
        || json!({
            "from": {"type": "string"},
            "to": {"type": "string"},
            "overwrite": flag("Replace what is at `to`."),
        }),
        ["from", "to"],
        |s, id, a| s.json("POST", &format!("{}/files/move", sb(id)), Some(body(a, &[])))
    ),
    tool!(
        "files_remove",
        destroys,
        Sandbox,
        "Removes a file or directory.",
        || path_and(json!({
            "recursive": flag("A directory with everything in it."),
            "force": flag("A path that is not there is no error."),
        })),
        ["path"],
        |s, id, a| s.json(
            "DELETE",
            &format!("{}/files{}", sb(id), query(a, &["path", "recursive", "force"])),
            None
        )
    ),
    tool!(
        "process_start",
        changes,
        Sandbox,
        "Starts a process that goes on after this call: a server, a long build. Read it with process_output.",
        || command(json!({
            "buffer_bytes": {"type": "integer", "minimum": 4096, "maximum": 4194304,
                "description": "How much of the newest output is kept. Default 1 MiB."},
            "retain_s": {"type": "integer", "minimum": 0, "maximum": 3600,
                "description": "How long it is kept after its exit. Default 300."},
            "stdin_open": {"type": "boolean", "default": true, "description": "For process_stdin."},
        })),
        ["cmd"],
        |s, id, a| s.json("POST", &format!("{}/processes", sb(id)), Some(body(a, &[])))
    ),
    tool!(
        "process_stdin",
        changes,
        Sandbox,
        "Writes `text` or `b64` to a process's stdin. `written` may be less than was sent: send the rest again.",
        || proc_and(json!({
            "text": {"type": "string"},
            "b64": {"type": "string", "description": "Bytes in base64, instead of `text`."},
            "eof": flag("Close stdin after it."),
        })),
        ["proc_id"],
        process_stdin
    ),
    tool!(
        "process_signal",
        destroys,
        Sandbox,
        "Signals a process and its children.",
        || proc_and(json!({
            "signal": {"type": "integer", "minimum": 1, "maximum": 64, "description": "15 is TERM, 9 KILL, 2 INT."},
        })),
        ["proc_id", "signal"],
        |s, id, a| s.json(
            "POST",
            &format!("{}/signal", proc_path(id, a)?),
            Some(body(a, &["proc_id"]))
        )
    ),
    tool!(
        "process_delete",
        destroys,
        Sandbox,
        "Forgets a process and its output.",
        || proc_and(json!({"force": flag("Kill it if it still runs.")})),
        ["proc_id"],
        |s, id, a| s.slow(
            "DELETE",
            &format!("{}{}", proc_path(id, a)?, query(a, &["force"])),
            None
        )
    ),
    tool!(
        "endpoint_open",
        changes,
        Sandbox,
        "An HTTPS URL for a port of the sandbox. A private one holds its key: whoever has the URL has access.",
        || json!({
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "public": flag("Reachable without a key; only for a sandbox created with inbound open."),
        }),
        ["port"],
        endpoint_open
    ),
    tool!(
        "endpoint_revoke",
        changes,
        Sandbox,
        "Closes the private (or the public) endpoint of a port.",
        || json!({
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "public": flag("The public one."),
        }),
        ["port"],
        |s, id, a| {
            let port = a["port"].as_u64().unwrap_or(0);
            let path = format!("{}/endpoints/{port}{}", sb(id), query(a, &["public"]));
            s.slow("DELETE", &path, None)
        }
    ),
];

/// `?key=value...` of the arguments given among `keys`, in that order; empty without any.
fn query(a: &Args, keys: &[&str]) -> String {
    let pairs = keys.iter().filter_map(|k| {
        let v = match a.get(*k)? {
            Value::String(s) => segment(s),
            v => segment(&v.to_string()),
        };
        Some(format!("{k}={v}"))
    });
    join(pairs.collect())
}

fn join(pairs: Vec<String>) -> String {
    if pairs.is_empty() {
        String::new()
    } else {
        format!("?{}", pairs.join("&"))
    }
}

/// The request body of a tool whose arguments are the route's own fields: all of them, but `sandbox` and `without`.
fn body(a: &Args, without: &[&str]) -> Value {
    a.iter()
        .filter(|(k, _)| *k != "sandbox" && !without.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<Map<_, _>>()
        .into()
}

fn text<'a>(a: &'a Args, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn is_true(a: &Args, k: &str) -> bool {
    a.get(k) == Some(&Value::Bool(true))
}

fn proc_path(id: &str, a: &Args) -> Result<String, Refusal> {
    match text(a, "proc_id").filter(|p| valid_proc(p)) {
        Some(p) => Ok(format!("{}/processes/{}", sb(id), segment(p))),
        None => Err(Refusal::Params("arguments.proc_id: not a process id".into())),
    }
}

/// The bytes given as `text` or as `b64`; `None` when neither is.
fn given_bytes(a: &Args) -> Result<Option<Vec<u8>>, Refusal> {
    match (text(a, "text"), text(a, "b64")) {
        (Some(_), Some(_)) => Err(Refusal::Params(
            "arguments: text and b64 exclude each other".into(),
        )),
        (Some(t), None) => Ok(Some(t.as_bytes().to_vec())),
        (None, Some(b)) => STANDARD
            .decode(b)
            .map(Some)
            .map_err(|_| Refusal::Params("arguments.b64: not base64".into())),
        (None, None) => Ok(None),
    }
}

fn sandbox_list(s: &Server, _: &str, a: &Args) -> Answer {
    let mut pairs: Vec<String> = Vec::new();
    let filters = query(a, &["state", "persistent", "base", "name", "limit", "cursor"]);
    if let Some(f) = filters.strip_prefix('?') {
        pairs.push(f.to_owned());
    }
    for (k, v) in a.get("labels").and_then(Value::as_object).into_iter().flatten() {
        let v = v.as_str().unwrap_or("");
        pairs.push(format!("label={}", segment(&format!("{k}={v}"))));
    }
    s.json("GET", &format!("/v1/sandboxes{}", join(pairs)), None)
}

fn bases_list(s: &Server, _: &str, _: &Args) -> Answer {
    let mut v = s.json("GET", "/v1/bases", None)?;
    if s.policy.sandbox.is_some() {
        // Which other sandboxes there are is none of a pinned client's business.
        for list in ["bases", "pinned_store"] {
            for b in v[list].as_array_mut().into_iter().flatten() {
                if let Some(b) = b.as_object_mut() {
                    b.remove("pinned_by");
                }
            }
        }
    }
    Ok(v)
}

fn sandbox_create(s: &Server, _: &str, a: &Args) -> Answer {
    let mut b = body(a, &["base", "from_warm", "wait"]);
    match (text(a, "base"), text(a, "from_warm")) {
        (Some(_), Some(_)) => {
            return Err(Refusal::Params(
                "arguments: base and from_warm exclude each other".into(),
            ))
        }
        (_, Some(w)) => {
            b["image"] = json!(w);
            b["warm_only"] = json!(true);
        }
        (base, None) => b["image"] = json!(base.unwrap_or(DEFAULT_BASE)),
    }
    let made = post_create(s.api, &b)?;
    running(s, made, a)
}

fn sandbox_resume(s: &Server, id: &str, a: &Args) -> Answer {
    let started = s.slow("POST", &format!("{}/resume", sb(id)), None)?;
    running(s, started, a)
}

/// `started` itself without `wait`, else the sandbox once it runs.
fn running(s: &Server, started: Value, a: &Args) -> Answer {
    match started["id"].as_str() {
        Some(id) if a.get("wait") != Some(&Value::Bool(false)) => {
            Ok(wait_running(s.api, id, RUNNING_WAIT, None)?)
        }
        _ => Ok(started),
    }
}

fn sandbox_update(s: &Server, id: &str, a: &Args) -> Answer {
    let b = body(a, &[]);
    if b.as_object().is_some_and(Map::is_empty) {
        return Err(Refusal::Params("arguments: nothing to change".into()));
    }
    if s.policy.sandbox.is_some() && a.contains_key("name") {
        // A pin may be a name: renamed, it would point at nothing, or later at another sandbox.
        return Err(Refusal::Params(
            "arguments.name: not in an MCP server pinned to a sandbox".into(),
        ));
    }
    s.slow("PATCH", &sb(id), Some(b))
}

fn endpoint_open(s: &Server, id: &str, a: &Args) -> Answer {
    let b = json!({"port": a["port"], "public": is_true(a, "public")});
    s.json("POST", &format!("{}/endpoints", sb(id)), Some(b))
}

// -- output that has to fit

/// Keeps the first `max` bytes written to it and swallows the rest: the command must not block, nor fill the memory.
struct Capped {
    kept: Vec<u8>,
    max: usize,
    cut: bool,
}

impl Capped {
    fn new(max: usize) -> Capped {
        Capped {
            kept: Vec::new(),
            max,
            cut: false,
        }
    }

    fn limit(&mut self, max: usize) {
        if self.kept.len() > max {
            self.kept.truncate(max);
            self.cut = true;
        }
    }
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len().min(self.max - self.kept.len());
        self.kept.extend_from_slice(&b[..n]);
        self.cut |= n < b.len();
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How much of two outputs is kept when they share `max` bytes: neither can push the other out of its half.
fn share(out: usize, err: usize, max: usize) -> (usize, usize) {
    let e = err.min((max / 2).max(max.saturating_sub(out)));
    (out.min(max - e), e)
}

/// Where a character that a cut left incomplete at the end of `b` begins, if `b` is UTF-8 but for that.
fn cut_char(b: &[u8]) -> usize {
    match std::str::from_utf8(b) {
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => e.valid_up_to(),
        _ => b.len(),
    }
}

/// `bytes` as `<key>` when they are UTF-8, else as `<key>_b64` (`b64` for `text`).
fn put(o: &mut Map<String, Value>, key: &str, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(t) => o.insert(key.into(), json!(t)),
        Err(_) if key == "text" => o.insert("b64".into(), json!(STANDARD.encode(bytes))),
        Err(_) => o.insert(format!("{key}_b64"), json!(STANDARD.encode(bytes))),
    };
}

fn sandbox_exec(s: &Server, id: &str, a: &Args) -> Answer {
    let strings = |v: &Value| v.as_str().unwrap_or("").to_owned();
    let req = ExecReq {
        cmd: a["cmd"].as_array().into_iter().flatten().map(strings).collect(),
        env: a
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), strings(v)))
            .collect(),
        cwd: text(a, "cwd").map(str::to_owned),
        timeout_s: Some(
            a.get("timeout_s")
                .and_then(Value::as_u64)
                .unwrap_or(EXEC_TIMEOUT_S),
        ),
        stdin: text(a, "stdin").map(|t| t.as_bytes().to_vec()),
    };
    let max = s.policy.max_output;
    let (mut out, mut err) = (Capped::new(max), Capped::new(max));
    let mut timed_out = false;
    let mut warn = |code: &str, _: &str| timed_out |= code == "exec_timeout";
    let mut sink = Sink {
        out: &mut out,
        err: &mut err,
        warn: &mut warn,
    };
    let ended = exec::exec(s.api, id, &req, false, false, &mut sink);
    let (o, e) = share(out.kept.len(), err.kept.len(), max);
    out.limit(o);
    err.limit(e);
    let mut r = Map::new();
    for (key, c) in [("stdout", &out), ("stderr", &err)] {
        let end = if c.cut { cut_char(&c.kept) } else { c.kept.len() };
        put(&mut r, key, &c.kept[..end]);
        r.insert(format!("{key}_truncated"), json!(c.cut));
    }
    match ended {
        Ok(code) => {
            r.insert("exit_code".into(), json!(code));
            r.insert("timed_out".into(), json!(timed_out));
            Ok(Value::Object(r))
        }
        Err(mut f) => {
            // What it said before it was lost may say why.
            if !(out.kept.is_empty() && err.kept.is_empty()) {
                f.extra.append(&mut r);
            }
            Err(f.into())
        }
    }
}

fn files_list(s: &Server, id: &str, a: &Args) -> Answer {
    let mut a = a.clone();
    a.entry("path").or_insert_with(|| json!("."));
    let q = query(&a, &["path", "recursive", "max_depth", "limit", "cursor"]);
    s.json("GET", &format!("{}/files/list{q}", sb(id)), None)
}

fn broke(e: io::Error) -> Fail {
    Fail::general("connection_lost", format!("reading the answer: {e}"))
}

fn header(st: &Streamed, name: &str) -> Result<i64, Fail> {
    st.header(name)
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| Fail::general("bad_response", format!("the answer has no usable {name}")))
}

fn files_read(s: &Server, id: &str, a: &Args) -> Answer {
    let max = s.policy.max_output as u64;
    let limit = a.get("limit").and_then(Value::as_u64).unwrap_or(max).min(max);
    let mut q = a.clone();
    q.insert("limit".into(), json!(limit));
    let path = format!(
        "{}/files/content{}",
        sb(id),
        query(&q, &["path", "offset", "limit"])
    );
    let st = s
        .api
        .stream("GET", &path, None, "application/octet-stream", CALL_WAIT)?
        .ok()?;
    let (size, offset) = (header(&st, "X-File-Size")?, header(&st, "X-File-Offset")?);
    let mtime = header(&st, "X-File-Mtime-Ms")?;
    let truncated = st
        .header("X-File-Truncated")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let mut data = Vec::new();
    st.body.take(limit + 1).read_to_end(&mut data).map_err(broke)?;
    if data.len() as u64 > limit {
        return Err(Fail::general("bad_response", "the answer is longer than was asked for").into());
    }
    if truncated {
        data.truncate(cut_char(&data));
    }
    let mut r = Map::new();
    r.insert("path".into(), a["path"].clone());
    put(&mut r, "text", &data);
    r.insert("size".into(), json!(size));
    r.insert("offset".into(), json!(offset));
    r.insert("mtime_ms".into(), json!(mtime));
    r.insert("truncated".into(), json!(truncated));
    if truncated {
        r.insert("next_offset".into(), json!(offset + data.len() as i64));
    }
    Ok(Value::Object(r))
}

fn files_write(s: &Server, id: &str, a: &Args) -> Answer {
    let data = given_bytes(a)?.ok_or_else(|| Refusal::Params("arguments: text or b64 is missing".into()))?;
    let q = query(a, &["path", "mode", "parents", "append", "exclusive"]);
    let path = format!("{}/files/content{q}", sb(id));
    let body = Some(("application/octet-stream", &data[..]));
    let st = s
        .api
        .stream_raw("PUT", &path, body, "application/json", CALL_WAIT * 2)?;
    Ok(st.json()?.1)
}

fn process_stdin(s: &Server, id: &str, a: &Args) -> Answer {
    let path = proc_path(id, a)?;
    if given_bytes(a)?.is_none() && !is_true(a, "eof") {
        return Err(Refusal::Params("arguments: text, b64 or eof is missing".into()));
    }
    let mut b = body(a, &["proc_id"]);
    b["eof"] = json!(is_true(a, "eof"));
    s.json("POST", &format!("{path}/stdin"), Some(b))
}

/// The events of an output stream, given to `on` until it says that was enough (`false`). A stream that just ends is a
/// failure: each says how it ends.
fn output_events(
    body: Box<dyn Read + Send>,
    on: &mut dyn FnMut(Value) -> Result<bool, Fail>,
) -> Result<(), Fail> {
    let mut r = BufReader::with_capacity(64 * 1024, body);
    let mut data = String::new();
    loop {
        let mut line = String::new();
        if Read::by_ref(&mut r)
            .take(MAX_SSE_LINE)
            .read_line(&mut line)
            .map_err(broke)?
            == 0
        {
            return Err(Fail::general(
                "stream_lost",
                "the stream ended without saying why",
            ));
        }
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some(d) = line.strip_prefix("data:") {
            data.push_str(d.strip_prefix(' ').unwrap_or(d));
            data.push('\n');
            continue;
        }
        if !line.is_empty() || data.is_empty() {
            continue; // `event:` repeats the JSON's `type`; the rest are comments.
        }
        let v = serde_json::from_str(&std::mem::take(&mut data))
            .map_err(|e| Fail::general("bad_response", format!("an event is not JSON: {e}")))?;
        if !on(v)? {
            return Ok(());
        }
    }
}

fn process_output(s: &Server, id: &str, a: &Args) -> Answer {
    let mut q = a.clone();
    // A snapshot: following a process would never answer.
    q.insert("follow".into(), json!(false));
    let path = format!("{}/output{}", proc_path(id, a)?, query(&q, &["cursor", "follow"]));
    let st = s
        .api
        .stream("GET", &path, None, "text/event-stream", CALL_WAIT)?
        .ok()?;
    let max = s.policy.max_output;
    let (mut state, mut exit_code) = (Value::Null, Value::Null);
    let (mut next, mut dropped) = (0u64, 0u64);
    let mut chunks: Vec<(String, Vec<u8>)> = Vec::new();
    let (mut used, mut cut) = (0usize, false);
    output_events(st.body, &mut |e: Value| {
        let number = |k: &str| e[k].as_u64();
        match e["type"].as_str().unwrap_or("") {
            "attached" => {
                state = e["state"].clone();
                exit_code = e["exit_code"].clone();
                next = number("start_cursor").unwrap_or(next);
                dropped += number("dropped_bytes").unwrap_or(0);
            }
            "output" => {
                let data = STANDARD
                    .decode(e["b64"].as_str().unwrap_or(""))
                    .map_err(|_| Fail::general("bad_response", "an output event is not base64"))?;
                let take = data.len().min(max - used);
                let stream = e["stream"].as_str().unwrap_or("stdout");
                if take > 0 {
                    match chunks.last_mut() {
                        Some((name, kept)) if name == stream => kept.extend_from_slice(&data[..take]),
                        _ => chunks.push((stream.to_owned(), data[..take].to_vec())),
                    }
                }
                used += take;
                next = number("offset").unwrap_or(next) + take as u64;
                cut = take < data.len();
            }
            "truncated" => {
                dropped += number("dropped_bytes").unwrap_or(0);
                next = number("to_cursor").unwrap_or(next);
            }
            "exit" => {
                state = json!("exited");
                exit_code = e["exit_code"].clone();
                next = number("next_cursor").unwrap_or(next);
                return Ok(false);
            }
            "end" => {
                next = number("next_cursor").unwrap_or(next);
                return Ok(false);
            }
            "error" => {
                let said = |k: &str, or: &str| e[k].as_str().unwrap_or(or).to_owned();
                return Err(Fail::general(
                    said("code", "stream_failed"),
                    said("message", "the stream failed"),
                ));
            }
            _ => {}
        }
        Ok(!cut)
    })?;
    if let Some((_, last)) = chunks.last_mut().filter(|_| cut) {
        let end = cut_char(last);
        next -= (last.len() - end) as u64;
        last.truncate(end);
    }
    let chunks: Vec<Value> = chunks
        .iter()
        .map(|(stream, bytes)| {
            let mut c = Map::new();
            c.insert("stream".into(), json!(stream));
            put(&mut c, "text", bytes);
            Value::Object(c)
        })
        .collect();
    Ok(json!({
        "proc_id": a["proc_id"], "state": state, "exit_code": exit_code, "chunks": chunks, "next_cursor": next,
        "truncated": cut, "dropped_bytes": dropped,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tools_are_the_ones_promised() {
        let names = |mutates: bool| -> Vec<&str> {
            TOOLS
                .iter()
                .filter(|t| t.mutates == mutates)
                .map(|t| t.name)
                .collect()
        };
        assert_eq!((names(false).len(), names(true).len()), (12, 17));
        let all: BTreeSet<&str> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(all.len(), TOOLS.len());
        for t in TOOLS {
            assert!(!(t.destroys && !t.mutates), "{}", t.name);
            // No way to mint tokens, build bases or destroy by label.
            for word in ["token", "build", "bulk"] {
                assert!(!t.name.contains(word), "{}", t.name);
            }
            let props = (t.props)();
            for r in t.required {
                assert!(props.get(*r).is_some(), "{}: {r}", t.name);
            }
            // Every keyword is one `check` knows: an argument of the wrong kind must not pass unseen.
            for (name, p) in props.as_object().unwrap() {
                for k in p.as_object().unwrap().keys() {
                    let known = [
                        "type",
                        "enum",
                        "minimum",
                        "maximum",
                        "items",
                        "minItems",
                        "additionalProperties",
                        "description",
                        "default",
                    ];
                    assert!(known.contains(&k.as_str()), "{}.{name}: {k}", t.name);
                }
            }
        }
    }

    #[test]
    fn long_lines_are_skipped_not_kept() {
        let mut r = BufReader::with_capacity(4, &b"abcdef\n1234567\n\nlast"[..]);
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::Whole(b"abcdef".to_vec()));
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::TooLong);
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::Whole(vec![]));
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::Whole(b"last".to_vec()));
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::End);
        let mut r = &b"12345678"[..];
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::TooLong);
        assert_eq!(read_line(&mut r, 6).unwrap(), Line::End);
    }

    #[test]
    fn two_outputs_share_the_room() {
        assert_eq!(share(10, 10, 100), (10, 10));
        assert_eq!(share(100, 0, 100), (100, 0));
        assert_eq!(share(100, 100, 100), (50, 50));
        assert_eq!(share(100, 30, 100), (70, 30));
        assert_eq!(share(20, 100, 100), (20, 80));
        let mut c = Capped::new(3);
        assert_eq!(c.write(b"ab").unwrap(), 2);
        assert!(!c.cut);
        assert_eq!(c.write(b"cde").unwrap(), 3);
        assert_eq!((&c.kept[..], c.cut), (&b"abc"[..], true));
    }

    #[test]
    fn a_cut_never_splits_a_character() {
        assert_eq!(cut_char("aé".as_bytes()), 3);
        assert_eq!(cut_char(&"aé".as_bytes()[..2]), 1);
        assert_eq!(cut_char(b"a\xffb"), 3); // not text at all: left as it is
        assert_eq!(cut_char(&"é".as_bytes()[..1]), 1); // nothing would be left
    }

    #[test]
    fn arguments_are_held_to_their_schema() {
        let schema = json!({"type": "object", "additionalProperties": false, "required": ["a"], "properties": {
            "a": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            "n": {"type": ["integer", "null"], "minimum": 2, "maximum": 4},
            "e": {"type": "string", "enum": ["x", "y"]},
            "m": {"type": "object", "additionalProperties": {"type": "string"}}}});
        let c = |v: Value| check(&schema, &v, "arguments");
        assert_eq!(c(json!({"a": ["s"], "n": 3, "e": "x", "m": {"k": "v"}})), Ok(()));
        assert_eq!(c(json!({"a": ["s"], "n": null})), Ok(()));
        for bad in [
            json!({}),
            json!({"a": []}),
            json!({"a": "s"}),
            json!({"a": [1]}),
            json!({"a": ["s"], "n": 1}),
            json!({"a": ["s"], "n": 5}),
            json!({"a": ["s"], "n": u64::MAX}),
            json!({"a": ["s"], "n": 2.5}),
            json!({"a": ["s"], "e": "z"}),
            json!({"a": ["s"], "m": {"k": 1}}),
            json!({"a": ["s"], "other": 1}),
            json!([]),
        ] {
            assert!(c(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn sandbox_names_are_the_daemons() {
        for ok in ["sbx_0123456789abcdef", "work", "a.b_c-d", "0"] {
            assert!(valid_sandbox(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "A", "count", "bulk-kill", "-a", "a b", "é"] {
            assert!(!valid_sandbox(bad), "{bad}");
        }
        assert!(!valid_sandbox(&"a".repeat(65)));
        assert!(valid_proc("proc_0a") && !valid_proc("..") && !valid_proc("a/b") && !valid_proc(""));
    }

    #[test]
    fn the_token_is_hidden_everywhere() {
        let v = json!({"a": ["x s3cret y"], "s3cret": {"b": "s3cret"}, "n": 1});
        assert_eq!(
            redact(v.clone(), "s3cret"),
            json!({"a": ["x <redacted> y"], "<redacted>": {"b": "<redacted>"}, "n": 1})
        );
        assert_eq!(redact(v.clone(), ""), v);
    }
}
