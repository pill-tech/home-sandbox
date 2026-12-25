//! Unit tests and every command against a mock home-sandboxd (HTTP + the exec WebSocket) on loopback.

use super::*;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const TOKEN: &str = "hs-token-0123456789abcdef0123456789abcdef"; // secret-scan: allow

/// What the mock saw: `(method, path, body, authorization)`.
type Seen = Arc<Mutex<Vec<(String, String, String, String)>>>;
type Handler = Arc<dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync>;

struct Mock {
    addr: SocketAddr,
    seen: Seen,
}

impl Mock {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    fn calls(&self) -> Vec<(String, String, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(m, p, b, _)| (m.clone(), p.clone(), b.clone()))
            .collect()
    }
}

/// The exec WebSocket: echoes stdin to stdout, says `err` on stderr at EOF and exits 7; a command with `sleep` never
/// ends (until a SIGKILL signal, 137); `bad` gets an error frame. A command with `oob` is told its exec id first
/// (`started`, `ex_test01`), as home-sandboxd with out-of-band signals does.
fn ws_session(s: TcpStream, seen: Seen) {
    use tungstenite::handshake::server::{Request, Response};
    let auth = Arc::new(Mutex::new(String::new()));
    let a2 = auth.clone();
    let cb = move |req: &Request, resp: Response| {
        *a2.lock().unwrap() = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        Ok(resp)
    };
    let Ok(mut ws) = tungstenite::accept_hdr(s, cb) else {
        return;
    };
    let first = match ws.read() {
        Ok(tungstenite::Message::Text(t)) => t.as_str().to_string(),
        _ => return,
    };
    seen.lock().unwrap().push((
        "WS".into(),
        "exec".into(),
        first.clone(),
        auth.lock().unwrap().clone(),
    ));
    let v: Value = serde_json::from_str(&first).unwrap();
    let joined = v["cmd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    if joined.contains("oob") {
        let _ = ws.send(tungstenite::Message::Text(
            json!({"type": "started", "exec_id": "ex_test01"})
                .to_string()
                .into(),
        ));
    }
    if joined.contains("bad") {
        let _ = ws.send(tungstenite::Message::Text(
            json!({"type": "error", "code": "agent_unavailable", "message": "vsock gone"})
                .to_string()
                .into(),
        ));
        return;
    }
    // After some output, an error frame whose message carries the credential and a keyed URL.
    if joined.contains("leaky") {
        let _ = ws.read(); // stdin EOF
        let _ = ws.send(tungstenite::Message::Binary(
            [&[1u8][..], b"some output\n"].concat().into(),
        ));
        let _ = ws.send(tungstenite::Message::Text(
            json!({"type": "error", "code": "agent_lost",
                   "message": format!("guest said Bearer {TOKEN} at https://x/?_token=abc")})
            .to_string()
            .into(),
        ));
        return;
    }
    // After some output, a Close frame with a code and a reason (home-sandboxd's branch, a secret and a line break).
    if joined.contains("why-close") {
        let _ = ws.read(); // stdin EOF
        let _ = ws.send(tungstenite::Message::Binary(
            [&[1u8][..], b"half"].concat().into(),
        ));
        let _ = ws.close(Some(tungstenite::protocol::CloseFrame {
            code: tungstenite::protocol::frame::coding::CloseCode::Error,
            reason: format!("ws_send_stdout elapsed_ms=5\nframes=1 {TOKEN}").into(),
        }));
        let _ = ws.flush();
        let _ = ws.read();
        return;
    }
    // Output the scrubber holds back, then a ping: the pong proves the client read the output. Then the client's
    // stdin floods in (`Flood`) unread until its writes block, and the socket is dropped with that data unread (a
    // reset): the client's blocked send fails, not a read. Every mode but `stdin-lost` first waits for that send to
    // block (`stdin-lost` itself relies on it doing so within 500 ms), then writes, still before the reset: a Close
    // frame naming the branch (`closed`, as home-sandboxd does) or the command's exit and a normal Close (`exits`),
    // each after a Ping in `-ping-` (home-sandboxd's pinger, firing while the client was busy sending).
    if joined.contains("stdin-") {
        let _ = ws.send(tungstenite::Message::Binary(
            [&[1u8][..], b"got it, hs-tok"].concat().into(),
        ));
        let _ = ws.send(tungstenite::Message::Ping(Vec::new().into()));
        loop {
            match ws.read() {
                Ok(tungstenite::Message::Pong(_)) => break,
                Ok(_) => {}
                Err(_) => return,
            }
        }
        seen.lock()
            .unwrap()
            .push(("WS".into(), "ponged".into(), String::new(), String::new()));
        if joined.contains("stdin-lost") {
            std::thread::sleep(Duration::from_millis(500));
            return;
        }
        std::thread::sleep(Duration::from_millis(400));
        // Each frame leaves at once: the reset below drops whatever the socket still holds, and Nagle would hold the
        // frames behind an unacknowledged Ping.
        let _ = ws.get_mut().set_nodelay(true);
        use tungstenite::protocol::frame::coding::CloseCode;
        let close = |code, reason: &str| tungstenite::protocol::CloseFrame {
            code,
            reason: reason.to_string().into(),
        };
        if joined.contains("-ping-") {
            let _ = ws.send(tungstenite::Message::Ping(b"30s".to_vec().into()));
        }
        if joined.contains("closed") {
            let _ = ws.close(Some(close(
                CloseCode::Error,
                "up_vsock_write_err elapsed_ms=9 frames=1",
            )));
        } else if joined.contains("exits") {
            let _ = ws.send(tungstenite::Message::Text(
                json!({"type": "exit", "code": 3}).to_string().into(),
            ));
            let _ = ws.close(Some(close(CloseCode::Normal, "guest_exit elapsed_ms=9 frames=1")));
        }
        let _ = ws.flush();
        return; // dropped at once, with the client's stdin unread: a reset
    }
    // The session ends without an exit code right after some output: a Close frame (`dies`) or a dropped socket
    // (`drops`); `cut` stops the output mid-line.
    if joined.contains("dies") || joined.contains("drops") {
        let _ = ws.read(); // the client's stdin EOF: it has nothing more to send after this
        let words: &[u8] = if joined.contains("cut") {
            b"half a li"
        } else {
            b"last words\n"
        };
        let _ = ws.send(tungstenite::Message::Binary([&[1u8][..], words].concat().into()));
        let _ = ws.send(tungstenite::Message::Binary(
            [&[2u8][..], b"oops"].concat().into(),
        ));
        if joined.contains("dies") {
            let _ = ws.close(None);
            let _ = ws.flush();
            let _ = ws.read();
        }
        return;
    }
    let sleeper = joined.contains("sleep");
    loop {
        match ws.read() {
            Ok(tungstenite::Message::Binary(b)) => {
                let mut f = vec![1u8];
                f.extend_from_slice(&b);
                let _ = ws.send(tungstenite::Message::Binary(f.into()));
            }
            Ok(tungstenite::Message::Text(t)) => {
                let m: Value = serde_json::from_str(t.as_str()).unwrap();
                if m["type"] == "eof" && !sleeper {
                    let _ = ws.send(tungstenite::Message::Binary(
                        vec![2, b'e', b'r', b'r', b'\n'].into(),
                    ));
                    let _ = ws.send(tungstenite::Message::Text(
                        json!({"type": "exit", "code": 7}).to_string().into(),
                    ));
                    return;
                }
                if m["type"] == "signal" {
                    seen.lock().unwrap().push((
                        "WS".into(),
                        "signal".into(),
                        m["signal"].to_string(),
                        String::new(),
                    ));
                    if m["signal"] == 9 {
                        let _ = ws.send(tungstenite::Message::Text(
                            json!({"type": "exit", "code": 137}).to_string().into(),
                        ));
                        return;
                    }
                }
            }
            _ => return,
        }
    }
}

fn serve(mut s: TcpStream, h: Handler, seen: Seen) {
    let mut peek = [0u8; 512];
    let n = s.peek(&mut peek).unwrap_or(0);
    if String::from_utf8_lossy(&peek[..n]).contains("/exec/ws") {
        return ws_session(s, seen);
    }
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or("").to_string(),
        parts.next().unwrap_or("").to_string(),
    );
    let (mut len, mut auth) = (0usize, String::new());
    loop {
        let mut h = String::new();
        r.read_line(&mut h).unwrap();
        if h == "\r\n" || h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').unwrap();
        match k.to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().unwrap(),
            "authorization" => auth = v.trim().to_string(),
            _ => {}
        }
    }
    let mut body = vec![0u8; len];
    std::io::Read::read_exact(&mut r, &mut body).unwrap();
    let body = String::from_utf8_lossy(&body).into_owned();
    seen.lock()
        .unwrap()
        .push((method.clone(), path.clone(), body.clone(), auth));
    let (status, answer) = h(&method, &path, &body);
    if status == 0 {
        // Raw bytes: a sync tar (the answer is its hex), streamed chunked.
        let raw = unhex(&answer);
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        for c in raw.chunks(3000) {
            let _ = write!(s, "{:x}\r\n", c.len());
            let _ = s.write_all(c);
            let _ = write!(s, "\r\n");
        }
        let _ = write!(s, "0\r\n\r\n");
        return;
    }
    if status == 1 {
        // Accept and never answer (a hung daemon).
        std::thread::sleep(Duration::from_secs(5));
        return;
    }
    let _ = write!(
        s,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    );
}

fn mock(h: impl Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static) -> Mock {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let (h, s2): (Handler, Seen) = (Arc::new(h), seen.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let (h, s2) = (h.clone(), s2.clone());
            std::thread::spawn(move || serve(c, h, s2));
        }
    });
    Mock { addr, seen }
}

fn env_for(url: &str) -> Env {
    Env {
        credential: Some(TOKEN.into()),
        token: Some(TOKEN.into()),
        url: url.into(),
        default_image: Ok(None),
        poll: Duration::from_millis(10),
        overall: Duration::from_secs(5),
        create_wait: Duration::from_secs(2),
        resume_wait: Duration::from_secs(2),
        save_wait: Duration::from_secs(2),
        command: Duration::from_secs(5),
        connect: http::CONNECT_TIMEOUT,
        heavy_only: false,
    }
}

/// Runs a command in process: `(exit, stdout, stderr)`.
fn cli(env: &Env, args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    cli_with(env, args, Box::new(Cursor::new(stdin.to_vec())))
}

/// [`cli`] with any stdin.
fn cli_with(env: &Env, args: &[&str], stdin: Box<dyn std::io::Read + Send>) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut io = exec::Io {
        stdin: Some(stdin),
        out: &mut out,
        err: &mut err,
        signals: false,
    };
    let code = main_with(&args, env, &mut io);
    drop(io);
    let (o, e) = (
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    );
    assert!(
        !o.contains(TOKEN) && !e.contains(TOKEN),
        "a secret leaked: {o} {e}"
    );
    (code, o, e)
}

fn j(s: &str) -> Value {
    serde_json::from_str(s.trim()).unwrap_or_else(|_| panic!("not one JSON object: {s:?}"))
}

fn ok(body: Value) -> (u16, String) {
    (200, body.to_string())
}

fn err(status: u16, code: &str, msg: &str) -> (u16, String) {
    (
        status,
        json!({"error": {"code": code, "message": msg}}).to_string(),
    )
}

/// The mock passes raw bytes through its String handler as hex.
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- pure functions ----

#[test]
fn describe_declares_v1_fields_and_v1_1_and_v1_4_capabilities() {
    let d = describe(false);
    assert_eq!(d["api"], 1);
    assert_eq!(d["name"], "Home Sandbox");
    assert_eq!(d["secrets"], json!(["HOME_SANDBOX_TOKEN"]));
    assert_eq!(
        d["create"],
        json!(["project", "ttl", "from", "inbound", "isolated", "size", "vcpu", "ram_gb"])
    );
    assert_eq!(
        d["capabilities"],
        json!({"endpoint": true, "endpoint_revoke": true, "resume": true, "closed_inbound": "home-only"})
    );
    // `closed_inbound` names a mode `create` accepts.
    assert!(d["create"].as_array().unwrap().contains(&json!("inbound")));
    const V1: [&str; 8] = [
        "active_count",
        "live_sandboxes",
        "owning_thread",
        "image",
        "age",
        "resources",
        "stop_action",
        "warm_bases",
    ];
    let f = d["fields"].as_object().unwrap();
    assert_eq!(f.len(), 8);
    assert!(f.iter().all(|(k, v)| V1.contains(&k.as_str()) && v == true));
    // Offline, no credential needed.
    let e = Env {
        credential: None,
        token: None,
        ..env_for("http://192.0.2.1:7420")
    };
    let t = Instant::now();
    let (code, out, _) = cli(&e, &["describe"], b"");
    assert!(t.elapsed() < Duration::from_millis(50));
    assert_eq!((code, j(&out)), (0, d));
}

#[test]
fn arguments_are_checked() {
    for bad in ["", "-x", "a\nb", "a\rb", "a\0b"] {
        assert_eq!(sandbox_id(bad).unwrap_err().exit, 2, "{bad:?}");
    }
    assert_eq!(port("41932").unwrap(), 41932);
    for bad in ["0", "65536", "-1", "+80", "x", ""] {
        assert_eq!(port(bad).unwrap_err().code, "invalid_input");
    }
    for ok in ["a", "pill-base", "0x", &"a".repeat(63)] {
        assert!(base_name(ok).is_ok());
    }
    for bad in ["", "-a", "A", "a_b", "a.b", &"a".repeat(64)] {
        assert_eq!(base_name(bad).unwrap_err().code, "invalid_input", "{bad}");
    }
    assert_eq!(inbound_mode("home-only").unwrap(), "home-only");
    assert_eq!(inbound_mode("open").unwrap(), "open");
    // #77 #8: home-sandboxd's `closed` (no endpoint at all) is not offered.
    assert_eq!(INBOUND_MODES, ["home-only", "open"]);
    for bad in ["", "boat-only", "OPEN", "public", "closed"] {
        assert_eq!(inbound_mode(bad).unwrap_err().exit, 2);
    }
    let e = env_for("http://127.0.0.1:1");
    for args in [
        vec![],
        vec!["status"],
        vec!["status", "--", "-x"],
        vec!["status", "--", "a", "b"],
        vec!["create", "--thread", "t"],
        vec!["create", "--image", "default"],
        vec!["create", "--image", "default", "--thread", "t", "--ttl", "soon"],
        vec![
            "create",
            "--image",
            "default",
            "--thread",
            "t",
            "--inbound",
            "public",
        ],
        vec![
            "create", "--image", "default", "--thread", "t", "--from", "Bad_Name",
        ],
        vec!["create", "--image", "default:huge", "--thread", "t"],
        vec!["create", "--image", "../etc", "--thread", "t"],
        vec![
            "create",
            "--image",
            "default",
            "--thread",
            "t",
            "--isolated",
            "--isolated",
        ],
        vec!["endpoint", "--", "sbx_1"],
        vec!["endpoint", "--", "sbx_1", "--port", "0"],
        vec!["endpoint", "--port", "70000", "--", "sbx_1"],
        vec!["endpoint-revoke"],
        vec!["endpoint-revoke", "--port", "80"],
        vec!["endpoint-revoke", "--port", "80", "--"],
        vec!["endpoint-revoke", "--", "-x", "--port", "80"],
        vec!["endpoint-revoke", "--", "sbx_1"],
        vec!["endpoint-revoke", "--", "sbx_1", "--port"],
        vec!["endpoint-revoke", "--", "sbx_1", "sbx_2", "--port", "80"],
        vec!["endpoint-revoke", "--port", "80", "--", "sbx_1", "--port", "80"],
        vec![
            "endpoint-revoke",
            "--public",
            "--",
            "sbx_1",
            "--public",
            "--port",
            "80",
        ],
        vec!["endpoint-revoke", "--", "sbx_1", "--port", "80", "--private"],
        vec!["warm", "delete"],
        vec!["warm", "delete", "--name", "a", "--id", "b"],
        vec!["warm", "save", "--name", "UPPER", "--", "sbx_1"],
        vec!["nope"],
        vec!["warm", "nope"],
        vec!["sync", "--", "sbx_1"],
        vec!["exec", "--", "sbx_1"],
        vec!["list", "--bogus", "x"],
    ] {
        let (code, out, _) = cli(&e, &args, b"");
        assert_eq!(code, 2, "{args:?}: {out}");
        let v = j(&out);
        assert!(
            ["bad_args", "invalid_input", "unknown_command"].contains(&v["error"]["code"].as_str().unwrap()),
            "{args:?}: {v}"
        );
    }
}

#[test]
fn images_and_create_bodies() {
    assert_eq!(
        plan_image("default", DEFAULT_IMAGE).unwrap(),
        ("generic".into(), Some("default"))
    );
    assert_eq!(
        plan_image("large", DEFAULT_IMAGE).unwrap(),
        ("generic".into(), Some("large"))
    );
    assert_eq!(
        plan_image("pill-rust", DEFAULT_IMAGE).unwrap(),
        ("pill-rust".into(), None)
    );
    assert_eq!(
        plan_image("pill-rust:xlarge", DEFAULT_IMAGE).unwrap(),
        ("pill-rust".into(), Some("xlarge"))
    );
    let o = CreateOpts::default();
    assert_eq!(
        create_body("default", "thr_1", &o).unwrap(),
        json!({"image": "generic", "thread": "thr_1", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16})
    );
    // Phase 5: `thread` and `small` are the same lightweight thread sandbox as `default`; `micro` is half of it.
    for size in ["thread", "small"] {
        assert_eq!(
            create_body(size, "t", &o).unwrap(),
            json!({"image": "generic", "thread": "t", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16}),
            "{size}"
        );
    }
    assert_eq!(
        create_body("micro", "t", &o).unwrap(),
        json!({"image": "generic", "thread": "t", "vcpu": 1, "mem_mib": 1024, "disk_gib": 8})
    );
    // The explicit heavier overrides keep their sizes, alone or on a named base.
    for (size, want) in [
        ("medium", (4, 8192, 32)),
        ("large", (8, 16384, 112)),
        ("xlarge", (16, 32768, 128)),
    ] {
        assert_eq!(preset(size), Some(want), "{size}");
        assert_eq!(
            create_body(&format!("pill-rust:{size}"), "t", &o).unwrap(),
            json!({"image": "pill-rust", "thread": "t", "vcpu": want.0, "mem_mib": want.1, "disk_gib": want.2})
        );
    }
    assert_eq!(
        plan_image("pill-rust:micro", DEFAULT_IMAGE).unwrap(),
        ("pill-rust".into(), Some("micro"))
    );
    assert_eq!(
        plan_image("thread", DEFAULT_IMAGE).unwrap(),
        ("generic".into(), Some("thread"))
    );
    assert!(plan_image("pill-rust:huge", DEFAULT_IMAGE).is_err());
    for size in SIZES {
        assert!(preset(size).is_some(), "{size}");
    }
    assert_eq!(
        create_body("custom-go", "t", &o).unwrap(),
        json!({"image": "custom-go", "thread": "t"})
    );
    let full = CreateOpts {
        project: Some("prj_1".into()),
        ttl_s: Some(3600),
        from: Some("pill-base".into()),
        inbound: Some("open"),
        isolated: true,
        ..CreateOpts::default()
    };
    // From a warm base: its own disk; pill's `default` asks no size.
    assert_eq!(
        create_body("default", "t", &full).unwrap(),
        json!({"image": "pill-base", "thread": "t", "project": "prj_1", "ttl_s": 3600, "inbound": "open",
            "isolated": true, "isolate_scrub_extra": [".pill"], "isolate_preserve": [".pill/bin"], "warm_only": true})
    );
    let sized = create_body(
        "large",
        "t",
        &CreateOpts {
            from: Some("b".into()),
            ..CreateOpts::default()
        },
    )
    .unwrap();
    assert_eq!(
        sized,
        json!({"image": "b", "thread": "t", "vcpu": 8, "mem_mib": 16384, "warm_only": true})
    );
    // Phase 5: `micro` from a warm base sets CPU and RAM only; the warm base still fixes the disk.
    let micro = CreateOpts {
        from: Some("b".into()),
        ..CreateOpts::default()
    };
    assert_eq!(
        create_body("micro", "t", &micro).unwrap(),
        json!({"image": "b", "thread": "t", "vcpu": 1, "mem_mib": 1024, "warm_only": true})
    );
}

#[test]
fn credentials_and_redaction() {
    let cred = |url: &str, token: &str| Credential {
        url: url.into(),
        token: token.into(),
        default_image: Ok(None),
    };
    assert_eq!(
        parse_credential("  tok-abc \n", None).unwrap(),
        cred(DEFAULT_URL, "tok-abc")
    );
    assert_eq!(
        parse_credential("tok-abc", Some("http://127.0.0.1:9")).unwrap(),
        cred("http://127.0.0.1:9", "tok-abc")
    );
    assert_eq!(
        parse_credential(
            r#"{"url":"http://h.ts.net:7420","token":"t-1"}"#,
            Some("http://x:1")
        )
        .unwrap(),
        cred("http://h.ts.net:7420", "t-1")
    );
    assert!(parse_credential(r#"{"url":"http://h:1"}"#, None).is_err());
    assert!(parse_credential(r#"{"token":"#, None).is_err());
    let secrets = vec![
        r#"{"url":"http://h:1","token":"t0ken"}"#.to_string(),
        "t0ken".to_string(),
    ];
    assert_eq!(redact("a t0ken b", &secrets), "a [redacted] b");
    assert_eq!(
        redact(r#"cred {"url":"http://h:1","token":"t0ken"}"#, &secrets),
        "cred [redacted]"
    );
    assert_eq!(
        redact_url_tokens("see https://h:7443/?_token=s3cr3t&x=1 now"),
        "see https://h:7443/?_token=[redacted]&x=1 now"
    );
    assert_eq!(redact_url_tokens("a?_TOKEN=Abc&b"), "a?_TOKEN=[redacted]&b");
    assert_eq!(
        redact_url_tokens("next=https%3A%2F%2Fa%3F_token%3Ds3cr3t%26x%3D1"),
        "next=https%3A%2F%2Fa%3F_token%3D[redacted]%26x%3D1"
    );
    assert_eq!(
        redact_url_tokens("u=%5Ftoken%3Dabc and %5ftoken=def"),
        "u=%5Ftoken%3D[redacted] and %5ftoken=[redacted]"
    );
    assert_eq!(
        redact_url_tokens("no token here, _token= alone"),
        "no token here, _token= alone"
    );
    assert!(
        has_url_token("https://a/?_token=x")
            && has_url_token("https://a/?_Token%3Dx")
            && !has_url_token("https://a/?token=x")
    );
    // A missing or unreadable credential is a JSON error, never a crash.
    let e = Env {
        credential: None,
        token: None,
        ..env_for("http://127.0.0.1:1")
    };
    let (code, out, _) = cli(&e, &["count"], b"");
    assert_eq!(
        (code, j(&out)["error"]["code"].as_str()),
        (1, Some("no_credential"))
    );
    let e = Env {
        credential: Some("{broken".into()),
        token: None,
        ..env_for("http://127.0.0.1:1")
    };
    let (code, out, _) = cli(&e, &["count"], b"");
    assert_eq!(
        (code, j(&out)["error"]["code"].as_str()),
        (1, Some("bad_credential"))
    );
    assert!(!out.contains("{broken"));
}

#[test]
fn a_call_s_time_bounds_its_waits() {
    let w = Duration::from_secs(120);
    assert_eq!(within_call(w, None), w);
    assert_eq!(within_call(w, Some(60)), Duration::from_secs(57));
    assert_eq!(within_call(w, Some(600)), w);
    assert_eq!(within_call(w, Some(2)), Duration::from_secs(1));
    assert_eq!(
        (
            call_timeout(Some(" 60 ")),
            call_timeout(Some("x")),
            call_timeout(Some("0")),
            call_timeout(None)
        ),
        (Some(60), None, None, None)
    );
}

#[test]
fn spec_states() {
    assert_eq!(spec_state("starting"), Some("starting"));
    assert_eq!(spec_state("running"), Some("running"));
    assert_eq!(spec_state("stopping"), Some("running"));
    assert_eq!(spec_state("stopped"), Some("stopped"));
    assert_eq!(spec_state("failed"), Some("stopped"));
    assert_eq!(spec_state("destroyed"), None);
}

// ---- against the mock ----

#[test]
fn fail_fast_when_home_sandboxd_is_unreachable() {
    // A refused port and a blackholed address (TEST-NET-1): `unavailable`, well within 500 ms.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let refused = format!("http://{}", free.local_addr().unwrap());
    drop(free);
    for url in [
        refused.as_str(),
        "http://192.0.2.1:7420",
        "http://10.255.255.1:7420",
    ] {
        let e = env_for(url);
        for args in [
            &["count"][..],
            &["create", "--image", "default", "--thread", "t"],
            &["resume", "--", "sbx_1"],
        ] {
            let t = Instant::now();
            let (code, out, _) = cli(&e, args, b"");
            let took = t.elapsed();
            assert!(took < Duration::from_millis(450), "{url} {args:?}: {took:?}");
            assert_eq!(
                (code, j(&out)["error"]["code"].as_str()),
                (1, Some("unavailable")),
                "{url}: {out}"
            );
        }
    }
}

/// A daemon that accepts and never answers (wedged, no systemd watchdog): every fast call fails in seconds, not 25.
fn stalled() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut held = vec![];
        for c in l.incoming().flatten() {
            held.push(c); // accepted, never read, never answered
        }
    });
    url
}

#[test]
fn a_daemon_that_accepts_but_never_answers_fails_within_the_short_timeouts() {
    let url = stalled();
    let runs: Vec<_> = [
        (vec!["count"], FAST_READ),
        (vec!["list"], FAST_READ),
        (vec!["status", "--", "sbx_1"], FAST_READ),
        (vec!["create", "--image", "default", "--thread", "t"], FAST_CHANGE),
        (vec!["destroy", "--", "sbx_1"], FAST_CHANGE),
        (vec!["endpoint", "--", "sbx_1", "--port", "80"], FAST_CHANGE),
        (
            vec!["endpoint-revoke", "--", "sbx_1", "--port", "80"],
            FAST_CHANGE,
        ),
    ]
    .into_iter()
    .map(|(args, bound)| {
        let url = url.clone();
        std::thread::spawn(move || {
            // Production waits: 25 s for a call, 180 s for create.
            let e = Env {
                overall: Duration::from_millis(OVERALL_MS),
                create_wait: Duration::from_millis(CREATE_WAIT_MS),
                ..env_for(&url)
            };
            let t = Instant::now();
            let (code, out, _) = cli(&e, &args, b"");
            (args, bound, t.elapsed(), code, out)
        })
    })
    .collect();
    for r in runs {
        let (args, bound, took, code, out) = r.join().unwrap();
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (1, Some("timeout")),
            "{args:?}: {out}"
        );
        assert!(
            took >= bound - Duration::from_millis(200) && took < bound + Duration::from_millis(1500),
            "{args:?}: {took:?}, want about {bound:?}"
        );
    }
}

/// #77 #9: `create`'s POST and polls are bounded by its wait: a short call time ends with the id (`starting`), never
/// after it with nothing.
#[test]
fn create_never_outlives_its_wait() {
    let m = mock(|method, path, _| match (method, path) {
        ("POST", "/v1/sandboxes") => (201, json!({"id": "sbx_slow", "state": "starting"}).to_string()),
        ("GET", "/v1/sandboxes/sbx_slow") => {
            std::thread::sleep(Duration::from_millis(400));
            ok(json!({"id": "sbx_slow", "state": "starting"}))
        }
        _ => err(404, "not_found", "?"),
    });
    let e = Env {
        create_wait: Duration::from_millis(900),
        ..env_for(&m.url())
    };
    let t = Instant::now();
    let (code, out, _) = cli(&e, &["create", "--image", "default", "--thread", "t"], b"");
    assert_eq!(
        (code, j(&out)),
        (0, json!({"id": "sbx_slow", "state": "starting"}))
    );
    assert!(t.elapsed() < Duration::from_millis(1300), "{:?}", t.elapsed());
    // Nothing left of the wait before the POST: a timeout, and nothing was created.
    let e = Env {
        create_wait: Duration::from_millis(50),
        ..env_for(&m.url())
    };
    let n = m.calls().len();
    let (code, out, _) = cli(&e, &["create", "--image", "default", "--thread", "t"], b"");
    assert_eq!(
        (code, j(&out)["error"]["code"].as_str()),
        (1, Some("timeout")),
        "{out}"
    );
    assert_eq!(m.calls().len(), n, "no POST");
}

#[test]
fn count_list_status_destroy_stop_kill() {
    let m = mock(|method, path, _| match (method, path) {
        ("GET", "/v1/sandboxes/count") => ok(json!({"active": 3})),
        ("GET", p) if p.starts_with("/v1/sandboxes?") => {
            if p.contains("cursor=c1") {
                ok(json!({"sandboxes": [], "next": null}))
            } else {
                ok(json!({"sandboxes": [
                    {"id": "sbx_a", "state": "running", "thread": "thr_1", "project": "prj_1", "image": "generic",
                     "up_s": 12, "cpu": 4, "vcpu": 4, "ram_gb": 8.0, "mem_gb": 8.0, "disk_gb": 32, "error": null},
                    {"id": "sbx_b", "state": "stopped", "thread": "thr_2", "project": null, "image": "generic",
                     "up_s": 0, "vcpu": 2, "mem_gb": 1.5},
                    {"id": "sbx_c", "state": "starting", "thread": "thr_3", "project": null, "image": "w",
                     "up_s": 1, "vcpu": 2, "mem_gb": 1.5}
                ], "next": "c1"}))
            }
        }
        ("GET", "/v1/sandboxes/sbx_run") => ok(json!({"id": "sbx_run", "state": "running"})),
        ("GET", "/v1/sandboxes/sbx_stopping") => ok(json!({"id": "sbx_stopping", "state": "stopping"})),
        ("GET", "/v1/sandboxes/sbx_failed") => ok(json!({"id": "sbx_failed", "state": "failed"})),
        ("GET", "/v1/sandboxes/sbx_starting") => ok(json!({"id": "sbx_starting", "state": "starting"})),
        ("DELETE", _) => ok(json!({"id": "x", "state": "destroyed"})),
        ("POST", "/v1/sandboxes/sbx_gone/kill") | ("POST", "/v1/sandboxes/sbx_gone/stop") => {
            err(404, "not_found", "no sandbox")
        }
        ("POST", p) if p.ends_with("/stop") || p.ends_with("/kill") => {
            ok(json!({"id": "x", "state": "stopped"}))
        }
        _ => err(404, "not_found", "no sandbox sbx_x"),
    });
    let e = env_for(&m.url());
    assert_eq!(j(&cli(&e, &["count"], b"").1), json!({"active": 3}));
    let (code, out, _) = cli(&e, &["list"], b"");
    assert_eq!(code, 0);
    assert_eq!(
        j(&out),
        json!({"sandboxes": [
            {"id": "sbx_a", "thread": "thr_1", "project": "prj_1", "image": "generic", "up_s": 12, "vcpu": 4, "mem_gb": 8},
            {"id": "sbx_c", "thread": "thr_3", "image": "w", "up_s": 1, "vcpu": 2, "mem_gb": 1.5}
        ], "next": "c1"})
    );
    assert_eq!(
        j(&cli(&e, &["list", "--cursor", "c1"], b"").1),
        json!({"sandboxes": [], "next": null})
    );
    assert!(m
        .calls()
        .iter()
        .any(|(_, p, _)| p == "/v1/sandboxes?limit=100&cursor=c1"));
    for (id, want) in [
        ("sbx_run", "running"),
        ("sbx_stopping", "running"),
        ("sbx_failed", "stopped"),
        ("sbx_starting", "starting"),
    ] {
        assert_eq!(
            j(&cli(&e, &["status", "--", id], b"").1),
            json!({"id": id, "state": want})
        );
    }
    let (code, out, _) = cli(&e, &["status", "--", "sbx_nope"], b"");
    assert_eq!((code, j(&out)["error"]["code"].as_str()), (1, Some("not_found")));
    for _ in 0..2 {
        assert_eq!(
            j(&cli(&e, &["destroy", "--", "sbx_run"], b"").1),
            json!({"id": "sbx_run", "state": "destroyed"})
        );
    }
    assert_eq!(
        j(&cli(&e, &["stop", "--", "sbx_run"], b"").1),
        json!({"id": "sbx_run", "state": "stopped"})
    );
    assert_eq!(
        j(&cli(&e, &["kill", "--", "sbx_gone"], b"").1),
        json!({"id": "sbx_gone", "state": "stopped"})
    );
    let (code, out, _) = cli(&e, &["stop", "--", "sbx_gone"], b"");
    assert_eq!((code, j(&out)["error"]["code"].as_str()), (1, Some("not_found")));
    // Every request carried the bearer token.
    assert!(m
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|(_, _, _, a)| a == &format!("Bearer {TOKEN}")));
}

#[test]
fn create_waits_for_running_and_maps_refusals() {
    let polls = Arc::new(Mutex::new(0u32));
    let p2 = polls.clone();
    let m = mock(move |method, path, body| match (method, path) {
        ("POST", "/v1/sandboxes") => {
            let b: Value = serde_json::from_str(body).unwrap();
            match b["thread"].as_str().unwrap() {
                "full" => err(503, "capacity_exhausted", "max concurrent VMs reached (16/16)"),
                "paused" => err(503, "provider_paused", "home-sandboxd is paused by operator"),
                "nobase" => err(400, "unknown_image", "unknown image nobase"),
                _ if b["warm_only"] == true && b["image"] == "generic" => {
                    err(400, "unknown_image", "unknown warm base generic")
                }
                "badlabel" => err(400, "bad_request", "thread must be 1..=128 of [A-Za-z0-9._:-]"),
                "fails" => (201, json!({"id": "sbx_fail", "state": "starting"}).to_string()),
                "slow" => (201, json!({"id": "sbx_slow", "state": "starting"}).to_string()),
                _ => (201, json!({"id": "sbx_new", "state": "starting"}).to_string()),
            }
        }
        ("GET", "/v1/sandboxes/sbx_new") => {
            let mut n = p2.lock().unwrap();
            *n += 1;
            ok(json!({"id": "sbx_new", "state": if *n >= 3 { "running" } else { "starting" }}))
        }
        ("GET", "/v1/sandboxes/sbx_slow") => ok(json!({"id": "sbx_slow", "state": "starting"})),
        ("GET", "/v1/sandboxes/sbx_fail") => {
            ok(json!({"id": "sbx_fail", "state": "failed", "error": "VM exited during boot"}))
        }
        ("DELETE", _) => ok(json!({"state": "destroyed"})),
        _ => err(404, "not_found", "?"),
    });
    let e = env_for(&m.url());
    let (code, out, _) = cli(
        &e,
        &[
            "create",
            "--image",
            "default",
            "--thread",
            "thr_1",
            "--project",
            "prj_1",
            "--ttl",
            "5",
            "--inbound",
            "open",
            "--isolated",
        ],
        b"",
    );
    assert_eq!((code, j(&out)), (0, json!({"id": "sbx_new", "state": "running"})));
    let sent: Value = serde_json::from_str(&m.calls()[0].2).unwrap();
    assert_eq!(
        sent,
        json!({"image": "generic", "thread": "thr_1", "project": "prj_1", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16,
            "ttl_s": 60, "inbound": "open", "isolated": true, "isolate_scrub_extra": [".pill"],
            "isolate_preserve": [".pill/bin"]}),
        "--ttl is clamped to home-sandboxd's 60..=86400"
    );
    let (code, out, _) = cli(
        &e,
        &[
            "create",
            "--image",
            "default",
            "--thread",
            "t",
            "--from",
            "pill-base",
        ],
        b"",
    );
    assert_eq!(code, 0, "{out}");
    let sent: Value =
        serde_json::from_str(&m.calls().iter().rev().find(|c| c.0 == "POST").unwrap().2).unwrap();
    assert_eq!(
        sent,
        json!({"image": "pill-base", "thread": "t", "warm_only": true})
    );
    // #77 #15: `--from` names warm bases only; an EROFS base of that name is `not_found`, never booted.
    let (code, out, _) = cli(
        &e,
        &[
            "create", "--image", "default", "--thread", "t", "--from", "generic",
        ],
        b"",
    );
    assert_eq!(
        (code, j(&out)["error"]["code"].as_str()),
        (1, Some("not_found")),
        "{out}"
    );
    for (thread, exit, code) in [
        ("full", 1, "capacity_exhausted"),
        ("paused", 1, "provider_paused"),
        ("nobase", 1, "not_found"),
        ("badlabel", 2, "invalid_input"),
        ("fails", 1, "create_failed"),
    ] {
        let t = Instant::now();
        let (c, out, _) = cli(&e, &["create", "--image", "default", "--thread", thread], b"");
        assert_eq!(
            (c, j(&out)["error"]["code"].as_str()),
            (exit, Some(code)),
            "{thread}: {out}"
        );
        if thread != "fails" {
            assert!(t.elapsed() < Duration::from_millis(500), "{thread}: refused fast");
        }
    }
    assert!(
        m.calls()
            .iter()
            .any(|(mth, p, _)| mth == "DELETE" && p == "/v1/sandboxes/sbx_fail"),
        "a failed boot is cleaned up"
    );
    // Still starting when the wait is over: `starting`, exit 0.
    let e = Env {
        create_wait: Duration::from_millis(200),
        ..env_for(&m.url())
    };
    assert_eq!(
        j(&cli(&e, &["create", "--image", "default", "--thread", "slow"], b"").1),
        json!({"id": "sbx_slow", "state": "starting"})
    );
}

#[test]
fn resume_walks_the_state_machine() {
    let looks = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = looks.clone();
    let m = mock(move |method, path, _| {
        let id = path
            .trim_start_matches("/v1/sandboxes/")
            .trim_end_matches("/resume");
        let n = l2.lock().unwrap().iter().filter(|p| *p == path).count();
        l2.lock().unwrap().push(path.to_string());
        match (method, id) {
            ("GET", "sbx_run") => ok(json!({"state": "running"})),
            // stopped -> 202 -> starting -> running
            ("GET", "sbx_stopped") => {
                ok(json!({"state": match n { 0 => "stopped", 1 => "starting", _ => "running" }}))
            }
            ("POST", "sbx_stopped") => (202, json!({"state": "starting"}).to_string()),
            // stopping, stopping, then stopped: waited out, then woken
            ("GET", "sbx_stopping") => ok(
                json!({"state": match n { 0 | 1 => "stopping", 2 => "stopped", 3 => "starting", _ => "running" }}),
            ),
            ("POST", "sbx_stopping") => (202, json!({"state": "starting"}).to_string()),
            ("GET", "sbx_never") => ok(json!({"state": "stopping"})),
            ("GET", "sbx_slow") => ok(json!({"state": if n == 0 { "stopped" } else { "starting" }})),
            ("POST", "sbx_slow") => (202, json!({"state": "starting"}).to_string()),
            ("GET", "sbx_crash") => ok(
                json!({"state": if n == 0 { "stopped" } else { "failed" }, "error": "VM exited during boot"}),
            ),
            ("POST", "sbx_crash") => (202, json!({"state": "starting"}).to_string()),
            ("GET", "sbx_expired") | ("GET", "sbx_unknown") => err(404, "not_found", "no sandbox"),
            ("POST", "sbx_expired") => err(409, "snapshot_expired", "reaped"),
            ("POST", "sbx_unknown") => err(404, "not_found", "no sandbox"),
            // Phase 5 P1: still `stopped` on GET, but its EROFS base was replaced: passed on as `snapshot_expired`.
            ("GET", "sbx_rebased") => ok(json!({"state": "stopped"})),
            ("POST", "sbx_rebased") => err(409, "snapshot_expired", "base image generic was replaced"),
            ("GET", "sbx_full") => ok(json!({"state": "stopped"})),
            ("POST", "sbx_full") => err(503, "capacity_exhausted", "max concurrent VMs reached"),
            ("GET", "sbx_paused") => ok(json!({"state": "stopped"})),
            ("POST", "sbx_paused") => err(503, "provider_paused", "home-sandboxd is paused by operator"),
            // #431 PE-1: home-sandboxd answers a failed row `409 snapshot_expired` with its error.
            ("GET", "sbx_failed") => ok(json!({"state": "failed"})),
            ("POST", "sbx_failed") => err(409, "snapshot_expired", "VM exited during boot"),
            // Woken, then back to `stopped` (a concurrent stop or kill): its upper is still good, never expired.
            ("GET", "sbx_stopped_again") => ok(json!({"state": "stopped"})),
            ("POST", "sbx_stopped_again") => (202, json!({"state": "starting"}).to_string()),
            _ => err(500, "internal", "?"),
        }
    });
    let e = env_for(&m.url());
    let r = |id: &str| cli(&e, &["resume", "--", id], b"");
    assert_eq!(j(&r("sbx_run").1), json!({"id": "sbx_run", "state": "running"}));
    assert_eq!(
        j(&r("sbx_stopped").1),
        json!({"id": "sbx_stopped", "state": "running"})
    );
    assert_eq!(
        j(&r("sbx_stopping").1),
        json!({"id": "sbx_stopping", "state": "running"})
    );
    let woke = looks
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/v1/sandboxes/sbx_stopping/resume")
        .count();
    assert_eq!(woke, 1, "woken once, after its stop");
    for (id, code, says) in [
        ("sbx_never", "sandbox_stopping", ""),
        // #431 PE-1: woken, then failed: terminal, so snapshot_expired, with the daemon's reason.
        ("sbx_crash", "snapshot_expired", "VM exited during boot"),
        ("sbx_expired", "snapshot_expired", ""),
        ("sbx_rebased", "snapshot_expired", ""),
        ("sbx_unknown", "not_found", ""),
        ("sbx_full", "capacity_exhausted", ""),
        ("sbx_paused", "provider_paused", ""),
        ("sbx_failed", "snapshot_expired", "VM exited during boot"),
        // Woken, then stopped again: never expired.
        ("sbx_stopped_again", "resume_failed", "it is stopped"),
    ] {
        let (c, out, _) = r(id);
        let v = j(&out);
        assert_eq!((c, v["error"]["code"].as_str()), (1, Some(code)), "{id}: {out}");
        assert!(
            v["error"]["message"].as_str().unwrap_or("").contains(says),
            "{id}: {out}"
        );
    }
    let e = Env {
        resume_wait: Duration::from_millis(300),
        ..env_for(&m.url())
    };
    assert_eq!(
        j(&cli(&e, &["resume", "--", "sbx_slow"], b"").1),
        json!({"id": "sbx_slow", "state": "starting"}),
        "still waking when the time is up"
    );
}

#[test]
fn warm_bases() {
    let m = mock(|method, path, body| match (method, path) {
        ("GET", p) if p.starts_with("/v1/warm-bases?") => ok(json!({"bases": [
            {"name": "pill-base", "base_image": "pill-rust", "gb": 0.14, "saved_at": 1_795_600_800, "logical_bytes": 1}
        ], "next": null})),
        ("POST", "/v1/warm-bases") => {
            let b: Value = serde_json::from_str(body).unwrap();
            assert_eq!(b["replace"], true);
            match b["name"].as_str().unwrap() {
                "busy" => err(
                    409,
                    "conflict",
                    "warm base busy is being restored; retry in a moment",
                ),
                "broken" => err(502, "agent_unavailable", "the guest did not freeze its upper"),
                "huge" => err(507, "insufficient_storage", "over the snapshot budget"),
                "slow" => (1, String::new()),
                n => (
                    201,
                    json!({"name": n, "compressed_bytes": 150_000_000u64, "state": "running"}).to_string(),
                ),
            }
        }
        ("DELETE", "/v1/warm-bases/gone") => {
            ok(json!({"name": "gone", "state": "deleted", "existed": false}))
        }
        ("DELETE", "/v1/warm-bases/busy") => err(409, "conflict", "being restored"),
        ("DELETE", p) => ok(json!({"name": p, "state": "deleted", "existed": true})),
        _ => err(404, "not_found", "?"),
    });
    let e = env_for(&m.url());
    assert_eq!(
        j(&cli(&e, &["warm", "list"], b"").1),
        json!({"bases": [{"name": "pill-base", "id": "pill-base", "gb": 0.14, "saved_at": 1_795_600_800_000i64, "state": "ready"}], "next": null})
    );
    let (code, out, _) = cli(&e, &["warm", "save", "--name", "pill-base", "--", "sbx_1"], b"");
    let v = j(&out);
    assert_eq!(
        (code, &v["name"], &v["id"], &v["gb"]),
        (0, &json!("pill-base"), &json!("pill-base"), &json!(0.14))
    );
    assert!(v["saved_at"].as_i64().unwrap() > 1_700_000_000_000);
    for (name, code) in [
        ("busy", "conflict"),
        ("broken", "save_failed"),
        ("huge", "save_failed"),
    ] {
        let (c, out, _) = cli(&e, &["warm", "save", "--name", name, "--", "sbx_1"], b"");
        assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some(code)), "{name}");
    }
    let e2 = Env {
        save_wait: Duration::from_millis(300),
        ..env_for(&m.url())
    };
    let (c, out, _) = cli(&e2, &["warm", "save", "--name", "slow", "--", "sbx_1"], b"");
    assert_eq!(
        (c, j(&out)["error"]["code"].as_str()),
        (1, Some("timeout")),
        "{out}"
    );
    assert_eq!(
        j(&cli(&e, &["warm", "delete", "--name", "pill-base"], b"").1),
        json!({"name": "pill-base", "deleted": true})
    );
    assert_eq!(
        j(&cli(&e, &["warm", "delete", "--id", "pill-base"], b"").1),
        json!({"name": "pill-base", "deleted": true})
    );
    let (c, out, _) = cli(&e, &["warm", "delete", "--name", "gone"], b"");
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("not_found")));
    let (c, out, _) = cli(&e, &["warm", "delete", "--name", "busy"], b"");
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("conflict")));
}

#[test]
fn endpoints_are_private_unless_asked_and_never_leak_their_key() {
    let m = mock(|method, path, body| {
        assert_eq!(method, "POST");
        let b: Value = serde_json::from_str(body).unwrap();
        let port = b["port"].as_u64().unwrap();
        let public = b["public"].as_bool().unwrap();
        match path {
            "/v1/sandboxes/sbx_1/endpoints" if public => {
                ok(json!({"url": "https://h.ts.net:18443", "port": port, "public": true, "private": false}))
            }
            "/v1/sandboxes/sbx_1/endpoints" => ok(
                json!({"url": format!("https://h.ts.net:7443/?_token=k3y{port}"), "port": port, "public": false, "private": true}),
            ),
            "/v1/sandboxes/sbx_liar/endpoints" => {
                ok(json!({"url": "https://h.ts.net:7443/", "port": port, "public": false, "private": true}))
            }
            "/v1/sandboxes/sbx_http/endpoints" => {
                ok(json!({"url": "http://h:7443/?_token=k", "private": true}))
            }
            "/v1/sandboxes/sbx_home/endpoints" => err(
                403,
                "inbound_closed",
                "sandbox inbound is home-only; see https://h:7443/?_token=leakme",
            ),
            _ => err(404, "not_found", "no sandbox"),
        }
    });
    let e = env_for(&m.url());
    let (code, out, err_out) = cli(&e, &["endpoint", "--", "sbx_1", "--port", "41932"], b"");
    assert_eq!(
        (code, j(&out)),
        (
            0,
            json!({"url": "https://h.ts.net:7443/?_token=k3y41932", "port": 41932, "public": false,
                "lifetime": "until_stopped"})
        )
    );
    assert!(err_out.is_empty(), "the URL is on stdout alone");
    // Options before `--` too.
    let (code, out, _) = cli(&e, &["endpoint", "--port", "41932", "--", "sbx_1"], b"");
    assert_eq!(
        (code, j(&out)["url"].as_str()),
        (0, Some("https://h.ts.net:7443/?_token=k3y41932"))
    );
    assert_eq!(
        j(&cli(
            &e,
            &["endpoint", "--", "sbx_1", "--port", "3000", "--public"],
            b""
        )
        .1),
        json!({"url": "https://h.ts.net:18443", "port": 3000, "public": true, "lifetime": "until_stopped"})
    );
    let (c, out, _) = cli(&e, &["endpoint", "--", "sbx_liar", "--port", "80"], b"");
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("not_private")));
    assert!(
        !out.contains("https://"),
        "no URL printed for a port that is not private"
    );
    let (c, out, _) = cli(&e, &["endpoint", "--", "sbx_http", "--port", "80"], b"");
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("bad_answer")));
    let (c, out, _) = cli(
        &e,
        &["endpoint", "--", "sbx_home", "--port", "80", "--public"],
        b"",
    );
    assert_eq!(
        (c, j(&out)["error"]["code"].as_str()),
        (1, Some("inbound_closed"))
    );
    assert!(
        !out.contains("leakme") && out.contains("_token=[redacted]"),
        "{out}"
    );
}

/// v1.4: `endpoint` passes home-sandboxd's `lifetime` and `expires_at` on. An older daemon gives neither
/// (`until_stopped`); anything but a short word and a positive whole number is a `bad_answer`, without the URL.
#[test]
fn an_endpoint_reports_its_lifetime() {
    let given = Arc::new(Mutex::new(json!({})));
    let extra = given.clone();
    let m = mock(move |_, _, _| {
        let mut v =
            json!({"url": "https://h.test:7443/?_token=k3y", "port": 80, "public": false, "private": true});
        for (k, x) in extra.lock().unwrap().as_object().unwrap() {
            v[k] = x.clone();
        }
        ok(v)
    });
    let e = env_for(&m.url());
    let ask = |extra: Value| {
        *given.lock().unwrap() = extra;
        let (code, out, _) = cli(&e, &["endpoint", "--", "sbx_1", "--port", "80"], b"");
        (code, out)
    };
    let longest = "x".repeat(64);
    for (extra, lifetime, expires_at) in [
        (json!({}), "until_stopped", None),
        (json!({"lifetime": "until_stopped"}), "until_stopped", None),
        (
            json!({"lifetime": "fixed", "expires_at": 1_800_000_000u64}),
            "fixed",
            Some(1_800_000_000u64),
        ),
        (json!({"expires_at": 1}), "until_stopped", Some(1)),
        (
            json!({"lifetime": longest, "expires_at": null}),
            longest.as_str(),
            None,
        ),
    ] {
        let (code, out) = ask(extra.clone());
        let mut want = json!({"url": "https://h.test:7443/?_token=k3y", "port": 80, "public": false, "lifetime": lifetime});
        if let Some(t) = expires_at {
            want["expires_at"] = t.into();
        }
        assert_eq!((code, j(&out)), (0, want), "{extra}");
    }
    for bad in [
        json!({"lifetime": null}),
        json!({"lifetime": 1}),
        json!({"lifetime": ""}),
        json!({"lifetime": "until stopped"}),
        json!({"lifetime": "a\nb"}),
        json!({"lifetime": "é"}),
        json!({"lifetime": "x".repeat(65)}),
        json!({"expires_at": 0}),
        json!({"expires_at": -1}),
        json!({"expires_at": 1.5}),
        json!({"expires_at": "1800000000"}),
    ] {
        let (code, out) = ask(bad.clone());
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (1, Some("bad_answer")),
            "{bad}: {out}"
        );
        assert!(!out.contains("k3y"), "{out}");
    }
}

/// v1.4 `endpoint-revoke`: one `DELETE` for exactly the port and visibility named, `was_open` passed on, a daemon that
/// does not confirm is a `bad_answer`, and no error shows a URL key.
#[test]
fn endpoint_revoke_revokes_one_port_and_reports_whether_it_was_open() {
    let m = mock(|method, path, _| {
        assert_eq!(method, "DELETE");
        let revoked = |port: u16, public: bool, was_open: bool| {
            ok(json!({"port": port, "public": public, "revoked": true, "was_open": was_open}))
        };
        match path {
            "/v1/sandboxes/sbx_1/endpoints/8931" => revoked(8931, false, true),
            "/v1/sandboxes/sbx_1/endpoints/8931?public=true" => revoked(8931, true, false),
            "/v1/sandboxes/a%2Fb/endpoints/80" => revoked(80, false, false),
            "/v1/sandboxes/sbx_1/endpoints/1" => ok(json!({"port": 1, "public": false})),
            "/v1/sandboxes/sbx_1/endpoints/2" => ok(json!({"revoked": false, "was_open": true})),
            "/v1/sandboxes/sbx_1/endpoints/3" => ok(json!({"revoked": true})),
            "/v1/sandboxes/sbx_1/endpoints/4" => ok(json!({"revoked": "true", "was_open": true})),
            "/v1/sandboxes/sbx_1/endpoints/5" => ok(json!({"revoked": true, "was_open": 1})),
            "/v1/sandboxes/sbx_1/endpoints/6" => ok(json!([])),
            "/v1/sandboxes/sbx_1/endpoints/7" => (200, "revoked".into()),
            "/v1/sandboxes/sbx_1/endpoints/9" => err(
                500,
                "internal",
                &format!("{TOKEN} at https://h:7443/?_token=leakme and %5Ftoken%3Dleakme2"),
            ),
            _ => err(
                404,
                "not_found",
                "no sandbox sbx_gone (https://h:7443/?_token=leakme)",
            ),
        }
    });
    let e = env_for(&m.url());
    let private = json!({"port": 8931, "public": false, "revoked": true, "was_open": true});
    let public = json!({"port": 8931, "public": true, "revoked": true, "was_open": false});
    for (args, want) in [
        (
            &["endpoint-revoke", "--", "sbx_1", "--port", "8931"][..],
            &private,
        ),
        (&["endpoint-revoke", "--port", "8931", "--", "sbx_1"], &private),
        (
            &["endpoint-revoke", "--", "sbx_1", "--port", "8931", "--public"],
            &public,
        ),
        (
            &["endpoint-revoke", "--public", "--port", "8931", "--", "sbx_1"],
            &public,
        ),
        (
            &["endpoint-revoke", "--public", "--", "sbx_1", "--port", "8931"],
            &public,
        ),
        (
            &["endpoint-revoke", "--", "a/b", "--port", "80"],
            &json!({"port": 80, "public": false, "revoked": true, "was_open": false}),
        ),
    ] {
        let (code, out, err_out) = cli(&e, args, b"");
        assert_eq!((code, &j(&out), err_out.as_str()), (0, want, ""), "{args:?}");
    }
    assert!(m.calls().iter().all(|(_, _, body)| body.is_empty()), "no body");
    for port in ["1", "2", "3", "4", "5", "6", "7"] {
        let (code, out, _) = cli(&e, &["endpoint-revoke", "--", "sbx_1", "--port", port], b"");
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (1, Some("bad_answer")),
            "{port}: {out}"
        );
    }
    for (id, port, want) in [("sbx_1", "9", "internal"), ("sbx_gone", "80", "not_found")] {
        let (code, out, _) = cli(&e, &["endpoint-revoke", "--", id, "--port", port], b"");
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (1, Some(want)),
            "{out}"
        );
        assert!(
            !out.contains("leakme") && !out.contains(TOKEN) && out.contains("[redacted]"),
            "{out}"
        );
    }
    // Refused before anything is sent.
    let sent = m.calls().len();
    for port in ["0", "70000", "abc", "+80", "-1", ""] {
        let (code, out, _) = cli(&e, &["endpoint-revoke", "--", "sbx_1", "--port", port], b"");
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (2, Some("invalid_input")),
            "{port}: {out}"
        );
    }
    for args in [
        &["endpoint-revoke", "--port", "80"][..],
        &["endpoint-revoke", "--"],
        &["endpoint-revoke", "--", "sbx_1"],
        &["endpoint-revoke", "--", "sbx_1", "--port", "80", "--port", "81"],
        &["endpoint-revoke", "--", "sbx_1", "--port", "80", "--force", "1"],
    ] {
        let (code, out, _) = cli(&e, args, b"");
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (2, Some("bad_args")),
            "{args:?}: {out}"
        );
    }
    assert_eq!(m.calls().len(), sent);
}

#[test]
fn secrets_never_reach_any_output() {
    let m = mock(|_, _, _| {
        err(
            500,
            "internal",
            &format!("db says Bearer {TOKEN} and https://x/?_TOKEN=abc"),
        )
    });
    let e = env_for(&m.url());
    let (c, out, _) = cli(&e, &["count"], b"");
    assert_eq!(c, 1);
    assert!(
        !out.contains(TOKEN) && out.contains("[redacted]") && !out.contains("abc"),
        "{out}"
    );
    // The packed credential and the token inside it.
    let packed = format!(r#"{{"url":"{}","token":"{TOKEN}"}}"#, m.url());
    let e = Env {
        credential: Some(packed.clone()),
        ..env_for(&m.url())
    };
    let (_, out, _) = cli(&e, &["count"], b"");
    assert!(!out.contains(&packed) && !out.contains(TOKEN));
}

fn tar_of(entries: &[(&str, &[u8])], link: Option<(&str, &str)>) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        // Raw names (`..` too): the builder's own checks are bypassed on purpose.
        let raw = h.as_old_mut();
        raw.name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        b.append(&h, *data).unwrap();
    }
    if let Some((name, target)) = link {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
        h.set_cksum();
        b.append(&h, &[][..]).unwrap();
    }
    b.into_inner().unwrap()
}

/// Step 3 F17: a sync unpacks at most Pill's own 2 GiB unless asked otherwise, and never past 8 GiB.
#[test]
fn the_sync_cap_is_pills_2_gib() {
    assert_eq!(untar::MAX_BYTES, 2 << 30);
    assert_eq!(untar::max_bytes(None), 2 << 30);
    assert_eq!(untar::max_bytes(Some(" 1048576 ")), 1 << 20);
    assert_eq!(untar::max_bytes(Some("8589934592")), 8 << 30);
    for bad in ["0", "8589934593", "-1", "lots", ""] {
        assert_eq!(untar::max_bytes(Some(bad)), 2 << 30, "{bad}");
    }
}

#[test]
fn sync_unpacks_safely() {
    let good = hex(&tar_of(
        &[("./src/main.rs", b"fn main() {}\n"), ("./README", b"hi")],
        Some(("./out", "/etc")),
    ));
    let evil = hex(&tar_of(&[("../evil", b"x")], None));
    let gz = {
        let raw = tar_of(&[("./a.txt", b"gzipped")], None);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&raw).unwrap();
        hex(&enc.finish().unwrap())
    };
    let m = mock(move |_, path, body| {
        assert_eq!(body, "{}");
        match path {
            "/v1/sandboxes/sbx_good/sync" => (0, good.clone()),
            "/v1/sandboxes/sbx_evil/sync" => (0, evil.clone()),
            "/v1/sandboxes/sbx_gz/sync" => (0, gz.clone()),
            _ => err(409, "conflict", "sandbox sbx_x is stopped"),
        }
    });
    let e = env_for(&m.url());
    let d = tempfile::tempdir().unwrap();
    let to = d.path().join("work");
    let (c, out, _) = cli(&e, &["sync", "--to", to.to_str().unwrap(), "--", "sbx_good"], b"");
    assert_eq!(c, 0, "{out}");
    let v = j(&out);
    assert_eq!(
        (v["bytes"].as_u64(), v["files"].as_u64(), v["skipped"].as_u64()),
        (Some(15), Some(2), Some(1))
    );
    assert_eq!(
        std::fs::read_to_string(to.join("src/main.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert!(!to.join("out").exists(), "a link out of the folder is never made");
    let to2 = d.path().join("w2");
    let (c, out, _) = cli(
        &e,
        &["sync", "--to", to2.to_str().unwrap(), "--", "sbx_evil"],
        b"",
    );
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("sync_failed")));
    assert!(!d.path().join("evil").exists());
    let (c, _, _) = cli(&e, &["sync", "--to", to2.to_str().unwrap(), "--", "sbx_gz"], b"");
    assert_eq!(c, 0);
    assert_eq!(std::fs::read_to_string(to2.join("a.txt")).unwrap(), "gzipped");
    let (c, out, _) = cli(&e, &["sync", "--to", to2.to_str().unwrap(), "--", "sbx_off"], b"");
    assert_eq!((c, j(&out)["error"]["code"].as_str()), (1, Some("conflict")));
}

#[test]
fn exec_streams_stdin_stdout_stderr_and_the_exit_code() {
    let m = mock(|_, _, _| err(409, "conflict", "sandbox sbx_off is stopped"));
    let e = env_for(&m.url());
    let (c, out, err_out) = cli(
        &e,
        &["exec", "--", "sbx_1", "sh", "-c", "cat; echo err >&2; exit 7"],
        b"hello \x00\xff",
    );
    assert_eq!(c, 7);
    assert_eq!(
        out.as_bytes(),
        "hello \u{0}\u{FFFD}".as_bytes(),
        "bytes pass through (lossy only in this check)"
    );
    assert_eq!(err_out, "err\n");
    let ws = m
        .seen
        .lock()
        .unwrap()
        .iter()
        .find(|s| s.0 == "WS")
        .cloned()
        .unwrap();
    assert_eq!(ws.3, format!("Bearer {TOKEN}"));
    let start: Value = serde_json::from_str(&ws.2).unwrap();
    assert_eq!(
        start["cmd"],
        json!([
            "/bin/sh",
            "-c",
            "mkdir -p /workspace && cd /workspace && exec \"$@\"",
            "sh",
            "sh",
            "-c",
            "cat; echo err >&2; exit 7"
        ])
    );
    // The command's own output is scrubbed of the token too, even split across frames.
    let mut input = b"a ".to_vec();
    input.extend_from_slice(TOKEN.as_bytes());
    input.extend_from_slice(b" b");
    let (c, out, _) = cli(&e, &["exec", "--", "sbx_1", "cat"], &input);
    assert_eq!((c, out.as_str()), (7, "a [redacted] b"));
    // A guest error before the command started: JSON on stdout, exit 1.
    let (c, out, _) = cli(&e, &["exec", "--", "sbx_1", "bad"], b"");
    assert_eq!(
        (c, j(&out)["error"]["code"].as_str()),
        (1, Some("agent_unavailable"))
    );
    // Past its time: killed, 124.
    let e2 = Env {
        command: Duration::from_millis(300),
        ..env_for(&m.url())
    };
    let t = Instant::now();
    let (c, _, err_out) = cli(&e2, &["exec", "--", "sbx_1", "sleep", "100"], b"");
    assert_eq!(c, TIMED_OUT_EXIT);
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(err_out.contains("ran past"));
    let t = Instant::now();
    while !m
        .seen
        .lock()
        .unwrap()
        .iter()
        .any(|s| s.1 == "signal" && s.2 == "9")
    {
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "the command was never killed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// stdout that takes 100 ms over its first write: the mock has closed its socket long before the client reads on.
struct SlowStart {
    got: Vec<u8>,
}

impl Write for SlowStart {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.got.is_empty() {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.got.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `n` bytes of a repeating pattern, printable.
fn letters(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 23) as u8).collect()
}

/// The `os error 104` of a host across a WAN: home-sandboxd writes a fast command's output, exit and Close and closes
/// the socket at once. A client frame that arrives after that is answered with a reset, which drops whatever of the
/// output has not left yet. So with stdin at its end the EOF goes with the start frame, and nothing after it.
#[test]
fn an_eof_already_there_goes_with_the_start_frame() {
    use tungstenite::protocol::frame::coding::CloseCode;
    use tungstenite::Message;
    const LEN: usize = 512 << 10;
    for stdin in [None, Some(Vec::new())] {
        let what = if stdin.is_none() {
            "no stdin"
        } else {
            "an empty stdin"
        };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let e = env_for(&format!("http://{}", l.local_addr().unwrap()));
        let mock = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut ws = tungstenite::accept(s).unwrap();
            let start = ws.read().unwrap().into_text().unwrap().as_str().to_string();
            // The two came in one write if the EOF is there without waiting at all.
            ws.get_mut().set_nonblocking(true).unwrap();
            let next = ws.read();
            ws.get_mut().set_nonblocking(false).unwrap();
            for c in letters(LEN).chunks(1024) {
                if ws
                    .write(Message::Binary([&[1u8][..], c].concat().into()))
                    .is_err()
                {
                    break;
                }
            }
            let _ = ws.write(Message::Text(r#"{"type":"exit","code":0}"#.into()));
            let _ = ws.close(Some(tungstenite::protocol::CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            }));
            let _ = ws.flush();
            drop(ws);
            (start, next)
        });
        let (mut out, mut err) = (SlowStart { got: Vec::new() }, Vec::new());
        let mut io = exec::Io {
            stdin: stdin.map(|b| Box::new(Cursor::new(b)) as Box<dyn std::io::Read + Send>),
            out: &mut out,
            err: &mut err,
            signals: false,
        };
        let r = exec::exec(&e.api().unwrap(), &e, "sbx_1", &["true".to_string()], &mut io);
        drop(io);
        let (start, next) = mock.join().unwrap();
        let err = String::from_utf8_lossy(&err).into_owned();
        let code = r.unwrap_or_else(|f| {
            panic!(
                "{what}: {}: {} (after {} bytes)",
                f.code,
                f.message,
                out.got.len()
            )
        });
        assert_eq!((code, err.as_str()), (0, ""), "{what}");
        assert!(
            out.got == letters(LEN),
            "{what}: {} of {LEN} bytes",
            out.got.len()
        );
        assert!(j(&start)["cmd"].is_array(), "{what}: {start}");
        match next {
            Ok(Message::Text(t)) => assert_eq!(j(t.as_str()), json!({"type": "eof"}), "{what}"),
            other => panic!("{what}: no EOF with the start frame: {other:?}"),
        }
    }
}

/// A pause in milliseconds, then some bytes.
type Piece = (u64, Vec<u8>);

/// stdin in pieces, each after its pause.
struct Pieces(std::collections::VecDeque<Piece>);

impl std::io::Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((pause, mut piece)) = self.0.pop_front() else {
            return Ok(0);
        };
        std::thread::sleep(Duration::from_millis(pause));
        let n = piece.len().min(buf.len());
        buf[..n].copy_from_slice(&piece[..n]);
        if n < piece.len() {
            self.0.push_front((0, piece.split_off(n)));
        }
        Ok(n)
    }
}

/// Whether the first chunk is there before the start frame or comes long after it, all of stdin arrives, in order, and
/// then the EOF (the mock echoes until it, then exits 7).
#[test]
fn stdin_arrives_whole_and_in_order_whenever_it_starts() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    let all = letters(1 << 20);
    let cases: [(&str, Vec<Piece>); 6] = [
        ("at once", vec![(0, b"small".to_vec())]),
        ("at once, more than the queue holds", vec![(0, all)]),
        (
            "at once, then slowly",
            vec![
                (0, b"one ".to_vec()),
                (60, b"two ".to_vec()),
                (60, b"three".to_vec()),
            ],
        ),
        ("late", vec![(60, b"one ".to_vec()), (60, b"two".to_vec())]),
        (
            "late, then at once",
            vec![(60, b"one ".to_vec()), (0, b"two".to_vec())],
        ),
        (
            "within the start frame's wait",
            vec![(2, b"one ".to_vec()), (3, b"two".to_vec())],
        ),
    ];
    for (what, pieces) in cases {
        let want: Vec<u8> = pieces.iter().flat_map(|(_, p)| p.clone()).collect();
        let (c, out, err) = cli_with(
            &e,
            &["exec", "--", "sbx_1", "cat"],
            Box::new(Pieces(pieces.into())),
        );
        assert_eq!((c, err.as_str()), (7, "err\n"), "{what}");
        assert!(
            out.as_bytes() == want,
            "{what}: {} of {} bytes",
            out.len(),
            want.len()
        );
    }
}

/// A start frame longer than tungstenite's write buffer (128 KiB) is written in parts; the EOF still follows it.
#[test]
fn an_eof_follows_a_long_start_frame() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let arg = "x".repeat(300 << 10);
    let (c, out, err) = cli(&env_for(&m.url()), &["exec", "--", "sbx_1", "true", &arg], b"");
    assert_eq!((c, out.as_str(), err.as_str()), (7, "", "err\n"));
    let start = m.calls().into_iter().find(|c| c.0 == "WS").unwrap().2;
    assert_eq!(j(&start)["cmd"][5], json!(arg));
}

/// #77 #11: output the scrubbers still hold back is written out when the session ends without an exit code.
#[test]
fn exec_output_held_back_by_the_scrubber_survives_a_lost_session() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    // A Close frame is `agent_lost`; a connection dropped without one is `exec_failed`.
    for (how, want) in [("dies", "agent_lost"), ("drops", "exec_failed")] {
        let (code, out, err) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", how], b"");
        assert_eq!(code, 1, "{how}: {out}");
        assert!(out.starts_with("last words\n"), "{how}: {out:?}");
        assert!(err.starts_with("oops"), "{how}: {err:?}");
        let tail = out.trim_start_matches("last words\n");
        let code = j(tail)["error"]["code"].as_str().unwrap().to_string();
        assert_eq!(code, want, "{how}: {out}");
        // Stderr says why too, on a line of its own after the command's own.
        assert!(
            err.contains(&format!("\npill-sandbox-home: {code}: ")),
            "{how}: {err:?}"
        );
    }
}

/// A session lost mid-line: the JSON error on stdout still starts a line of its own (glued onto the cut-off output it
/// would be no JSON at all), and stderr names the same error.
#[test]
fn a_session_lost_mid_line_keeps_its_json_error_on_a_line_of_its_own() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    for (how, want) in [("cut-dies", "agent_lost"), ("cut-drops", "exec_failed")] {
        let (c, out, err) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", how], b"");
        assert_eq!(c, 1, "{how}: {out}");
        let (head, tail) = out
            .split_once('\n')
            .unwrap_or_else(|| panic!("{how}: no line break before the error: {out:?}"));
        assert_eq!(head, "half a li", "{how}: {out:?}");
        assert!(
            tail.ends_with('\n') && tail.matches('\n').count() == 1,
            "{how}: {out:?}"
        );
        let code = j(tail)["error"]["code"].as_str().unwrap().to_string();
        assert_eq!(code, want, "{how}: {out}");
        assert!(
            err.contains(&format!("\npill-sandbox-home: {code}: ")),
            "{how}: {err:?}"
        );
    }
    // A server Close frame without a code is told apart from a dropped connection.
    let (_, out, _) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", "cut-dies"], b"");
    let tail = out.split_once('\n').unwrap().1;
    assert_eq!(j(tail)["error"]["code"], "agent_lost");
    assert_eq!(
        j(tail)["error"]["message"],
        "home-sandboxd closed the exec without an exit code",
        "{out}"
    );
    // An error before any output is still exactly one JSON line, with no line break before it, and nothing on stderr.
    let (c, out, err) = cli(&e, &["exec", "--", "sbx_1", "bad"], b"");
    assert_eq!(c, 1);
    assert!(
        !out.starts_with('\n') && out.matches('\n').count() == 1,
        "{out:?}"
    );
    assert_eq!(j(&out)["error"]["code"], "agent_unavailable");
    assert!(err.is_empty(), "{err:?}");
    // A command whose own output ends mid-line and exits normally is passed on unchanged.
    let (c, out, _) = cli(&e, &["exec", "--", "sbx_1", "cat"], b"no newline");
    assert_eq!((c, out.as_str()), (7, "no newline"));
}

/// home-sandboxd's Close frame says which branch of its session ended the exec: its code and reason reach both the JSON
/// error and stderr, on one line, scrubbed of secrets.
#[test]
fn a_close_frame_s_code_and_reason_are_passed_on_scrubbed() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    let (c, out, err) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", "why-close"], b"");
    assert_eq!(c, 1, "{out}");
    let (head, tail) = out.split_once('\n').unwrap();
    assert_eq!(head, "half", "{out:?}");
    let want = "home-sandboxd closed the exec without an exit code \
                (close 1011: ws_send_stdout elapsed_ms=5 frames=1 [redacted])";
    assert_eq!(j(tail)["error"]["code"], "agent_lost", "{out}");
    assert_eq!(j(tail)["error"]["message"], want, "{out}");
    assert!(
        err.ends_with(&format!("\npill-sandbox-home: agent_lost: {want}\n")),
        "{err:?}"
    );
}

/// The reason for a lost session is scrubbed on stderr as on stdout (the credential and `_token=` values).
#[test]
fn a_lost_session_s_reason_is_scrubbed_on_both_streams() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    let (c, out, err) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", "leaky"], b"");
    assert_eq!(c, 1, "{out}");
    let tail = out
        .strip_prefix("some output\n")
        .unwrap_or_else(|| panic!("{out:?}"));
    let msg = j(tail)["error"]["message"].as_str().unwrap().to_string();
    assert_eq!(
        msg,
        "guest said Bearer [redacted] at https://x/?_token=[redacted]"
    );
    assert!(
        err.ends_with(&format!("\npill-sandbox-home: agent_lost: {msg}\n")),
        "{err:?}"
    );
    for s in [&out, &err] {
        assert!(!s.contains("abc") && !s.contains(TOKEN), "{s:?}");
    }
}

/// stdin that waits for the mock's pong (the output was read), then never ends.
struct Flood {
    seen: Seen,
    open: bool,
}

impl std::io::Read for Flood {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let t = Instant::now();
        while !self.open {
            if self.seen.lock().unwrap().iter().any(|s| s.1 == "ponged") {
                self.open = true;
            } else if t.elapsed() > Duration::from_secs(10) {
                return Ok(0);
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let n = buf.len().min(64 * 1024);
        buf[..n].fill(b'x');
        Ok(n)
    }
}

/// A send that fails while stdin still streams (an upload) loses the session like a failed read: the output the
/// scrubber held back is written, the JSON error follows on a line of its own, and stderr says why.
#[test]
fn a_send_that_fails_mid_stdin_drains_the_output_and_says_why() {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let e = env_for(&m.url());
    let stdin = Box::new(Flood {
        seen: m.seen.clone(),
        open: false,
    });
    let (c, out, err) = cli_with(&e, &["exec", "--", "sbx_1", "sh", "-c", "stdin-lost"], stdin);
    assert_eq!(c, 1, "{out:?} {err:?}");
    // Every byte was held back by the scrubber (shorter than the token): only the drain wrote it.
    let (head, tail) = out
        .split_once('\n')
        .unwrap_or_else(|| panic!("no line break before the error: {out:?}"));
    assert_eq!(head, "got it, hs-tok", "{out:?}");
    assert!(tail.ends_with('\n') && tail.matches('\n').count() == 1, "{out:?}");
    assert_eq!(j(tail)["error"]["code"], "exec_failed", "{out}");
    let msg = j(tail)["error"]["message"].as_str().unwrap().to_string();
    assert!(
        msg.starts_with("the exec connection broke while sending: "),
        "{msg}"
    );
    assert!(
        err.ends_with(&format!("\npill-sandbox-home: exec_failed: {msg}\n")),
        "{err:?}"
    );
}

/// `stdin-<how>` against a mock of its own (`Flood` opens once its mock saw a pong), and how long it took.
fn cut_mid_stdin(how: &str) -> (i32, String, String, Duration) {
    let m = mock(|_, _, _| err(404, "not_found", "?"));
    let stdin = Box::new(Flood {
        seen: m.seen.clone(),
        open: false,
    });
    let t = Instant::now();
    let (c, out, err) = cli_with(
        &env_for(&m.url()),
        &["exec", "--", "sbx_1", "sh", "-c", &format!("stdin-{how}")],
        stdin,
    );
    (c, out, err, t.elapsed())
}

/// home-sandboxd's Close frame, sent before the reset that failed the client's blocked send: its branch is the reason.
fn assert_read_the_close(how: &str) {
    let (c, out, err, took) = cut_mid_stdin(how);
    assert_eq!(c, 1, "{out:?} {err:?}");
    let (head, tail) = out
        .split_once('\n')
        .unwrap_or_else(|| panic!("no line break before the error: {out:?}"));
    assert_eq!(head, "got it, hs-tok", "{out:?}");
    let want = "home-sandboxd closed the exec without an exit code \
                (close 1011: up_vsock_write_err elapsed_ms=9 frames=1)";
    assert_eq!(j(tail)["error"]["code"], "agent_lost", "{out}");
    assert_eq!(j(tail)["error"]["message"], want, "{out}");
    assert!(
        err.ends_with(&format!("\npill-sandbox-home: agent_lost: {want}\n")),
        "{err:?}"
    );
    // Reading for what was queued is bounded: well under the 10 s read and 30 s write timeouts.
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// The command's exit, sent before the reset that failed the client's blocked send, is its exit code: the stdin it
/// never read is no failure.
fn assert_read_the_exit(how: &str) {
    let (c, out, err, took) = cut_mid_stdin(how);
    assert_eq!((c, out.as_str()), (3, "got it, hs-tok"), "{err:?}");
    assert!(err.is_empty(), "{err:?}");
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// A send that fails because home-sandboxd ended the session with stdin unread (the reset fails the client's blocked
/// send before it reads again) still reports what the server sent first: its Close frame's branch as `agent_lost`.
#[test]
fn a_send_that_fails_mid_stdin_still_reads_the_server_s_close() {
    assert_read_the_close("closed");
}

/// As above, with the command's exit: its own exit code.
#[test]
fn a_send_that_fails_mid_stdin_still_reads_the_command_s_exit() {
    assert_read_the_exit("exits");
}

/// A Ping in front of the Close (home-sandboxd pings every 30 s, also during a long upload) queues no Pong whose
/// failed write would hide the Close behind it.
#[test]
fn a_ping_before_the_close_does_not_hide_it_after_a_failed_send() {
    assert_read_the_close("ping-closed");
}

/// As above, in front of the command's exit.
#[test]
fn a_ping_before_the_exit_does_not_hide_it_after_a_failed_send() {
    assert_read_the_exit("ping-exits");
}

#[test]
fn exec_before_the_upgrade_is_a_json_error() {
    // A server that answers the WebSocket request with a plain HTTP error (as home-sandboxd does for a stopped one).
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut c, &mut buf);
            let body = r#"{"error":{"code":"conflict","message":"sandbox sbx_1 is stopped"}}"#;
            let _ = write!(
                c,
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let e = env_for(&url);
    for _ in 0..20 {
        let (c, out, _) = cli(&e, &["exec", "--", "sbx_1", "true"], b"");
        assert_eq!(
            (c, j(&out)["error"]["code"].as_str()),
            (1, Some("conflict")),
            "{out}"
        );
    }
    // Without a JSON body at all, the status still maps to the code.
    for (status, code) in [
        (409u16, "conflict"),
        (404, "not_found"),
        (401, "unauthorized"),
        (503, "unavailable"),
        (502, "unavailable"),
    ] {
        let f = Fail::from(http::status_error(status, b""));
        assert_eq!((f.exit, f.code.as_str()), (1, code), "{status}");
    }
}

// ---- out-of-band signals ----

/// The signals `m` saw: `("POST", path, body)` for out-of-band ones, `("WS", "signal", n)` for in-band ones.
fn signals_seen(m: &Mock) -> Vec<(String, String, String)> {
    m.calls()
        .into_iter()
        .filter(|(meth, p, _)| (meth == "POST" && p.ends_with("/signal")) || p == "signal")
        .collect()
}

/// Waits (up to 3 s) until `m` saw `n` signals, then a little more for any extra; returns them all.
fn wait_signals(m: &Mock, n: usize) -> Vec<(String, String, String)> {
    let t = Instant::now();
    while signals_seen(m).len() < n {
        assert!(t.elapsed() < Duration::from_secs(3), "only {:?}", signals_seen(m));
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
    signals_seen(m)
}

/// Past the deadline, the SIGKILL goes out of band once home-sandboxd named the exec: delivered (`200`) or the command
/// already ended (`404 exec_not_found`), nothing goes in band; refused (a guest agent without it `501`, a daemon
/// without the endpoint `404 not_found`, any other failure), it goes in band too. Without a `started` frame it goes in
/// band only, as before. Every way, the call ends with 124 promptly.
#[test]
fn the_deadline_s_sigkill_goes_out_of_band_and_falls_back_in_band() {
    let post = |sig: i32| {
        (
            "POST".to_string(),
            "/v1/sandboxes/sbx_1/exec/ex_test01/signal".to_string(),
            json!({ "signal": sig }).to_string(),
        )
    };
    let in_band = |sig: i32| ("WS".to_string(), "signal".to_string(), sig.to_string());
    type Answer = fn() -> (u16, String);
    type Signals = Vec<(String, String, String)>;
    let cases: [(&str, Answer, Signals); 5] = [
        ("sleep oob", || ok(json!({"delivered": true})), vec![post(9)]),
        (
            "sleep oob",
            || err(404, "exec_not_found", "exec not found in guest"),
            vec![post(9)],
        ),
        (
            "sleep oob",
            || {
                err(
                    501,
                    "unsupported",
                    "guest agent does not support out-of-band signals",
                )
            },
            vec![post(9), in_band(9)],
        ),
        (
            "sleep oob",
            || err(404, "not_found", "no such route"),
            vec![post(9), in_band(9)],
        ),
        ("sleep", || ok(json!({"delivered": true})), vec![in_band(9)]),
    ];
    for (cmd, answer, want) in cases {
        let m = mock(move |meth, path, _| {
            assert!(meth == "POST" && path.ends_with("/signal"), "{meth} {path}");
            answer()
        });
        let e = Env {
            command: Duration::from_millis(300),
            ..env_for(&m.url())
        };
        let t = Instant::now();
        let (c, _, err_out) = cli(&e, &["exec", "--", "sbx_1", "sh", "-c", cmd], b"");
        assert_eq!(c, TIMED_OUT_EXIT, "{cmd} {want:?}: {err_out}");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert!(err_out.contains("ran past"), "{err_out}");
        assert_eq!(wait_signals(&m, want.len()), want, "{cmd}");
        let auth: Vec<String> = m
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.0 == "POST")
            .map(|s| s.3.clone())
            .collect();
        assert!(auth.iter().all(|a| *a == format!("Bearer {TOKEN}")), "{auth:?}");
    }
}

#[test]
fn oob_answers_are_classified() {
    use exec::{oob_outcome, OobOutcome};
    let st = |status: u16, code: &str| -> Result<(), http::ApiError> {
        Err(http::ApiError::Status {
            status,
            code: code.into(),
            message: String::new(),
        })
    };
    assert_eq!(oob_outcome(&Ok::<(), http::ApiError>(())), OobOutcome::Delivered);
    assert_eq!(oob_outcome(&st(404, "exec_not_found")), OobOutcome::Ended);
    for r in [
        st(404, "not_found"),
        st(404, "http_404"),
        st(501, "unsupported"),
        st(502, "agent_unavailable"),
        st(401, "unauthorized"),
        st(409, "conflict"),
        st(500, "exec_not_found"),
        Err(http::ApiError::Timeout("t".into())),
        Err(http::ApiError::Network("n".into())),
        Err(http::ApiError::BadAnswer("b".into())),
    ] {
        assert_eq!(oob_outcome(&r), OobOutcome::InBand, "{r:?}");
    }
}

/// #664 P1-3: a Pill sandbox is ephemeral by home-sandboxd's default, so no create body ever carries `persistent`
/// (a pre-Phase-2 daemon refuses unknown body fields, and a plugin-first rollout must keep creating).
#[test]
fn create_body_never_sends_persistent() {
    for (image, isolated, from) in [
        ("default", false, None),
        ("default", true, None),
        ("pill-rust:large", true, None),
        ("micro", true, Some("pill-base")),
    ] {
        let o = CreateOpts {
            isolated,
            from: from.map(str::to_owned),
            ..CreateOpts::default()
        };
        let body = create_body(image, "t", &o).unwrap();
        assert!(body.get("persistent").is_none(), "{image} {isolated}: {body}");
        // `--isolated` keeps sending its lists (an upgraded daemon applies them; Step 6 orders daemon-first).
        assert_eq!(body.get("isolate_scrub_extra").is_some(), isolated, "{body}");
        assert_eq!(body.get("isolate_preserve").is_some(), isolated, "{body}");
    }
}

// ---- v1.2 sizing ----

#[test]
fn describe_lists_the_v1_2_resources() {
    let d = describe(false);
    assert_eq!(
        d["resources"],
        json!({
            "sizes": [
                {"name": "micro", "vcpu": 1, "ram_gb": 1},
                {"name": "small", "vcpu": 2, "ram_gb": 2},
                {"name": "default", "vcpu": 2, "ram_gb": 2},
                {"name": "medium", "vcpu": 4, "ram_gb": 8},
                {"name": "large", "vcpu": 8, "ram_gb": 16},
                {"name": "xlarge", "vcpu": 16, "ram_gb": 32}
            ],
            "max_vcpu": 16,
            "max_ram_gb": 32,
            "default_vcpu": 2,
            "default_ram_gb": 2
        })
    );
    // `thread` stays an accepted alias; every listed size is one `create` takes.
    assert!(SIZES.contains(&"thread") && !LISTED_SIZES.contains(&"thread"));
    assert!(LISTED_SIZES.iter().all(|s| SIZES.contains(s)));
}

/// The body `create <args>` posts to a mock home-sandboxd, through the real argument parser, with the `default_image`
/// the credential names (if any).
fn created(default_image: Option<&str>, args: &[&str]) -> Value {
    let m = mock(|_, _, _| ok(json!({"id": "sbx-1", "state": "running"})));
    let e = Env {
        default_image: Ok(default_image.map(str::to_owned)),
        ..env_for(&format!("http://{}", m.addr))
    };
    let mut all = vec!["create", "--thread", "t"];
    all.extend(args);
    let (code, out, _) = cli(&e, &all, b"");
    assert_eq!(code, 0, "{args:?}: {out}");
    let seen = m.seen.lock().unwrap();
    let post = seen.iter().find(|r| r.0 == "POST").expect("a POST");
    serde_json::from_str(&post.2).unwrap()
}

/// The plugin's ceiling is the one the API documents (which home-sandboxd's own tests hold to its `DISK_GIB`), and a
/// daemon that refuses everything above it takes every size and every disk `--ram-gb` picks.
#[test]
fn no_size_asks_for_more_disk_than_the_daemon_takes() {
    let yaml = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../api/openapi.yaml"));
    let disk = yaml
        .split("\n        disk_gib:\n")
        .nth(1)
        .expect("CreateRequest.disk_gib");
    let max = disk.split("maximum: ").nth(1).and_then(|s| s.lines().next());
    assert_eq!(max, Some("256"));
    assert_eq!(MAX_DISK_GIB, 256);

    let m = mock(|_, _, body| {
        let b: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        match b["disk_gib"].as_u64() {
            Some(d) if !(4..=u64::from(MAX_DISK_GIB)).contains(&d) => {
                let msg = format!("disk_gib={d} is out of range 4..=256");
                err(400, "bad_request", &msg)
            }
            _ => ok(json!({"id": "sbx-1", "state": "running"})),
        }
    });
    let e = env_for(&format!("http://{}", m.addr));
    for size in SIZES {
        let (code, out, _) = cli(
            &e,
            &["create", "--image", "b", "--thread", "t", "--size", size],
            b"",
        );
        assert_eq!(code, 0, "{size}: {out}");
    }
    for gb in 1..=MAX_RAM_GB {
        let gb = gb.to_string();
        let (code, out, _) = cli(
            &e,
            &["create", "--image", "b", "--thread", "t", "--ram-gb", &gb],
            b"",
        );
        assert_eq!(code, 0, "{gb}: {out}");
    }
    let sent: Vec<u64> = m
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0 == "POST")
        .filter_map(|r| serde_json::from_str::<Value>(&r.2).unwrap()["disk_gib"].as_u64())
        .collect();
    assert_eq!(sent.iter().max(), Some(&128), "{sent:?}");
}

/// A bigger size never has less of anything, and `--ram-gb` picks the disk of the largest size with no more RAM (from
/// `medium` up; below it the daemon's default).
#[test]
fn sizes_grow_in_every_dimension_and_ram_picks_their_disk() {
    let presets: Vec<(u32, u32, u32)> = LISTED_SIZES.iter().map(|s| preset(s).unwrap()).collect();
    for (p, s) in presets.windows(2).zip(&LISTED_SIZES[1..]) {
        assert!(
            p[0].0 <= p[1].0 && p[0].1 <= p[1].1 && p[0].2 <= p[1].2,
            "{s}: {p:?}"
        );
    }
    for gb in 1..=MAX_RAM_GB {
        let want = ["medium", "large", "xlarge"]
            .into_iter()
            .filter_map(preset)
            .rfind(|p| p.1 <= gb * 1024)
            .map(|p| p.2);
        assert_eq!(disk_for(gb * 1024), want, "{gb}");
    }
}

/// A daemon from before the 256 GiB ceiling refuses the 112 GiB `large` and the 128 GiB `xlarge`: `invalid_input`
/// (exit 2), nothing retried, so the daemon is upgraded before the plugin (docs/pill-integration.md).
#[test]
fn a_daemon_with_the_old_ceiling_refuses_large_and_xlarge() {
    let m = mock(|_, _, body| {
        let b: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        match b["disk_gib"].as_u64() {
            Some(d) if d > 64 => {
                let msg = format!("disk_gib={d} is out of range 4..=64");
                err(400, "bad_request", &msg)
            }
            _ => ok(json!({"id": "sbx-1", "state": "running"})),
        }
    });
    let e = env_for(&format!("http://{}", m.addr));
    let create = |size: &str| {
        cli(
            &e,
            &["create", "--image", "b", "--thread", "t", "--size", size],
            b"",
        )
    };
    assert_eq!(create("medium").0, 0);
    for (size, disk) in [("large", 112), ("xlarge", 128)] {
        let (code, out, _) = create(size);
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (2, Some("invalid_input")),
            "{size}: {out}"
        );
        assert!(
            out.contains(&format!("disk_gib={disk} is out of range")),
            "{size}: {out}"
        );
    }
}

#[test]
fn create_sizing_flags_pick_the_size() {
    let body = |image: &str, v: Value| {
        let mut b = json!({"image": image, "thread": "t"});
        b.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        b
    };
    let size = |c: u32, m: u32, d: u32| json!({"vcpu": c, "mem_mib": m, "disk_gib": d});
    for (args, want) in [
        // No flag: byte for byte what a v1.1 plugin sent.
        (&["--image", "default"][..], body("generic", size(2, 2048, 16))),
        (&["--image", "b"], body("b", json!({}))),
        // What the hub sends for a heavy job that names no image: `--size` wins over `default`.
        (
            &["--image", "default", "--size", "xlarge"],
            body("generic", size(16, 32768, 128)),
        ),
        (
            &["--image", "b:default", "--size", "large"],
            body("b", size(8, 16384, 112)),
        ),
        (
            &["--image", "b", "--size", "medium"],
            body("b", size(4, 8192, 32)),
        ),
        (
            &["--image", "b", "--size", "thread"],
            body("b", size(2, 2048, 16)),
        ),
        (
            &["--image", "b:large", "--size", "large"],
            body("b", size(8, 16384, 112)),
        ),
        // `--vcpu` / `--ram-gb` override the size's own; its disk stays.
        (
            &["--image", "b:large", "--vcpu", "16"],
            body("b", size(16, 16384, 112)),
        ),
        (
            &["--image", "b", "--size", "medium", "--ram-gb", "32"],
            body("b", size(4, 32768, 32)),
        ),
        (
            &["--image", "micro", "--vcpu", "3", "--ram-gb", "5"],
            body("generic", size(3, 5120, 8)),
        ),
        // Without a size: only what was asked, and a disk to match the RAM.
        (&["--image", "b", "--vcpu", "1"], body("b", json!({"vcpu": 1}))),
        (
            &["--image", "b", "--ram-gb", "7"],
            body("b", json!({"mem_mib": 7168})),
        ),
        (
            &["--image", "b", "--ram-gb", "8"],
            body("b", json!({"mem_mib": 8192, "disk_gib": 32})),
        ),
        (
            &["--image", "b", "--ram-gb", "15"],
            body("b", json!({"mem_mib": 15360, "disk_gib": 32})),
        ),
        (
            &["--image", "b", "--vcpu", "8", "--ram-gb", "16"],
            body("b", size(8, 16384, 112)),
        ),
        // `default` asks for no size, so `--ram-gb` picks the disk there too, never below the preset's 16 GiB.
        (
            &["--image", "default", "--vcpu", "8", "--ram-gb", "32"],
            body("generic", size(8, 32768, 128)),
        ),
        (
            &["--image", "default", "--ram-gb", "4"],
            body("generic", size(2, 4096, 16)),
        ),
        (
            &["--image", "default", "--vcpu", "4"],
            body("generic", size(4, 2048, 16)),
        ),
    ] {
        assert_eq!(created(None, args), want, "{args:?}");
    }
}

/// The raw body `create <args>` posts under a packed credential: what the hub gives the plugin, read as it reads it.
fn posted(default_image: Option<&str>, args: &[&str]) -> String {
    let m = mock(|_, _, _| ok(json!({"id": "sbx-1", "state": "running"})));
    let url = format!("http://{}", m.addr);
    let mut packed = json!({"url": url, "token": TOKEN});
    if let Some(i) = default_image {
        packed["default_image"] = json!(i);
    }
    let c = parse_credential(&packed.to_string(), None).unwrap();
    let e = Env {
        credential: Some(packed.to_string()),
        token: Some(c.token),
        default_image: c.default_image,
        ..env_for(&c.url)
    };
    let mut all = vec!["create", "--thread", "t"];
    all.extend(args);
    let (code, out, _) = cli(&e, &all, b"");
    assert_eq!(code, 0, "{args:?}: {out}");
    let seen = m.seen.lock().unwrap();
    seen.iter().find(|r| r.0 == "POST").expect("a POST").2.clone()
}

/// `job_start(sandbox: {})` sends only `--image default --thread <id>`: a thread host keeps its 2 / 2048 / 16 byte for
/// byte, while a host whose credential names a `default_image` applies its own `SBX_DEFAULT_*` to all not asked.
#[test]
fn an_unsized_create_takes_the_hosts_defaults_only_with_a_default_image() {
    assert_eq!(
        posted(None, &["--image", "default"]),
        r#"{"disk_gib":16,"image":"generic","mem_mib":2048,"thread":"t","vcpu":2}"#
    );
    assert_eq!(
        posted(Some("heavy-ci"), &["--image", "default"]),
        r#"{"image":"heavy-ci","thread":"t"}"#
    );
    let preset = |c: u32, m: u32, d: u32| json!({"vcpu": c, "mem_mib": m, "disk_gib": d});
    // (arguments, the size sent without a `default_image`, the size sent with one)
    for (args, without, with) in [
        // Only what was asked; 112 GiB of disk from 16 GiB of RAM, 128 GiB from 32, never a step down from the
        // host's default below that.
        (
            &["--ram-gb", "1"][..],
            preset(2, 1024, 16),
            json!({"mem_mib": 1024}),
        ),
        (&["--ram-gb", "8"], preset(2, 8192, 32), json!({"mem_mib": 8192})),
        (
            &["--ram-gb", "15"],
            preset(2, 15360, 32),
            json!({"mem_mib": 15360}),
        ),
        (
            &["--ram-gb", "16"],
            preset(2, 16384, 112),
            json!({"mem_mib": 16384, "disk_gib": 112}),
        ),
        (
            &["--ram-gb", "32"],
            preset(2, 32768, 128),
            json!({"mem_mib": 32768, "disk_gib": 128}),
        ),
        (&["--vcpu", "8"], preset(8, 2048, 16), json!({"vcpu": 8})),
        (
            &["--vcpu", "8", "--ram-gb", "12"],
            preset(8, 12288, 32),
            json!({"vcpu": 8, "mem_mib": 12288}),
        ),
        // A size that was asked is that size on every host, `default` too.
        (&["--size", "default"], preset(2, 2048, 16), preset(2, 2048, 16)),
        (&["--size", "medium"], preset(4, 8192, 32), preset(4, 8192, 32)),
        (&["--size", "large"], preset(8, 16384, 112), preset(8, 16384, 112)),
        (
            &["--size", "xlarge"],
            preset(16, 32768, 128),
            preset(16, 32768, 128),
        ),
        (
            &["--size", "large", "--ram-gb", "8"],
            preset(8, 8192, 112),
            preset(8, 8192, 112),
        ),
    ] {
        let mut all = vec!["--image", "default"];
        all.extend(args);
        for (default_image, base, size) in
            [(None, "generic", &without), (Some("heavy-ci"), "heavy-ci", &with)]
        {
            let mut want = json!({"image": base, "thread": "t"});
            want.as_object_mut()
                .unwrap()
                .extend(size.as_object().unwrap().clone());
            assert_eq!(created(default_image, &all), want, "{default_image:?} {args:?}");
        }
    }
    // The same disk rule for a base named without a size (`pill-rust` or `heavy-ci` itself on a heavy-job host).
    for (gb, disk) in [
        ("7", None),
        ("8", None),
        ("15", None),
        ("16", Some(112)),
        ("31", Some(112)),
        ("32", Some(128)),
    ] {
        let body = created(Some("heavy-ci"), &["--image", "pill-rust", "--ram-gb", gb]);
        assert_eq!(body["image"], "pill-rust");
        assert_eq!(body.get("disk_gib").and_then(Value::as_u64), disk, "{gb}: {body}");
        assert!(body.get("vcpu").is_none(), "{gb}: {body}");
    }
    // A size in the image is a size asked.
    assert_eq!(
        created(Some("heavy-ci"), &["--image", "xlarge"]),
        json!({"image": "heavy-ci", "thread": "t", "vcpu": 16, "mem_mib": 32768, "disk_gib": 128})
    );
    assert_eq!(
        created(Some("heavy-ci"), &["--image", "small"]),
        json!({"image": "heavy-ci", "thread": "t", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16})
    );
}

#[test]
fn create_from_a_warm_base_takes_cpu_and_ram_only() {
    for (args, want) in [
        (&["--image", "default"][..], json!({})),
        (&["--image", "default", "--size", "default"], json!({})),
        (
            &["--image", "default", "--size", "xlarge"],
            json!({"vcpu": 16, "mem_mib": 32768}),
        ),
        (&["--image", "default", "--vcpu", "6"], json!({"vcpu": 6})),
        (
            &["--image", "default", "--ram-gb", "32"],
            json!({"mem_mib": 32768}),
        ),
        (
            &[
                "--image", "default", "--size", "large", "--vcpu", "4", "--ram-gb", "24",
            ],
            json!({"vcpu": 4, "mem_mib": 24576}),
        ),
    ] {
        let mut all = vec!["--from", "warm"];
        all.extend(args);
        let mut b = json!({"image": "warm", "thread": "t", "warm_only": true});
        b.as_object_mut()
            .unwrap()
            .extend(want.as_object().unwrap().clone());
        // A `default_image` never replaces the warm base.
        assert_eq!(created(Some("heavy-ci"), &all), b, "{args:?}");
    }
}

#[test]
fn create_refuses_bad_and_conflicting_sizes() {
    // Refused before any request: nothing listens there.
    let e = env_for("http://127.0.0.1:1");
    for args in [
        &["--image", "b", "--size", "huge"][..],
        &["--image", "b", "--size", ""],
        &["--image", "b", "--size", "XLARGE"],
        &["--image", "b", "--vcpu", "0"],
        &["--image", "b", "--vcpu", "17"],
        &["--image", "b", "--vcpu", "-1"],
        &["--image", "b", "--vcpu", "+2"],
        &["--image", "b", "--vcpu", "2.5"],
        &["--image", "b", "--vcpu", ""],
        &["--image", "b", "--vcpu", "99999999999"],
        &["--image", "b", "--ram-gb", "0"],
        &["--image", "b", "--ram-gb", "33"],
        &["--image", "b", "--ram-gb", "-8"],
        &["--image", "b", "--ram-gb", "+8"],
        &["--image", "b", "--ram-gb", "8G"],
        &["--image", "b", "--ram-gb", " 8"],
        // Two sizes at once.
        &["--image", "b:large", "--size", "xlarge"],
        &["--image", "xlarge", "--size", "large"],
        &["--image", "xlarge", "--size", "default"],
        &["--image", "b:large", "--size", "xlarge", "--from", "warm"],
    ] {
        let mut all = vec!["create", "--thread", "t"];
        all.extend(args);
        let (code, out, _) = cli(&e, &all, b"");
        assert_eq!(
            (code, j(&out)["error"]["code"].as_str()),
            (2, Some("invalid_input")),
            "{args:?}: {out}"
        );
    }
    let twice = [
        "create", "--thread", "t", "--image", "b", "--size", "large", "--size", "large",
    ];
    let (code, out, _) = cli(&e, &twice, b"");
    assert_eq!((code, j(&out)["error"]["code"].as_str()), (2, Some("bad_args")));
}

#[test]
fn a_default_image_replaces_generic_only_where_no_base_is_named() {
    for (args, image) in [
        (&["--image", "default"][..], "heavy-ci"),
        (&["--image", "default", "--size", "xlarge"], "heavy-ci"),
        (&["--image", "xlarge"], "heavy-ci"),
        (&["--image", "generic"], "generic"),
        (&["--image", "pill-rust:large"], "pill-rust"),
    ] {
        assert_eq!(created(Some("heavy-ci"), args)["image"], image, "{args:?}");
    }
    let of = |v: Value| parse_credential(&v.to_string(), None).unwrap().default_image;
    assert_eq!(
        of(json!({"token": "t", "default_image": "heavy-ci"})),
        Ok(Some("heavy-ci".into()))
    );
    // Named, even if it is the usual base: such a host's own default sizes apply.
    assert_eq!(
        of(json!({"token": "t", "default_image": "generic"})),
        Ok(Some("generic".into()))
    );
    for absent in [
        json!({"token": "t"}),
        json!({"token": "t", "default_image": ""}),
        json!({"token": "t", "default_image": null}),
    ] {
        assert_eq!(of(absent), Ok(None));
    }
    for bad in [
        json!("Heavy"),
        json!("a/b"),
        json!("heavy-ci:xlarge"),
        json!(" heavy-ci"),
        json!("-x"),
        json!("a".repeat(65)),
        json!(7),
        json!(["a"]),
    ] {
        let v = json!({"token": "t0ken-secret", "default_image": bad});
        let c = parse_credential(&v.to_string(), None).unwrap();
        // The token is still known (so still redacted), and the reason repeats nothing of the credential.
        assert_eq!(c.token, "t0ken-secret");
        let why = c.default_image.unwrap_err();
        assert!(!why.contains("t0ken"), "{why}");
        let e = Env {
            default_image: Err(why),
            ..env_for("http://127.0.0.1:1")
        };
        for args in [&["count"][..], &["create", "--thread", "t", "--image", "default"]] {
            let (code, out, _) = cli(&e, args, b"");
            assert_eq!(
                (code, j(&out)["error"]["code"].as_str()),
                (1, Some("bad_credential")),
                "{bad} {args:?}"
            );
        }
        assert_eq!(cli(&e, &["describe"], b"").0, 0, "describe needs no credential");
    }
}

// ---- the provider's own settings: connect timeout and default image ----

#[test]
fn the_connect_timeout_is_350_ms_unless_the_environment_gives_another() {
    let ms = Duration::from_millis;
    assert_eq!(http::CONNECT_TIMEOUT, ms(350));
    assert_eq!(http::MAX_CONNECT_TIMEOUT, ms(5000));
    for (raw, want) in [
        (None, 350),
        // Lowered, raised for a host across a WAN, and clamped.
        (Some("100"), 100),
        (Some("1"), 1),
        (Some("3000"), 3000),
        (Some(" 3000\n"), 3000),
        (Some("5000"), 5000),
        (Some("5001"), 5000),
        (Some("99999"), 5000),
        (Some("18446744073709551615"), 5000),
        // Never zero, and nothing invalid is guessed at.
        (Some(""), 350),
        (Some("  "), 350),
        (Some("0"), 350),
        (Some("000"), 350),
        (Some("-1"), 350),
        (Some("3s"), 350),
        (Some("1.5"), 350),
        (Some("fast"), 350),
        (Some("18446744073709551616"), 350),
    ] {
        assert_eq!(connect_timeout(raw), ms(want), "{raw:?}");
    }
    // What the environment gives is what the client connects with.
    let e = Env {
        connect: connect_timeout(Some("3000")),
        ..env_for("http://127.0.0.1:1")
    };
    assert_eq!(e.api().unwrap().connect, ms(3000));
}

/// A listener whose accept queue is full: the kernel drops every further SYN, so a connect to it hangs until its own
/// timeout, as one to a host behind a dead route does. The streams keep the queue full.
fn full_listener() -> (TcpListener, SocketAddr, Vec<TcpStream>) {
    use std::os::fd::AsRawFd;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    // SAFETY: `listen` on a socket this function owns and that already listens: it only shrinks the queue.
    assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
    let mut held = Vec::new();
    while let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        held.push(s);
        assert!(held.len() < 64, "the accept queue never filled");
    }
    (l, addr, held)
}

#[test]
fn a_request_never_connects_for_longer_than_it_may_take() {
    let ms = Duration::from_millis;
    let (_l, addr, _held) = full_listener();
    let mut api = Api::new(&format!("http://{addr}"), TOKEN).unwrap();
    assert_eq!(api.connect, http::CONNECT_TIMEOUT);
    // (the connect timeout, the request's time, what the connect gets)
    for (connect, within, want) in [(3000, 200, 200), (200, 3000, 200), (3000, 0, 1)] {
        api.connect = ms(connect);
        let t = Instant::now();
        let e = api
            .call("GET", "/v1/sandboxes/count", None, ms(within))
            .unwrap_err();
        let took = t.elapsed();
        assert!(
            took >= ms(want) && took < ms(want + 1000),
            "{connect}/{within}: {took:?}"
        );
        // Still `unavailable` to Pill, and the message says the time it really had.
        let ApiError::Network(m) = &e else {
            panic!("{connect}/{within}: {e:?}")
        };
        assert!(
            m.ends_with(&format!("within {want} ms")),
            "{connect}/{within}: {m}"
        );
        assert_eq!(Fail::from(e).code, "unavailable");
    }
    // `connect` (the exec WebSocket) takes the whole connect timeout, `connect_within` what it is given; zero is not
    // passed on to std, which would refuse it as an invalid argument.
    api.connect = ms(200);
    let said = |r: Result<TcpStream, ApiError>| r.unwrap_err().to_string();
    assert!(said(api.connect()).ends_with("within 200 ms"));
    assert!(said(api.connect_within(ms(50))).ends_with("within 50 ms"));
    assert!(said(api.connect_within(Duration::ZERO)).ends_with("within 1 ms"));
}

/// A connect that used up the request's whole time sends nothing: the daemon must not start what nobody waits for.
#[test]
fn a_request_whose_time_the_connect_used_up_is_not_sent() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = Api::new(&format!("http://{}", l.local_addr().unwrap()), TOKEN).unwrap();
    let e = api
        .call("POST", "/v1/sandboxes", Some(&json!({})), Duration::ZERO)
        .unwrap_err();
    let ApiError::Network(m) = &e else { panic!("{e:?}") };
    assert!(m.ends_with("it was not sent"), "{m}");
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut l.accept().unwrap().0, &mut got).unwrap();
    assert!(got.is_empty(), "{}", String::from_utf8_lossy(&got));
}

/// A connect that only gets through after a while (here once the queue empties and the kernel sends the SYN again) uses
/// up the request's time: a daemon that then never answers gets what is left, not the whole time again.
#[test]
fn a_slow_connect_comes_off_the_requests_time() {
    let (l, addr, held) = full_listener();
    let accept = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let mut open = Vec::new();
        for _ in 0..=held.len() {
            open.push(l.accept());
        }
        std::thread::sleep(Duration::from_secs(3));
    });
    let mut api = Api::new(&format!("http://{addr}"), TOKEN).unwrap();
    api.connect = http::MAX_CONNECT_TIMEOUT;
    let within = Duration::from_millis(2000);
    let t = Instant::now();
    let e = api.call("GET", "/v1/sandboxes/count", None, within).unwrap_err();
    let took = t.elapsed();
    assert!(
        matches!(e, ApiError::Timeout(_)),
        "connected, then no answer: {e:?}"
    );
    assert!(took < within + Duration::from_millis(700), "{took:?}");
    accept.join().unwrap();
}

#[test]
fn the_environment_names_a_default_image_only_where_the_credential_does_not() {
    let some = |s: &str| Ok(Some(s.to_string()));
    for (raw, want) in [
        (None, Ok(None)),
        (Some(""), Ok(None)),
        (Some("  "), Ok(None)),
        (Some("heavy-ci"), some("heavy-ci")),
        (Some(" heavy-ci\n"), some("heavy-ci")),
        (Some("generic"), some("generic")),
    ] {
        assert_eq!(default_image_or(Ok(None), raw), want, "{raw:?}");
    }
    // The credential's own wins, over a valid and an invalid variable; its invalid one is not papered over.
    for raw in [None, Some("generic"), Some("Not A Base")] {
        assert_eq!(
            default_image_or(some("heavy-ci"), raw),
            some("heavy-ci"),
            "{raw:?}"
        );
        let bad = Err("the credential's".to_string());
        assert_eq!(default_image_or(bad.clone(), raw), bad, "{raw:?}");
    }
    let long = "a".repeat(65);
    for bad in [
        "Heavy",
        "a/b",
        "heavy-ci:xlarge",
        "heavy ci",
        "-xy",
        "../etc",
        &long,
    ] {
        let why = default_image_or(Ok(None), Some(bad)).unwrap_err();
        assert!(
            why.contains(DEFAULT_IMAGE_VAR) && !why.contains(bad),
            "names the variable, not its value: {why}"
        );
        let e = Env {
            default_image: Err(why),
            ..env_for("http://127.0.0.1:1")
        };
        // Fails closed with the token still known, so still scrubbed (`cli` checks every output for it).
        assert_eq!(e.secrets(), [TOKEN, TOKEN]);
        for args in [&["count"][..], &["create", "--thread", "t", "--image", "default"]] {
            let (code, out, _) = cli(&e, args, b"");
            assert_eq!(
                (code, j(&out)["error"]["code"].as_str()),
                (1, Some("bad_credential")),
                "{bad} {args:?}"
            );
        }
        let (code, out, _) = cli(&e, &[TOKEN], b"");
        assert_eq!(code, 2);
        assert!(out.contains("[redacted]"), "{out}");
    }
}

/// The variable's image is a `default_image` like the credential's: an unsized create leaves the size to the daemon's
/// `SBX_DEFAULT_*`, a size that was asked is sent, and it is no secret.
#[test]
fn an_unsized_create_under_the_environments_default_image_leaves_the_size_to_the_daemon() {
    for image in ["heavy-ci", "generic"] {
        let named = default_image_or(Ok(None), Some(image)).unwrap();
        assert_eq!(
            created(named.as_deref(), &["--image", "default"]),
            json!({"image": image, "thread": "t"})
        );
        assert_eq!(
            created(named.as_deref(), &["--image", "default", "--size", "large"]),
            json!({"image": image, "thread": "t", "vcpu": 8, "mem_mib": 16384, "disk_gib": 112})
        );
        assert_eq!(
            created(named.as_deref(), &["--image", "pill-rust"]),
            json!({"image": "pill-rust", "thread": "t"})
        );
        let e = Env {
            default_image: Ok(named),
            ..env_for("http://127.0.0.1:1")
        };
        assert!(!e.secrets().iter().any(|s| s == image));
    }
}
