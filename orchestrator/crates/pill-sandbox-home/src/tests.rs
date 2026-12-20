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
        poll: Duration::from_millis(10),
        overall: Duration::from_secs(5),
        create_wait: Duration::from_secs(2),
        resume_wait: Duration::from_secs(2),
        save_wait: Duration::from_secs(2),
        command: Duration::from_secs(5),
        connect: http::CONNECT_TIMEOUT,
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
fn describe_declares_v1_fields_and_v1_1_capabilities() {
    let d = describe();
    assert_eq!(d["api"], 1);
    assert_eq!(d["name"], "Home Sandbox");
    assert_eq!(d["secrets"], json!(["HOME_SANDBOX_TOKEN"]));
    assert_eq!(
        d["create"],
        json!(["project", "ttl", "from", "inbound", "isolated"])
    );
    assert_eq!(
        d["capabilities"],
        json!({"endpoint": true, "resume": true, "closed_inbound": "home-only"})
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
        plan_image("default").unwrap(),
        ("generic".into(), Some("default"))
    );
    assert_eq!(plan_image("large").unwrap(), ("generic".into(), Some("large")));
    assert_eq!(plan_image("pill-rust").unwrap(), ("pill-rust".into(), None));
    assert_eq!(
        plan_image("pill-rust:xlarge").unwrap(),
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
        ("large", (8, 16384, 64)),
        ("xlarge", (16, 32768, 64)),
    ] {
        assert_eq!(preset(size), Some(want), "{size}");
        assert_eq!(
            create_body(&format!("pill-rust:{size}"), "t", &o).unwrap(),
            json!({"image": "pill-rust", "thread": "t", "vcpu": want.0, "mem_mib": want.1, "disk_gib": want.2})
        );
    }
    assert_eq!(
        plan_image("pill-rust:micro").unwrap(),
        ("pill-rust".into(), Some("micro"))
    );
    assert_eq!(plan_image("thread").unwrap(), ("generic".into(), Some("thread")));
    assert!(plan_image("pill-rust:huge").is_err());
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
    assert_eq!(
        parse_credential("  tok-abc \n", None).unwrap(),
        (DEFAULT_URL.into(), "tok-abc".into())
    );
    assert_eq!(
        parse_credential("tok-abc", Some("http://127.0.0.1:9")).unwrap(),
        ("http://127.0.0.1:9".into(), "tok-abc".into())
    );
    assert_eq!(
        parse_credential(
            r#"{"url":"http://h.ts.net:7420","token":"t-1"}"#,
            Some("http://x:1")
        )
        .unwrap(),
        ("http://h.ts.net:7420".into(), "t-1".into())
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
            json!({"url": "https://h.ts.net:7443/?_token=k3y41932", "port": 41932, "public": false})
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
        json!({"url": "https://h.ts.net:18443", "port": 3000, "public": true})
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
