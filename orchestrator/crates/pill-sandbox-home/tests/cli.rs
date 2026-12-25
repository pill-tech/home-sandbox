//! The built binary as pill runs it: a cleared environment (PATH, HOME, TMPDIR, LANG and the secret), one JSON object on
//! stdout, the documented exit codes, and no secret anywhere, a panic included.

use serde_json::Value;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pill-sandbox-home");
const TOKEN: &str = "hs-cli-token-0123456789abcdef0123456789"; // secret-scan: allow

fn run(args: &[&str], secret: Option<&str>, extra: &[(&str, &str)]) -> (i32, String, String, Duration) {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp")
        .env("LANG", "C.UTF-8")
        .args(args)
        .stdin(Stdio::null());
    if let Some(s) = secret {
        c.env("PILL_SANDBOX_CREDENTIAL", s).env("HOME_SANDBOX_TOKEN", s);
    }
    for (k, v) in extra {
        c.env(k, v);
    }
    let t = Instant::now();
    let o = c.output().unwrap();
    let took = t.elapsed();
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    if let Some(s) = secret {
        assert!(!out.contains(s) && !err.contains(s), "secret leaked: {out} {err}");
    }
    (o.status.code().unwrap_or(-1), out, err, took)
}

fn json(s: &str) -> Value {
    assert_eq!(s.trim().lines().count(), 1, "one JSON object on stdout: {s:?}");
    serde_json::from_str(s.trim()).unwrap()
}

#[test]
fn describe_is_offline_and_fast() {
    let (code, out, err, took) = run(&["describe"], None, &[]);
    assert_eq!(code, 0);
    assert!(err.is_empty());
    assert!(took < Duration::from_secs(1), "{took:?}");
    let d = json(&out);
    assert_eq!(
        (d["api"].as_u64(), d["name"].as_str()),
        (Some(1), Some("Home Sandbox"))
    );
    assert_eq!(d["fields"].as_object().unwrap().len(), 8);
    assert_eq!(d["capabilities"]["closed_inbound"].as_str(), Some("home-only"));
    assert_eq!(d["resources"]["max_vcpu"].as_u64(), Some(16));
}

/// `PILL_SANDBOX_HOME_HEAVY_ONLY`: `1` or `true` turns endpoints and warm bases off in `describe`, and nothing else.
#[test]
fn a_heavy_only_provider_describes_no_endpoints_and_no_warm_bases() {
    let describe = |extra: &[(&str, &str)]| {
        let (code, out, err, _) = run(&["describe"], None, extra);
        assert_eq!((code, err.as_str()), (0, ""), "{extra:?}");
        json(&out)
    };
    let plain = describe(&[]);
    assert_eq!(plain["capabilities"]["endpoint"], true);
    assert_eq!(plain["capabilities"]["endpoint_revoke"], true);
    assert_eq!(plain["fields"]["warm_bases"], true);
    let mut heavy = plain.clone();
    heavy["capabilities"]["endpoint"] = false.into();
    heavy["capabilities"]["endpoint_revoke"] = false.into();
    heavy["fields"]["warm_bases"] = false.into();
    for on in ["1", "true", "TRUE", " True "] {
        assert_eq!(describe(&[("PILL_SANDBOX_HOME_HEAVY_ONLY", on)]), heavy, "{on:?}");
    }
    for off in ["", " ", "0", "false", "no", "2"] {
        assert_eq!(
            describe(&[("PILL_SANDBOX_HOME_HEAVY_ONLY", off)]),
            plain,
            "{off:?}"
        );
    }
}

/// A daemon that gives every warm base and endpoint request a good answer, and the request lines it got, in order.
fn warm_and_endpoint_mock() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut r = BufReader::new(s);
            let (mut request, mut length) = (String::new(), 0);
            let _ = r.read_line(&mut request);
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(n) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
            }
            let _ = r.read_exact(&mut vec![0; length]);
            let request = request.trim_end().trim_end_matches(" HTTP/1.1").to_owned();
            let answer = match request.split(['?', ' ']).collect::<Vec<_>>()[..] {
                ["GET", ..] => r#"{"bases":[],"next":null}"#,
                ["DELETE", path, ..] if path.contains("/endpoints/") => {
                    r#"{"port":3000,"public":true,"revoked":true,"was_open":true}"#
                }
                ["DELETE", ..] => r#"{"existed":true}"#,
                [_, "/v1/warm-bases", ..] => r#"{"name":"x","state":"running"}"#,
                _ => r#"{"url":"https://h.test/?_token=k3y","private":true,"public":false}"#,
            };
            log.lock().unwrap().push(request);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", answer.len());
            let _ = r.get_mut().write_all(format!("{head}{answer}").as_bytes());
        }
    });
    (url, seen)
}

/// What a heavy-only provider does not declare it does not do either: `warm`, `endpoint` and `endpoint-revoke` are `unsupported` (exit 3),
/// whatever their arguments, and nothing reaches the daemon. Without the variable they work.
#[test]
fn a_heavy_only_provider_refuses_warm_bases_and_endpoints_before_any_request() {
    const VAR: &str = "PILL_SANDBOX_HOME_HEAVY_ONLY";
    let (url, seen) = warm_and_endpoint_mock();
    let packed = format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
    let commands: [(&[&str], &str); 5] = [
        (&["warm", "list"], "GET /v1/warm-bases"),
        (
            &["warm", "save", "--name", "x", "--", "sbx_1"],
            "POST /v1/warm-bases",
        ),
        (&["warm", "delete", "--name", "x"], "DELETE /v1/warm-bases/x"),
        (
            &["endpoint", "--port", "3000", "--", "sbx_1"],
            "POST /v1/sandboxes/sbx_1/endpoints",
        ),
        (
            &["endpoint-revoke", "--public", "--", "sbx_1", "--port", "3000"],
            "DELETE /v1/sandboxes/sbx_1/endpoints/3000?public=true",
        ),
    ];
    let bad: [&[&str]; 5] = [
        &["warm"],
        &["warm", "frobnicate"],
        &["endpoint"],
        &["endpoint-revoke"],
        &["endpoint-revoke", "--", "sbx_1", "--port", "+80", "--nope"],
    ];
    for on in ["1", "true"] {
        for args in commands.iter().map(|(a, _)| *a).chain(bad) {
            for secret in [Some(packed.as_str()), None] {
                let (code, out, _, _) = run(args, secret, &[(VAR, on)]);
                assert_eq!(
                    (code, json(&out)["error"]["code"].as_str()),
                    (3, Some("unsupported")),
                    "{args:?} {out}"
                );
            }
        }
    }
    assert_eq!(*seen.lock().unwrap(), [""; 0], "sent to the daemon");
    for extra in [&[][..], &[(VAR, "0")]] {
        for (args, request) in commands {
            let (code, out, err, _) = run(args, Some(&packed), extra);
            assert_eq!(code, 0, "{args:?} {extra:?}: {out} {err}");
            let got = std::mem::take(&mut *seen.lock().unwrap());
            assert!(got.len() == 1 && got[0].starts_with(request), "{args:?}: {got:?}");
        }
    }
}

/// A packed credential with a `default_image`: a bad one is `bad_credential`, and neither the credential nor its token
/// is ever printed, even when an argument repeats the token.
#[test]
fn a_packed_default_image_keeps_the_secret_scrubbed() {
    for (image, want) in [("heavy-ci", "unavailable"), ("Not A Base", "bad_credential")] {
        let packed = format!(r#"{{"url":"http://127.0.0.1:9","token":"{TOKEN}","default_image":"{image}"}}"#);
        let (code, out, err, _) = run(&["count"], Some(&packed), &[]);
        assert_eq!(
            (code, json(&out)["error"]["code"].as_str()),
            (1, Some(want)),
            "{image}"
        );
        assert!(!out.contains(TOKEN) && !err.contains(TOKEN));
        let (code, out, err, _) = run(&[TOKEN], Some(&packed), &[]);
        assert_eq!(code, 2);
        assert!(
            out.contains("[redacted]") && !out.contains(TOKEN) && !err.contains(TOKEN),
            "{out}"
        );
    }
}

/// The raw body one `create --image default` posts, with `extra` in the environment: the daemon answers `running`.
fn created(credential: impl Fn(&str) -> String, extra: &[(&str, &str)]) -> String {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let daemon = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        let body = loop {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "the request ended early");
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).into_owned();
            // The body is one JSON object: all of it is here once it parses.
            if let Some((_, body)) = text.split_once("\r\n\r\n") {
                if serde_json::from_str::<Value>(body).is_ok() {
                    break body.to_owned();
                }
            }
        };
        let answer = r#"{"id":"sbx-1","state":"running"}"#;
        let head = format!("HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n", answer.len());
        s.write_all(format!("{head}{answer}").as_bytes()).unwrap();
        body
    });
    let mut env = vec![("HOME_SANDBOX_URL", url.as_str())];
    env.extend(extra);
    let args = ["create", "--image", "default", "--thread", "t"];
    let (code, out, err, _) = run(&args, Some(&credential(&url)), &env);
    assert_eq!(code, 0, "{out} {err}");
    daemon.join().unwrap()
}

/// `PILL_SANDBOX_HOME_DEFAULT_IMAGE` as the process reads it: the `default_image` of a credential that names none.
#[test]
fn the_environment_names_the_default_image_a_credential_does_not() {
    const VAR: &str = "PILL_SANDBOX_HOME_DEFAULT_IMAGE";
    let bare = |_: &str| TOKEN.to_string();
    let packed = |url: &str| format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
    let names = |url: &str| format!(r#"{{"url":"{url}","token":"{TOKEN}","default_image":"pill-rust"}}"#);
    let unsized_heavy = r#"{"image":"heavy-ci","thread":"t"}"#;
    assert_eq!(created(bare, &[(VAR, "heavy-ci")]), unsized_heavy);
    assert_eq!(created(packed, &[(VAR, " heavy-ci ")]), unsized_heavy);
    // Unset or empty: a thread host's body, byte for byte.
    let thread_host = r#"{"disk_gib":16,"image":"generic","mem_mib":2048,"thread":"t","vcpu":2}"#;
    assert_eq!(created(packed, &[]), thread_host);
    assert_eq!(created(packed, &[(VAR, "")]), thread_host);
    // The credential's own wins, over an invalid variable too.
    for other in ["heavy-ci", "Not A Base"] {
        assert_eq!(
            created(names, &[(VAR, other)]),
            r#"{"image":"pill-rust","thread":"t"}"#
        );
    }
    // Invalid where it counts: refused before any request, with the secret scrubbed.
    let secret = packed("http://127.0.0.1:9");
    let (code, out, err, _) = run(&["count"], Some(&secret), &[(VAR, "Not A Base")]);
    assert_eq!(
        (code, json(&out)["error"]["code"].as_str()),
        (1, Some("bad_credential"))
    );
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN));
    let (code, out, err, _) = run(&[TOKEN], Some(&secret), &[(VAR, "Not A Base")]);
    assert_eq!(code, 2);
    assert!(
        out.contains("[redacted]") && !out.contains(TOKEN) && !err.contains(TOKEN),
        "{out}"
    );
}

#[test]
fn exit_codes_and_json_errors() {
    let (code, out, _, _) = run(&["frobnicate"], Some(TOKEN), &[]);
    assert_eq!(
        (code, json(&out)["error"]["code"].as_str()),
        (2, Some("unknown_command"))
    );
    let (code, out, _, _) = run(&["status"], Some(TOKEN), &[]);
    assert_eq!(
        (code, json(&out)["error"]["code"].as_str()),
        (2, Some("bad_args"))
    );
    let (code, out, _, _) = run(&["count"], None, &[]);
    assert_eq!(
        (code, json(&out)["error"]["code"].as_str()),
        (1, Some("no_credential"))
    );
}

#[test]
fn an_unreachable_host_is_refused_within_half_a_second() {
    for url in ["http://192.0.2.1:7420", "http://127.0.0.1:9"] {
        let packed = format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
        let (code, out, _, took) = run(&["count"], Some(&packed), &[]);
        assert!(took < Duration::from_millis(500), "{url}: {took:?}");
        assert_eq!(
            (code, json(&out)["error"]["code"].as_str()),
            (1, Some("unavailable")),
            "{url}"
        );
    }
}

/// `PILL_SANDBOX_HOME_CONNECT_MS` as the process reads it: `0` and nonsense keep the fast default (never std's error for
/// a zero timeout), and a host that refuses is refused at once however long the timeout.
#[test]
fn a_bad_connect_timeout_keeps_the_fast_default() {
    for (url, ms) in [
        ("http://192.0.2.1:7420", "0"),
        ("http://192.0.2.1:7420", "soon"),
        ("http://127.0.0.1:9", "3000"),
    ] {
        let packed = format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
        let (code, out, _, took) = run(&["count"], Some(&packed), &[("PILL_SANDBOX_HOME_CONNECT_MS", ms)]);
        assert!(took < Duration::from_millis(500), "{url} {ms}: {took:?}");
        let v = json(&out);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (1, Some("unavailable")),
            "{url} {ms}"
        );
        assert!(!out.contains("within 0 ms") && !out.contains("invalid"), "{out}");
    }
}

/// The variable raises the timeout in the process too: a host that takes no connection (its accept queue is full, so the
/// kernel drops the SYN) is waited for that long, not 350 ms.
#[test]
fn the_environment_raises_the_connect_timeout() {
    use std::os::fd::AsRawFd;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    // SAFETY: `listen` on a socket this test owns and that already listens: it only shrinks the queue.
    assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
    let mut held = Vec::new();
    while let Ok(s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        held.push(s);
        assert!(held.len() < 64, "the accept queue never filled");
    }
    let packed = format!(r#"{{"url":"http://{addr}","token":"{TOKEN}"}}"#);
    let (code, out, _, took) = run(
        &["count"],
        Some(&packed),
        &[("PILL_SANDBOX_HOME_CONNECT_MS", "1200")],
    );
    let v = json(&out);
    assert_eq!((code, v["error"]["code"].as_str()), (1, Some("unavailable")));
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .ends_with("within 1200 ms"),
        "{out}"
    );
    assert!(took >= Duration::from_millis(1200), "{took:?}");
}

#[test]
fn a_panic_is_one_scrubbed_json_error() {
    let (code, out, err, _) = run(&["__panic"], Some(TOKEN), &[]);
    assert_eq!(code, 1, "{out} {err}");
    let v = json(&out);
    assert_eq!(v["error"]["code"], "internal");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(m.contains("[redacted]") && !m.contains("abc123"), "{m}");
    assert!(
        !err.contains("panicked"),
        "no default panic message on stderr: {err}"
    );
}

/// Byte `i` of the patterned stdin the exec tests send: 251 is prime and no chunk size the pipe or WebSocket uses (the
/// feeders' writes included: see `feed_endless`), so a chunk dropped, doubled or reordered on the way shows up as a
/// mismatch.
fn pattern(i: usize) -> u8 {
    (i % 251) as u8
}

fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(pattern).collect()
}

/// The stdin that reached the mock before the signal frame is a non-empty, exact prefix of the patterned input.
fn assert_patterned_prefix(got: &[u8]) {
    assert!(!got.is_empty(), "no stdin reached the mock before the signal");
    if let Some(i) = (0..got.len()).find(|&i| got[i] != pattern(i)) {
        panic!(
            "the stdin before the signal is not a prefix of the input: byte {i} of {} differs",
            got.len()
        );
    }
}

fn set_int_opt(l: &std::net::TcpListener, level: libc::c_int, name: libc::c_int, v: libc::c_int) {
    use std::os::fd::AsRawFd;
    // SAFETY: setsockopt on the listener's own open fd, with a c_int and its size.
    let r = unsafe {
        libc::setsockopt(
            l.as_raw_fd(),
            level,
            name,
            &v as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt {name}: {}", std::io::Error::last_os_error());
}

/// Small socket buffers on both ends, whatever the host's autotuning, so a client's send blocks on a full socket soon
/// after the mock stops reading, and a slow reader paces it chunk by chunk. The receive buffer (the kernel doubles it)
/// is the mock's own; accepted sockets inherit it. The client's send buffer is not ours to set, but on Linux it is
/// sized from its MSS (about 2.5 MiB over loopback's 64 KiB one), and a send blocked on it wakes only once a third is
/// free: a burst that big empties the client's 8-chunk stdin queue even under endless stdin. The MSS the mock
/// advertises (`TCP_MAXSEG`, clamping the SYN-ACK's) keeps it to some tens of KiB. That is Linux only: Darwin sizes the
/// send buffer otherwise, and refuses a `TCP_MAXSEG` above its 512-byte default (`net.inet.tcp.mssdflt`) with `EINVAL`.
fn small_buffers(l: &std::net::TcpListener) {
    set_int_opt(l, libc::SOL_SOCKET, libc::SO_RCVBUF, 16 << 10);
    #[cfg(target_os = "linux")]
    set_int_opt(l, libc::IPPROTO_TCP, libc::TCP_MAXSEG, 1024);
}

/// What the mock got: the signal, every stdin byte that came before its frame (and when each chunk arrived, with its
/// size), and when the frame arrived.
struct Got {
    sig: i64,
    stdin: Vec<u8>,
    chunks: Vec<(Instant, usize)>,
    at: Instant,
}

struct Mock {
    url: String,
    /// The first frame the client sent from inside its loop (signal handlers already in) has arrived.
    started: std::sync::mpsc::Receiver<()>,
    got: std::sync::mpsc::Receiver<Got>,
}

/// How long a mock waits for the client, for its accept and every read.
const MOCK_LIMIT: Duration = Duration::from_secs(15);

/// The mock's one session: the client's connection, its WebSocket handshake and its start frame. `None`: none within
/// `MOCK_LIMIT`.
fn accept_exec(l: std::net::TcpListener) -> Option<tungstenite::WebSocket<std::net::TcpStream>> {
    let t = Instant::now();
    let s = loop {
        match l.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && t.elapsed() < MOCK_LIMIT => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(_) => return None,
        }
    };
    s.set_nonblocking(false).unwrap();
    s.set_read_timeout(Some(MOCK_LIMIT)).unwrap();
    let mut ws = tungstenite::accept(s).ok()?;
    matches!(ws.read(), Ok(tungstenite::Message::Text(_))).then_some(ws)
}

/// A one-session exec WebSocket for the binary. After the start frame it sends `ready\n`, reads the client's first
/// frame from inside its loop (its EOF, or its first stdin chunk, kept) and says so on `started`; then it reads nothing
/// for `hold` (the client's stdin fills the socket, and its non-blocking sends take nothing more until the mock reads
/// again), and from then on keeps the stdin chunks, sleeping `throttle` after each (a slow reader). A `signal` frame is
/// answered with the exit a signalled command gives (130 for SIGINT), then it reads on until the client's Close.
/// Nothing here blocks for more than `MOCK_LIMIT`.
fn signal_mock(hold: Duration, throttle: Duration) -> Mock {
    use tungstenite::Message;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (started_tx, started) = std::sync::mpsc::channel();
    let (got_tx, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Some(mut ws) = accept_exec(l) else {
            return;
        };
        if ws
            .send(Message::Binary([&[1u8][..], b"ready\n"].concat().into()))
            .is_err()
        {
            return;
        }
        let mut stdin = Vec::new();
        let mut chunks = Vec::new();
        match ws.read() {
            Ok(Message::Binary(b)) => {
                chunks.push((Instant::now(), b.len()));
                stdin.extend_from_slice(&b)
            }
            Ok(Message::Text(_)) => {} // {"type":"eof"}
            _ => return,
        }
        let _ = started_tx.send(());
        std::thread::sleep(hold);
        loop {
            match ws.read() {
                Ok(Message::Binary(b)) => {
                    chunks.push((Instant::now(), b.len()));
                    stdin.extend_from_slice(&b);
                    std::thread::sleep(throttle);
                }
                Ok(Message::Text(t)) => {
                    let m: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                    if m["type"] == "signal" {
                        let sig = m["signal"].as_i64().unwrap_or(0);
                        let at = Instant::now();
                        let _ = got_tx.send(Got {
                            sig,
                            stdin: std::mem::take(&mut stdin),
                            chunks: std::mem::take(&mut chunks),
                            at,
                        });
                        let exit = format!(r#"{{"type":"exit","code":{}}}"#, -sig);
                        if ws.send(Message::Text(exit.into())).is_ok() {
                            // stdin may still come behind the signal: read on to the client's Close.
                            while !matches!(ws.read(), Ok(Message::Close(_)) | Err(_)) {}
                        }
                        return;
                    }
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    });
    Mock { url, started, got }
}

/// The binary's `exec`, killed and reaped if the test ends early (a failed assertion or a panic), so no child (or the
/// mock thread on its socket) outlives the test.
struct Exec(Option<std::process::Child>);

impl Exec {
    fn child(&mut self) -> &mut std::process::Child {
        self.0.as_mut().expect("not yet waited for")
    }

    fn output(mut self) -> std::process::Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Exec {
    fn drop(&mut self) {
        if let Some(c) = self.0.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The binary with `exec` against `url`, `extra` added to its environment: stdout and stderr piped, stdin piped and
/// handed to `feed` on its own thread.
fn spawn_exec(
    url: &str,
    extra: &[(&str, &str)],
    feed: impl FnOnce(std::process::ChildStdin) + Send + 'static,
) -> Exec {
    let packed = format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
    let mut child = Command::new(BIN)
        .env_clear()
        .envs(extra.iter().copied())
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp")
        .env("LANG", "C.UTF-8")
        .env("PILL_SANDBOX_CREDENTIAL", packed)
        .args(["exec", "--", "sbx_1", "sleep", "100"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    std::thread::spawn(move || feed(stdin));
    Exec(Some(child))
}

/// `input`, then EOF.
fn feed_once(input: Vec<u8>) -> impl FnOnce(std::process::ChildStdin) + Send + 'static {
    move |mut stdin| {
        use std::io::Write;
        let _ = stdin.write_all(&input);
    }
}

/// The patterned stream without end, until the client goes (EPIPE), in 64 KiB writes: not a whole number of patterns,
/// so a write dropped or doubled on the way shows up too. Each write starts where the last one left off in the pattern.
fn feed_endless(mut stdin: std::process::ChildStdin) {
    use std::io::Write;
    const BLOCK: usize = 64 << 10;
    let stream = patterned(BLOCK + 251);
    let mut at = 0;
    while stdin.write_all(&stream[at..at + BLOCK]).is_ok() {
        at = (at + BLOCK) % 251;
    }
}

/// Sends `kills` SIGINTs, 200 ms apart, `settle` after the client is in its loop; each is passed on as the command's
/// own (the client keeps only the latest pending one, so the mock may see fewer frames than signals). The call must
/// end within 10 s with the command's 130 and its output, no `exec_failed`. Returns what the mock got, when the first
/// SIGINT went, and how long after it the call ended.
fn sigint_is_passed_on(
    mock: Mock,
    feed: impl FnOnce(std::process::ChildStdin) + Send + 'static,
    settle: Duration,
    kills: usize,
) -> (Got, Instant, Duration) {
    let mut exec = spawn_exec(&mock.url, &[], feed);
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    // Let the client settle: waiting on the socket, with nothing to read, or stdin waiting on a socket nobody (or a
    // slow reader) reads.
    std::thread::sleep(settle);
    let pid = exec.child().id() as libc::pid_t;
    let first = Instant::now();
    for i in 0..kills {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(200));
        }
        // SAFETY: a plain kill(2) to the child's pid (not yet reaped: `exec` owns it).
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    }
    loop {
        if exec.child().try_wait().unwrap().is_some() {
            break;
        }
        assert!(first.elapsed() < Duration::from_secs(10), "the exec never ended");
        std::thread::sleep(Duration::from_millis(10));
    }
    let ended = first.elapsed();
    let o = exec.output();
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(
        !out.contains(TOKEN) && !err.contains(TOKEN),
        "secret leaked: {out} {err}"
    );
    assert!(
        !out.contains("exec_failed") && !err.contains("exec_failed"),
        "the SIGINT broke the call instead of being passed on: {out} {err}"
    );
    assert_eq!(
        (o.status.code(), out.as_str()),
        (Some(130), "ready\n"),
        "stderr: {err}"
    );
    let got = mock.got.try_recv().expect("the mock never got the SIGINT");
    assert_eq!(got.sig, libc::SIGINT as i64);
    (got, first, ended)
}

/// N1: a SIGINT landing while the client waits on the socket is passed on to the command, and the call ends with its
/// exit, not `exec_failed`. The wait (`poll(2)`) is never restarted after the handler: it ends with `EINTR`.
#[test]
fn a_sigint_during_the_read_is_passed_on() {
    let mock = signal_mock(Duration::ZERO, Duration::ZERO);
    let (got, _, _) = sigint_is_passed_on(mock, feed_once(Vec::new()), Duration::from_millis(200), 1);
    assert!(got.stdin.is_empty());
}

/// R2-m1: a SIGINT landing while stdin waits on a full socket is not a failed send: the stdin sent before the SIGINT
/// arrives intact once the server reads again, then the SIGINT (queued behind the stdin the socket had not taken),
/// then the command's exit. Three of them, 200 ms apart, each landing mid-wait.
#[test]
fn a_sigint_against_a_full_socket_is_passed_on() {
    let mock = signal_mock(Duration::from_millis(2000), Duration::ZERO);
    let (got, _, _) = sigint_is_passed_on(
        mock,
        feed_once(patterned(32 << 20)),
        Duration::from_millis(500),
        3,
    );
    assert_patterned_prefix(&got.stdin);
}

/// P2-1: stdin that never ends, into a server that reads it slowly, never holds a SIGINT back: the client always has
/// another chunk queued (a stdin pipe outruns a socket read at 64 KiB per 5 ms), yet the signal reaches the server
/// promptly, behind a bounded, intact prefix of the stdin, and the call ends with the command's 130. A client that
/// sends stdin until its queue runs dry never sends the signal at all here.
#[test]
fn a_sigint_is_passed_on_through_endless_stdin() {
    let mock = signal_mock(Duration::ZERO, Duration::from_millis(5));
    let (got, first, ended) = sigint_is_passed_on(mock, feed_endless, Duration::from_millis(300), 1);
    assert_patterned_prefix(&got.stdin);
    let took = got.at.saturating_duration_since(first);
    // What arrived after the SIGINT was already in flight: the socket buffers and at most a chunk or two.
    let after: usize = got
        .chunks
        .iter()
        .filter(|(t, _)| *t > first)
        .map(|(_, n)| n)
        .sum();
    eprintln!(
        "endless stdin: signal {took:?} after the SIGINT, behind {} bytes ({after} sent after it)",
        got.stdin.len()
    );
    assert!(
        took < Duration::from_secs(3),
        "the SIGINT reached the server {took:?} after it was sent, behind {after} more bytes of stdin"
    );
    assert!(
        after < 1 << 20,
        "{after} bytes of stdin went ahead of the SIGINT after it was sent"
    );
    assert!(
        ended < Duration::from_secs(5),
        "the call ended {ended:?} after the SIGINT"
    );
}

/// R2 Minor 2: a server that stops reading never holds the exit 124 past the deadline for the 30 s write timeout. The
/// client's stdin fills the socket, so the deadline passes with stdin waiting on it, and the teardown's SIGKILL
/// and Close that follow hit the same full socket. No write runs past the deadline (the last ones get 100 ms between
/// them), however many calls a send takes, and the call ends with 124 shortly after it.
#[test]
fn the_deadline_holds_against_a_full_socket() {
    const COMMAND: Duration = Duration::from_millis(1500);
    // Reads nothing past the client's first frame for longer than this test may take.
    let mock = signal_mock(Duration::from_secs(14), Duration::ZERO);
    let t = Instant::now();
    let ms = COMMAND.as_millis().to_string();
    let mut exec = spawn_exec(
        &mock.url,
        &[("PILL_SANDBOX_HOME_COMMAND_MS", ms.as_str())],
        feed_endless,
    );
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    loop {
        if exec.child().try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "the exec was still running {:?} after it started, past its {COMMAND:?} deadline",
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let took = t.elapsed();
    let o = exec.output();
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(
        !out.contains(TOKEN) && !err.contains(TOKEN),
        "secret leaked: {out} {err}"
    );
    assert_eq!(o.status.code(), Some(124), "stdout: {out} stderr: {err}");
    assert!(err.contains("ran past"), "stderr: {err}");
    eprintln!("full socket: exit 124 {took:?} after the start, deadline {COMMAND:?}");
    assert!(
        took < COMMAND + Duration::from_millis(1500),
        "the exit 124 came {took:?} after the start, past the {COMMAND:?} deadline"
    );
}

/// What `exit_mock` hands back: its URL, when it sent the exit, and the hold on its socket (dropping it lets go).
type ExitMock = (
    String,
    std::sync::mpsc::Receiver<Instant>,
    std::sync::mpsc::Sender<()>,
);

/// A one-session exec WebSocket that sends `ready\n`, reads the client's first frame from inside its loop and then no
/// more (the client's stdin fills the socket), sends the command's exit with `code` `after` that, and holds the socket
/// open, unread, until the hold is dropped (or `MOCK_LIMIT`).
fn exit_mock(code: i64, after: Duration) -> ExitMock {
    use tungstenite::Message;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (sent_tx, sent) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let Some(mut ws) = accept_exec(l) else {
            return;
        };
        if ws
            .send(Message::Binary([&[1u8][..], b"ready\n"].concat().into()))
            .is_err()
        {
            return;
        }
        if !matches!(ws.read(), Ok(Message::Binary(_)) | Ok(Message::Text(_))) {
            return;
        }
        std::thread::sleep(after);
        let exit = format!(r#"{{"type":"exit","code":{code}}}"#);
        if ws.send(Message::Text(exit.into())).is_err() {
            return;
        }
        let _ = sent_tx.send(Instant::now());
        // Up, but read no more: the client's Close (and the stdin queued before it) meets a full socket.
        let _ = held.recv_timeout(MOCK_LIMIT);
        drop(ws);
    });
    (url, sent, release)
}

/// M5: the command's exit, read while the client's stdin waits on a socket the server no longer reads, ends the call
/// with that exit at once. The Close that follows it gets `LAST_WRITES` on the full socket, not the 30 s
/// `WRITE_TIMEOUT` of a blocking write, nor the command's deadline.
#[test]
fn exit_does_not_block_behind_a_full_socket() {
    let (url, sent, release) = exit_mock(7, Duration::from_millis(1000));
    let mut exec = spawn_exec(&url, &[], feed_endless);
    let at = sent
        .recv_timeout(Duration::from_secs(5))
        .expect("the mock never sent the exit");
    loop {
        if exec.child().try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            at.elapsed() < Duration::from_secs(10),
            "the exec was still running {:?} after the exit was sent",
            at.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let took = at.elapsed();
    let o = exec.output();
    drop(release);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(
        !out.contains(TOKEN) && !err.contains(TOKEN),
        "secret leaked: {out} {err}"
    );
    assert_eq!(
        (o.status.code(), out.as_str()),
        (Some(7), "ready\n"),
        "stderr: {err}"
    );
    eprintln!("full socket: exit 7 {took:?} after the mock sent it");
    assert!(
        took < Duration::from_secs(2),
        "the exit came {took:?} after the mock sent it"
    );
}

/// A one-session exec WebSocket that is `cat`: every stdin chunk comes back as stdout, in frames of at most `piece`
/// bytes (as a command's pipe hands its output on, in smaller pieces than the client's 64 KiB stdin chunks), and the
/// EOF is answered with exit 0. One thread, blocking: while the client does not read its output, the mock's send
/// waits and it reads no more stdin, as home-sandboxd and the guest do once a command's stdout is full. Small socket
/// buffers both ways, so that happens within a few hundred KiB.
fn echo_mock(piece: usize) -> String {
    use tungstenite::Message;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    set_int_opt(&l, libc::SOL_SOCKET, libc::SO_SNDBUF, 16 << 10);
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let Some(mut ws) = accept_exec(l) else {
            return;
        };
        loop {
            match ws.read() {
                Ok(Message::Binary(b)) => {
                    for c in b.chunks(piece) {
                        if ws.send(Message::Binary([&[1u8][..], c].concat().into())).is_err() {
                            return;
                        }
                    }
                }
                Ok(Message::Text(t)) => {
                    let m: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                    if m["type"] == "eof" {
                        if ws
                            .send(Message::Text(r#"{"type":"exit","code":0}"#.into()))
                            .is_ok()
                        {
                            while !matches!(ws.read(), Ok(Message::Close(_)) | Err(_)) {}
                        }
                        return;
                    }
                }
                Ok(_) => {}
                Err(_) => return,
            }
        }
    });
    url
}

/// Streaming stdin and streaming output never wait on each other: 8 MiB through a command whose output follows its
/// input (the mock's `cat`) comes back intact, in order, with the command's exit 0, within seconds. A client that sends
/// stdin chunk after chunk without reading in between fills the way back: the server's sends wait, it stops reading
/// stdin, the client's send waits out its 30 s write timeout, and the call crawls on at a frame per timeout.
#[test]
fn streaming_stdin_and_output_stay_full_duplex() {
    const LEN: usize = 8 << 20;
    let url = echo_mock(4 << 10);
    let t = Instant::now();
    let mut exec = spawn_exec(&url, &[], feed_once(patterned(LEN)));
    let pid = exec.child().id() as libc::pid_t;
    // The output is read as it comes (the child blocks on a full stdout pipe otherwise), on a thread of its own.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(exec.output());
    });
    let Ok(o) = rx.recv_timeout(Duration::from_secs(20)) else {
        // SAFETY: a plain kill(2) to the child (not yet reaped: the thread still waits for it).
        unsafe { libc::kill(pid, libc::SIGKILL) };
        panic!("the exec was still running 20 s after it started: stdin and output stalled each other");
    };
    let took = t.elapsed();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!err.contains(TOKEN), "secret leaked: {err}");
    assert_eq!(o.status.code(), Some(0), "stderr: {err}");
    assert_eq!(
        o.stdout.len(),
        LEN,
        "stdout is not the stdin's length; stderr: {err}"
    );
    if let Some(i) = (0..LEN).find(|&i| o.stdout[i] != pattern(i)) {
        panic!("stdout differs from the stdin at byte {i} of {LEN}");
    }
    eprintln!("full duplex: {LEN} bytes in and back out in {took:?}");
    assert!(
        took < Duration::from_secs(10),
        "{LEN} bytes took {took:?} in and back out"
    );
}

// ---- out-of-band signals over HTTP ----

/// What the out-of-band mock saw, in order.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    /// `POST .../signal`: its path, its signal, and whether it carried the token.
    Post(String, i64, bool),
    /// A `signal` frame on the WebSocket.
    InBand(i64),
}

struct OobMock {
    url: String,
    /// The client is in its loop and has read what the mock said first, `started` included (its Pong arrived).
    started: std::sync::mpsc::Receiver<()>,
    seen: std::sync::Arc<std::sync::Mutex<Vec<Seen>>>,
}

impl OobMock {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// Waits up to 5 s for `n` things seen.
    fn wait(&self, n: usize) -> Vec<Seen> {
        let t = Instant::now();
        while self.seen().len() < n {
            assert!(t.elapsed() < Duration::from_secs(5), "only {:?}", self.seen());
            std::thread::sleep(Duration::from_millis(10));
        }
        self.seen()
    }
}

/// One HTTP request on `s`: its path, body and Authorization header.
fn read_http(s: &std::net::TcpStream) -> Option<(String, String, String)> {
    use std::io::{BufRead, Read};
    let mut r = std::io::BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let path = line.split_whitespace().nth(1)?.to_string();
    let (mut len, mut auth) = (0usize, String::new());
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        if h == "\r\n" || h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':')?;
        match k.to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().ok()?,
            "authorization" => auth = v.trim().to_string(),
            _ => {}
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some((path, String::from_utf8_lossy(&body).into_owned(), auth))
}

/// When the out-of-band mock says `started`.
#[derive(Clone, Copy, PartialEq)]
enum Started {
    /// Never (a daemon from before out-of-band signals).
    Never,
    /// First thing, as home-sandboxd does.
    AtOnce,
    /// Only once it has read the client's first in-band `signal` frame (a signal caught before `started` arrived).
    AfterFirstSignal,
}

/// A home-sandboxd for one exec, on one port: its exec WebSocket and the out-of-band signal endpoint. The WebSocket
/// says `started` (exec id `ex_cli`) as `started` says, then `ready\n`, reads up to the client's answer to a Ping and,
/// with `hold`, nothing more ever (the client's stdin fills the socket); else it reads on, keeping the `signal` frames,
/// and ends the command at a SIGTERM. The n-th `POST .../signal` is answered `answers[n]` (the last one past the end):
/// a `200` ends the command with that signal. A command ends with the exit a signalled one gives (`-sig`).
fn oob_mock(started: Started, hold: bool, answers: &'static [(u16, &'static str)]) -> OobMock {
    use std::sync::{mpsc, Arc, Mutex};
    use tungstenite::Message;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    small_buffers(&l);
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (started_tx, started_rx) = mpsc::channel();
    let (exit_tx, exit_rx) = mpsc::channel::<i64>();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let s2 = seen.clone();
    std::thread::spawn(move || {
        let t = Instant::now();
        let mut posts = 0usize;
        let mut ws_thread = Some((started_tx, exit_rx));
        while t.elapsed() < MOCK_LIMIT {
            let c = match l.accept() {
                Ok((c, _)) => c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => return,
            };
            c.set_nonblocking(false).unwrap();
            c.set_read_timeout(Some(MOCK_LIMIT)).unwrap();
            let mut peek = [0u8; 256];
            let n = c.peek(&mut peek).unwrap_or(0);
            if String::from_utf8_lossy(&peek[..n]).contains("/exec/ws") {
                let Some((started_tx, exit_rx)) = ws_thread.take() else {
                    return;
                };
                let s3 = s2.clone();
                std::thread::spawn(move || {
                    let Ok(mut ws) = tungstenite::accept(c) else {
                        return;
                    };
                    if !matches!(ws.read(), Ok(Message::Text(_))) {
                        return;
                    }
                    let say_started = || Message::Text(r#"{"type":"started","exec_id":"ex_cli"}"#.into());
                    if started == Started::AtOnce && ws.send(say_started()).is_err() {
                        return;
                    }
                    let mut first_signal = true;
                    let ready = Message::Binary([&[1u8][..], b"ready\n"].concat().into());
                    if ws.send(ready).is_err() {
                        return;
                    }
                    // The Pong is the proof that the client read all of the above. Its EOF is none: it comes with the
                    // start frame, before the client reads anything.
                    if ws.send(Message::Ping(Vec::new().into())).is_err() {
                        return;
                    }
                    loop {
                        match ws.read() {
                            Ok(Message::Pong(_)) => break,
                            Ok(Message::Binary(_)) | Ok(Message::Text(_)) => {}
                            _ => return,
                        }
                    }
                    let _ = started_tx.send(());
                    let _ = ws.get_mut().set_read_timeout(Some(Duration::from_millis(20)));
                    let t = Instant::now();
                    let code = loop {
                        if t.elapsed() > MOCK_LIMIT {
                            return;
                        }
                        if let Ok(code) = exit_rx.try_recv() {
                            break code;
                        }
                        if hold {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        match ws.read() {
                            Ok(Message::Text(t)) => {
                                let m: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                                if m["type"] == "signal" {
                                    let sig = m["signal"].as_i64().unwrap_or(0);
                                    s3.lock().unwrap().push(Seen::InBand(sig));
                                    if sig == libc::SIGTERM as i64 {
                                        break -sig;
                                    }
                                    if std::mem::take(&mut first_signal)
                                        && started == Started::AfterFirstSignal
                                        && ws.send(say_started()).is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(tungstenite::Error::Io(e))
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => return,
                        }
                    };
                    let exit = format!(r#"{{"type":"exit","code":{code}}}"#);
                    if ws.send(Message::Text(exit.into())).is_ok() && !hold {
                        // Read on to the client's Close.
                        while t.elapsed() < MOCK_LIMIT {
                            match ws.read() {
                                Ok(Message::Close(_)) => break,
                                Ok(_) => {}
                                Err(tungstenite::Error::Io(e))
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                    ) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    // `hold`: dropped with the client's stdin unread once the test is done with it.
                    std::thread::sleep(if hold {
                        Duration::from_secs(2)
                    } else {
                        Duration::ZERO
                    });
                });
                continue;
            }
            let Some((path, body, auth)) = read_http(&c) else {
                continue;
            };
            let sig = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null)["signal"]
                .as_i64()
                .unwrap_or(0);
            s2.lock()
                .unwrap()
                .push(Seen::Post(path, sig, auth == format!("Bearer {TOKEN}")));
            let (status, code) = answers[posts.min(answers.len() - 1)];
            posts += 1;
            let answer = if status == 200 {
                r#"{"delivered":true}"#.to_string()
            } else {
                format!(r#"{{"error":{{"code":"{code}","message":"m"}}}}"#)
            };
            use std::io::Write;
            let mut c = c;
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            if status == 200 {
                let _ = exit_tx.send(-sig);
            }
        }
    });
    OobMock {
        url,
        started: started_rx,
        seen,
    }
}

/// Signals the exec's child with `sig`.
fn kill(exec: &mut Exec, sig: libc::c_int) {
    let pid = exec.child().id() as libc::pid_t;
    // SAFETY: a plain kill(2) to the child's pid (not yet reaped: `exec` owns it).
    assert_eq!(unsafe { libc::kill(pid, sig) }, 0);
}

/// Waits up to `limit` for the exec to end; its exit code, stdout and stderr (no secret in either).
fn finish(mut exec: Exec, limit: Duration, what: &str) -> (Option<i32>, String, String) {
    let t = Instant::now();
    while exec.child().try_wait().unwrap().is_none() {
        assert!(
            t.elapsed() < limit,
            "{what}: the exec was still running after {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let o = exec.output();
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(
        !out.contains(TOKEN) && !err.contains(TOKEN),
        "secret leaked: {out} {err}"
    );
    (o.status.code(), out, err)
}

const SIGNAL_PATH: &str = "/v1/sandboxes/sbx_1/exec/ex_cli/signal";

/// The proof on the client's side: megabytes of stdin the server never reads (6 MiB into a socket that took a few
/// KiB), then a real SIGTERM: it goes as `POST .../exec/ex_cli/signal` at once, never behind the stdin, and the call
/// ends with the command's 143 promptly.
#[test]
fn a_sigterm_goes_out_of_band_past_megabytes_of_unread_stdin() {
    let mock = oob_mock(Started::AtOnce, true, &[(200, "")]);
    let mut exec = spawn_exec(&mock.url, &[], feed_once(patterned(6 << 20)));
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    // Let stdin fill the socket the server does not read.
    std::thread::sleep(Duration::from_millis(500));
    let t = Instant::now();
    kill(&mut exec, libc::SIGTERM);
    let (code, out, err) = finish(exec, Duration::from_secs(10), "SIGTERM");
    let took = t.elapsed();
    assert_eq!((code, out.as_str()), (Some(143), "ready\n"), "stderr: {err}");
    assert_eq!(
        mock.seen(),
        [Seen::Post(SIGNAL_PATH.into(), libc::SIGTERM as i64, true)]
    );
    eprintln!("out of band: SIGTERM ended the call {took:?} after it was sent");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Past the deadline with the same unread stdin (endless, this time): the SIGKILL goes out of band, and the call ends
/// with 124 promptly.
#[test]
fn the_deadline_s_sigkill_goes_out_of_band_past_unread_stdin() {
    const COMMAND: Duration = Duration::from_millis(1500);
    let mock = oob_mock(Started::AtOnce, true, &[(200, "")]);
    let ms = COMMAND.as_millis().to_string();
    let t = Instant::now();
    let exec = spawn_exec(
        &mock.url,
        &[("PILL_SANDBOX_HOME_COMMAND_MS", ms.as_str())],
        feed_endless,
    );
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    let (code, _, err) = finish(exec, Duration::from_secs(10), "deadline");
    let took = t.elapsed();
    assert_eq!(code, Some(124), "stderr: {err}");
    assert!(err.contains("ran past"), "stderr: {err}");
    assert_eq!(
        mock.seen(),
        [Seen::Post(SIGNAL_PATH.into(), libc::SIGKILL as i64, true)]
    );
    assert!(took < COMMAND + Duration::from_millis(1500), "{took:?}");
}

/// A daemon that refuses the out-of-band signal (`answer`): the signal goes in band instead, and so does every later
/// one, without another request (SIGINT, then SIGTERM: one POST, both frames, in order).
fn refused_signals_fall_back_in_band(answer: &'static [(u16, &'static str)]) {
    let mock = oob_mock(Started::AtOnce, false, answer);
    let mut exec = spawn_exec(&mock.url, &[], feed_once(Vec::new()));
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    kill(&mut exec, libc::SIGINT);
    mock.wait(2);
    kill(&mut exec, libc::SIGTERM);
    let (code, out, err) = finish(exec, Duration::from_secs(10), "fallback");
    assert_eq!((code, out.as_str()), (Some(143), "ready\n"), "stderr: {err}");
    assert_eq!(
        mock.seen(),
        [
            Seen::Post(SIGNAL_PATH.into(), libc::SIGINT as i64, true),
            Seen::InBand(libc::SIGINT as i64),
            Seen::InBand(libc::SIGTERM as i64),
        ]
    );
}

/// A guest agent without out-of-band control (`501 unsupported`).
#[test]
fn an_unsupported_out_of_band_signal_falls_back_in_band_for_good() {
    refused_signals_fall_back_in_band(&[(501, "unsupported")]);
}

/// A daemon without the endpoint (the router's `404 not_found`), and one whose request failed (`502`).
#[test]
fn a_daemon_without_the_endpoint_gets_signals_in_band() {
    refused_signals_fall_back_in_band(&[(404, "not_found")]);
    refused_signals_fall_back_in_band(&[(502, "agent_unavailable")]);
}

/// `404 exec_not_found` is no refusal (the command has ended): nothing goes in band, and the next signal goes out of
/// band again.
#[test]
fn an_ended_exec_sends_nothing_in_band() {
    let mock = oob_mock(Started::AtOnce, false, &[(404, "exec_not_found"), (200, "")]);
    let mut exec = spawn_exec(&mock.url, &[], feed_once(Vec::new()));
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    kill(&mut exec, libc::SIGINT);
    mock.wait(1);
    std::thread::sleep(Duration::from_millis(300));
    kill(&mut exec, libc::SIGTERM);
    let (code, _, err) = finish(exec, Duration::from_secs(10), "exec_not_found");
    assert_eq!(code, Some(143), "stderr: {err}");
    assert_eq!(
        mock.seen(),
        [
            Seen::Post(SIGNAL_PATH.into(), libc::SIGINT as i64, true),
            Seen::Post(SIGNAL_PATH.into(), libc::SIGTERM as i64, true),
        ]
    );
}

/// A daemon that never says `started` (before out-of-band signals): every signal in band, no request at all.
#[test]
fn without_a_started_frame_signals_stay_in_band() {
    let mock = oob_mock(Started::Never, false, &[(200, "")]);
    let mut exec = spawn_exec(&mock.url, &[], feed_once(Vec::new()));
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    kill(&mut exec, libc::SIGTERM);
    let (code, out, err) = finish(exec, Duration::from_secs(10), "no started");
    assert_eq!((code, out.as_str()), (Some(143), "ready\n"), "stderr: {err}");
    assert_eq!(mock.seen(), [Seen::InBand(libc::SIGTERM as i64)]);
}

/// P2-1: a signal caught before `started` arrived went in band, behind whatever stdin the socket held. Every later one
/// goes in band too, behind it, even once the exec has an id: out of band, it could reach the command first. (SIGINT
/// before `started`, SIGTERM after it: both in band, in order, and not one request.)
#[test]
fn a_signal_sent_in_band_before_started_keeps_later_ones_in_band() {
    let mock = oob_mock(Started::AfterFirstSignal, false, &[(200, "")]);
    let mut exec = spawn_exec(&mock.url, &[], feed_once(Vec::new()));
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    kill(&mut exec, libc::SIGINT);
    assert_eq!(mock.wait(1), [Seen::InBand(libc::SIGINT as i64)]);
    // The mock says `started` now: let the client read it.
    std::thread::sleep(Duration::from_millis(300));
    kill(&mut exec, libc::SIGTERM);
    let (code, out, err) = finish(exec, Duration::from_secs(10), "in band before started");
    assert_eq!((code, out.as_str()), (Some(143), "ready\n"), "stderr: {err}");
    assert_eq!(
        mock.seen(),
        [
            Seen::InBand(libc::SIGINT as i64),
            Seen::InBand(libc::SIGTERM as i64)
        ],
        "a signal after `started` overtook the one before it out of band"
    );
}

/// The other half of P2-1: a signal sent in band before `started` is no refusal of out of band itself, so the SIGKILL
/// past the deadline still goes out of band (its order does not matter).
#[test]
fn the_deadline_s_sigkill_goes_out_of_band_after_a_signal_in_band_before_started() {
    const COMMAND: Duration = Duration::from_millis(1500);
    let mock = oob_mock(Started::AfterFirstSignal, false, &[(200, "")]);
    let ms = COMMAND.as_millis().to_string();
    let t = Instant::now();
    let mut exec = spawn_exec(
        &mock.url,
        &[("PILL_SANDBOX_HOME_COMMAND_MS", ms.as_str())],
        feed_once(Vec::new()),
    );
    mock.started
        .recv_timeout(Duration::from_secs(5))
        .expect("the exec never got into its loop");
    kill(&mut exec, libc::SIGINT);
    assert_eq!(mock.wait(1), [Seen::InBand(libc::SIGINT as i64)]);
    let (code, _, err) = finish(exec, Duration::from_secs(10), "deadline");
    assert_eq!(code, Some(124), "stderr: {err}");
    assert!(
        t.elapsed() < COMMAND + Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(
        mock.wait(2),
        [
            Seen::InBand(libc::SIGINT as i64),
            Seen::Post(SIGNAL_PATH.into(), libc::SIGKILL as i64, true)
        ]
    );
}

/// OSS Phase 2: the create body on the wire, from the built binary. No create says `persistent` (a Pill thread's
/// sandbox is ephemeral by home-sandboxd's default, and a daemon from before Phase 2 refuses the unknown field, #664
/// P1-3), and `--isolated` names Pill's own node state as the extra scrub (`.pill`) with the staged `.pill/bin` kept,
/// since home-sandboxd no longer hardcodes either.
#[test]
fn create_omits_persistent_and_sends_the_isolated_scrub_lists() {
    use std::io::Write;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut c, _)) = l.accept() else { return };
            c.set_read_timeout(Some(MOCK_LIMIT)).unwrap();
            let Some((path, body, _)) = read_http(&c) else {
                return;
            };
            let answer = r#"{"id":"sbx_0123456789abcdef","state":"running"}"#;
            let _ = write!(
                c,
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            let _ = tx.send((path, serde_json::from_str(&body).unwrap_or(Value::Null)));
        }
    });
    let secret = format!(r#"{{"url":"{url}","token":"{TOKEN}"}}"#);
    let base = ["create", "--image", "default", "--thread", "thr_1"];
    for (isolated, want) in [
        (
            false,
            serde_json::json!({"image": "generic", "thread": "thr_1", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16}),
        ),
        (
            true,
            serde_json::json!({"image": "generic", "thread": "thr_1", "vcpu": 2, "mem_mib": 2048, "disk_gib": 16,
                "isolated": true, "isolate_scrub_extra": [".pill"], "isolate_preserve": [".pill/bin"]}),
        ),
    ] {
        let mut args = base.to_vec();
        if isolated {
            args.push("--isolated");
        }
        let (code, out, err, _) = run(&args, Some(&secret), &[]);
        assert_eq!(code, 0, "{out} {err}");
        assert_eq!(
            json(&out),
            serde_json::json!({"id": "sbx_0123456789abcdef", "state": "running"})
        );
        let (path, sent) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(path, "/v1/sandboxes");
        assert_eq!(sent, want, "--isolated={isolated}");
    }
}
