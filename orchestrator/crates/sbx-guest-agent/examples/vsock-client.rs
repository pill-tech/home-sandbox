//! Host-side test client for a guest agent behind Firecracker's hybrid vsock socket (used by
//! scripts/kvm-smoke.sh; production traffic goes through home-sandboxd).
//!
//!   vsock-client --uds PATH ping [--wait SECS]
//!   vsock-client --uds PATH exec [--exec-id ID] -- CMD [ARGS...]
//!                                 stdin/stdout/stderr passed through, exits with CMD's code. The exec is named
//!                                 `ID` (default: a random `ex_<32 hex>`) for
//!                                 out-of-band control; SIGTERM/SIGINT to this client send `ExecKill` for it on a
//!                                 fresh connection (so the remote group dies however much stdin is unread) and
//!                                 exit 128 + the signal.
//!   vsock-client --uds PATH signal ID SIGNO           ExecSignal: send SIGNO to exec ID's process group
//!   vsock-client --uds PATH kill ID                   ExecKill: SIGKILL exec ID's group, wait for the reap
//!   vsock-client --uds PATH sync [PATH]               tar on stdout
//!   vsock-client --uds PATH shutdown

use sbx_proto::{
    parse_handshake_reply, read_msg, valid_exec_id, write_msg, ExecStart, Message, AGENT_PORT, CHUNK,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn connect(uds: &str) -> Result<UnixStream, String> {
    let mut s = UnixStream::connect(uds).map_err(|e| format!("{uds}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(format!("CONNECT {AGENT_PORT}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while s.read(&mut b).map_err(|e| e.to_string())? == 1 && b[0] != b'\n' {
        line.push(b[0]);
    }
    parse_handshake_reply(&String::from_utf8_lossy(&line)).map_err(|e| e.to_string())?;
    s.set_read_timeout(None).ok();
    Ok(s)
}

fn ping(uds: &str) -> Result<(), String> {
    let mut s = connect(uds)?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    write_msg(&mut s, &Message::Ping).map_err(|e| e.to_string())?;
    match read_msg(&mut s).map_err(|e| e.to_string())? {
        Message::Pong => Ok(()),
        m => Err(format!("unexpected {m:?}")),
    }
}

/// A random exec id, `ex_<32 hex>` (128 bits from /dev/urandom).
fn random_exec_id() -> Result<String, String> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(format!(
        "ex_{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}

/// One out-of-band control request on a fresh connection; `Ok` on `Pong`.
fn control(uds: &str, m: Message) -> Result<(), String> {
    let mut s = connect(uds)?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    write_msg(&mut s, &m).map_err(|e| e.to_string())?;
    match read_msg(&mut s).map_err(|e| e.to_string())? {
        Message::Pong => Ok(()),
        Message::Error { code, message } => Err(format!("{code}: {message}")),
        m => Err(format!("unexpected {m:?}")),
    }
}

/// Set once SIGTERM/SIGINT is being handled: from then on only the signal thread ends the process (after the
/// `ExecKill` answer), never the exec's own stream. The kill makes the guest send `ExecExit` (137) on that stream,
/// often before the `ExecKill` answer, and the main thread would otherwise exit on it with the kill unconfirmed.
static TERMINATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Block SIGTERM and SIGINT in this thread (and every thread it starts from here on), and wait for them on a thread
/// of their own: on one, `ExecKill` the exec on a fresh connection (the exec's own stream may be stuck behind unread
/// stdin), wait for the answer (at most 5 s), say what it came to on stderr and exit 128 + the signal.
fn kill_on_term(uds: String, id: String) -> Result<(), String> {
    // SAFETY: a zeroed sigset_t is initialised by sigemptyset; the calls only touch this local set and this thread's
    // signal mask.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        let r = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        if r != 0 {
            return Err(format!(
                "pthread_sigmask: {}",
                std::io::Error::from_raw_os_error(r)
            ));
        }
        set
    };
    std::thread::spawn(move || {
        let mut sig: libc::c_int = 0;
        // SAFETY: sigwait on a valid, initialised set with the signals blocked in every thread.
        while unsafe { libc::sigwait(&set, &mut sig) } != 0 {}
        TERMINATING.store(true, std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let (u2, i2) = (uds.clone(), id.clone());
        std::thread::spawn(move || {
            let _ = tx.send(control(&u2, Message::ExecKill { id: i2 }));
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => eprintln!("vsock-client: signal {sig}: exec {id} killed"),
            Ok(Err(e)) => eprintln!("vsock-client: signal {sig}: ExecKill {id}: {e}"),
            Err(_) => eprintln!("vsock-client: signal {sig}: ExecKill {id}: no answer within 5 s"),
        }
        std::process::exit(128 + sig);
    });
    Ok(())
}

fn run(args: &[String]) -> Result<i32, String> {
    let (uds, cmd) = match args {
        [flag, uds, rest @ ..] if flag == "--uds" && !rest.is_empty() => (uds.as_str(), rest),
        _ => return Err("usage: vsock-client --uds PATH ping|exec|signal|kill|sync|shutdown".into()),
    };
    match cmd[0].as_str() {
        "ping" => {
            let wait = match cmd.get(1).map(String::as_str) {
                Some("--wait") => cmd.get(2).and_then(|s| s.parse().ok()).unwrap_or(30),
                _ => 0,
            };
            let t = Instant::now();
            loop {
                match ping(uds) {
                    Ok(()) => {
                        eprintln!("pong after {} ms", t.elapsed().as_millis());
                        return Ok(0);
                    }
                    Err(e) if t.elapsed().as_secs() >= wait => return Err(e),
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        }
        "exec" => {
            let mut rest = &cmd[1..];
            let id = match rest {
                [flag, id, tail @ ..] if flag == "--exec-id" => {
                    rest = tail;
                    id.clone()
                }
                _ => random_exec_id()?,
            };
            if !valid_exec_id(&id) {
                return Err(format!("bad exec id {id:?}: 1..=128 of [A-Za-z0-9_-]"));
            }
            let argv: Vec<String> = rest.iter().skip_while(|a| *a == "--").cloned().collect();
            if argv.is_empty() {
                return Err("exec needs a command".into());
            }
            // Before any other thread exists, so they all inherit the blocked mask.
            kill_on_term(uds.to_string(), id.clone())?;
            let mut s = connect(uds)?;
            write_msg(
                &mut s,
                &Message::ExecStart(ExecStart {
                    cmd: argv,
                    exec_id: Some(id),
                    ..Default::default()
                }),
            )
            .map_err(|e| e.to_string())?;
            let mut w = s.try_clone().map_err(|e| e.to_string())?;
            std::thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                let mut stdin = std::io::stdin();
                while let Ok(n) = stdin.read(&mut buf) {
                    if n == 0 || write_msg(&mut w, &Message::Stdin(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                let _ = write_msg(&mut w, &Message::StdinEof);
                // Keep the write side open until the process ends; closing it kills the remote group.
                std::thread::park();
            });
            loop {
                match read_msg(&mut s).map_err(|e| e.to_string())? {
                    Message::Stdout(b) => {
                        std::io::stdout().write_all(&b).ok();
                        std::io::stdout().flush().ok();
                    }
                    Message::Stderr(b) => {
                        std::io::stderr().write_all(&b).ok();
                    }
                    Message::ExecExit { code } => return Ok(code),
                    Message::Error { code, message } => return Err(format!("{code}: {message}")),
                    _ => {}
                }
            }
        }
        "signal" => {
            let (Some(id), Some(signo)) = (cmd.get(1), cmd.get(2).and_then(|s| s.parse::<i32>().ok())) else {
                return Err("usage: vsock-client --uds PATH signal EXEC_ID SIGNO".into());
            };
            control(
                uds,
                Message::ExecSignal {
                    id: id.clone(),
                    signal: signo,
                },
            )?;
            Ok(0)
        }
        "kill" => {
            let Some(id) = cmd.get(1) else {
                return Err("usage: vsock-client --uds PATH kill EXEC_ID".into());
            };
            control(uds, Message::ExecKill { id: id.clone() })?;
            Ok(0)
        }
        "sync" => {
            let mut s = connect(uds)?;
            write_msg(
                &mut s,
                &Message::SyncStart {
                    path: cmd.get(1).cloned(),
                },
            )
            .map_err(|e| e.to_string())?;
            let mut out = std::io::stdout();
            loop {
                match read_msg(&mut s).map_err(|e| e.to_string())? {
                    Message::SyncChunk(b) => out.write_all(&b).map_err(|e| e.to_string())?,
                    Message::SyncDone { bytes } => {
                        eprintln!("synced {bytes} bytes");
                        return Ok(0);
                    }
                    Message::Error { code, message } => return Err(format!("{code}: {message}")),
                    m => return Err(format!("unexpected {m:?}")),
                }
            }
        }
        "shutdown" => {
            let mut s = connect(uds)?;
            write_msg(&mut s, &Message::Shutdown).map_err(|e| e.to_string())?;
            match read_msg(&mut s) {
                Ok(Message::Pong) => Ok(0),
                other => Err(format!("no shutdown ack: {other:?}")),
            }
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = run(&args);
    if TERMINATING.load(std::sync::atomic::Ordering::SeqCst) {
        // The signal thread is killing the exec: it reports and exits (within its 5 s bound), not this one.
        loop {
            std::thread::park();
        }
    }
    match r {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("vsock-client: {e}");
            ExitCode::from(125)
        }
    }
}
