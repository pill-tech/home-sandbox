//! P2-B over the real binary's `--unix` listener: the agent keeps its own `oom_score_adj` (`-1000` in the guest,
//! from `sbx-init`; here a raised value any user may set), and every command it runs starts at `0`.

use sbx_proto::{read_msg, write_msg, ExecStart, Message};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const RAISED: i32 = 500;

struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn read_adj(path: &str) -> String {
    std::fs::read_to_string(path).unwrap().trim().to_string()
}

#[test]
fn unix_agent_keeps_its_own_oom_score_adj_and_children_get_zero() {
    // The agent inherits this process's value, as it inherits sbx-init's -1000 in the guest.
    std::fs::write("/proc/self/oom_score_adj", RAISED.to_string()).unwrap();
    assert_eq!(read_adj("/proc/self/oom_score_adj"), RAISED.to_string());
    let d = tempfile::tempdir().unwrap();
    let sock = d.path().join("agent.sock");
    let agent = Agent(
        Command::new(env!("CARGO_BIN_EXE_sbx-guest-agent"))
            .arg("--unix")
            .arg(&sock)
            .arg("--sync-root")
            .arg(d.path())
            .arg("--no-poweroff")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let t0 = Instant::now();
    let mut c = loop {
        match UnixStream::connect(&sock) {
            Ok(c) => break c,
            Err(_) if t0.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("agent never listened: {e}"),
        }
    };
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    assert_eq!(
        read_adj(&format!("/proc/{}/oom_score_adj", agent.0.id())),
        RAISED.to_string(),
        "the agent keeps its own value"
    );
    write_msg(
        &mut c,
        &Message::ExecStart(ExecStart {
            cmd: vec!["cat".into(), "/proc/self/oom_score_adj".into()],
            ..Default::default()
        }),
    )
    .unwrap();
    write_msg(&mut c, &Message::StdinEof).unwrap();
    let (mut out, mut err) = (vec![], vec![]);
    let code = loop {
        match read_msg(&mut c).unwrap() {
            Message::Stdout(b) => out.extend(b),
            Message::Stderr(b) => err.extend(b),
            Message::ExecExit { code } => break code,
            m => panic!("unexpected {m:?}"),
        }
    };
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(
        String::from_utf8_lossy(&out).trim(),
        "0",
        "exec'd child starts at 0"
    );
}
