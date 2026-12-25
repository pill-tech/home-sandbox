//! `Proc*` requests over a socket pair.

use crate::procs::{MAX_PROCS_RUNNING, MAX_PROCS_TOTAL, PROC_TOTAL_BUFFER_BUDGET_BYTES};
use crate::testutil::{ask, code, connect, eventually, REFUSE_THREAD};
use crate::AgentConfig;
use sbx_proto::*;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

struct T {
    dir: tempfile::TempDir,
    cfg: AgentConfig,
}

impl Drop for T {
    fn drop(&mut self) {
        ask(&self.cfg, &Message::Shutdown);
    }
}

fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    T {
        cfg: AgentConfig::simulated(dir.path()),
        dir,
    }
}

fn sh(id: &str, script: &str) -> ProcStart {
    ProcStart {
        proc_id: id.into(),
        cmd: vec!["sh".into(), "-c".into(), script.into()],
        ..Default::default()
    }
}

/// What an attach brought.
#[derive(Debug, Default)]
struct Got {
    out: Vec<u8>,
    err: Vec<u8>,
    /// Bytes said to be missing, in the head and later.
    dropped: u64,
    late: Vec<ProcTruncated>,
}

struct Attach {
    c: UnixStream,
    head: ProcAttachHead,
    pos: u64,
    got: Got,
}

impl Attach {
    /// The next message; output must go on exactly where the last one ended.
    fn step(&mut self) -> Option<ProcAttachEnd> {
        match read_msg(&mut self.c).unwrap() {
            Message::ProcOutput(o) => {
                assert_eq!(o.offset, self.pos, "a gap nobody told");
                assert!(!o.data.is_empty() && o.data.len() <= CHUNK);
                self.pos += o.data.len() as u64;
                match o.stream {
                    STREAM_STDOUT => self.got.out.extend(o.data),
                    _ => self.got.err.extend(o.data),
                }
                None
            }
            Message::ProcTruncated(t) => {
                assert_eq!(
                    (t.from_cursor, t.to_cursor - t.from_cursor),
                    (self.pos, t.dropped_bytes)
                );
                self.pos = t.to_cursor;
                self.got.dropped += t.dropped_bytes;
                self.got.late.push(t);
                None
            }
            Message::ProcAttachEnd(e) => {
                assert_eq!(e.next_cursor, self.pos);
                Some(e)
            }
            m => panic!("{m:?}"),
        }
    }

    fn end(mut self) -> (Got, ProcAttachEnd) {
        loop {
            if let Some(e) = self.step() {
                return (self.got, e);
            }
        }
    }
}

impl T {
    fn start(&self, r: ProcStart) -> ProcInfo {
        match ask(&self.cfg, &Message::ProcStart(r)) {
            Message::ProcInfo(i) => i,
            m => panic!("{m:?}"),
        }
    }

    fn status(&self, id: &str) -> Result<ProcInfo, String> {
        match ask(&self.cfg, &Message::ProcStatus { proc_id: id.into() }) {
            Message::ProcInfo(i) => Ok(i),
            m => Err(code(&m).to_string()),
        }
    }

    fn exited(&self, id: &str) -> ProcInfo {
        eventually("still running", || {
            self.status(id).unwrap().state == ProcState::Exited
        });
        self.status(id).unwrap()
    }

    fn attach(&self, id: &str, cursor: u64, follow: bool) -> Attach {
        let mut c = connect(&self.cfg);
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let r = ProcAttachReq {
            proc_id: id.into(),
            cursor,
            follow,
        };
        write_msg(&mut c, &Message::ProcAttach(r)).unwrap();
        match read_msg(&mut c).unwrap() {
            Message::ProcAttachHead(head) => Attach {
                c,
                pos: head.start_cursor,
                got: Got {
                    dropped: head.dropped_bytes,
                    ..Default::default()
                },
                head,
            },
            m => panic!("{m:?}"),
        }
    }

    fn stdin(&self, id: &str, data: &[u8], eof: bool) -> Result<(u64, bool), String> {
        let r = ProcStdin {
            proc_id: id.into(),
            eof,
            data: data.to_vec(),
        };
        match ask(&self.cfg, &Message::ProcStdin(r)) {
            Message::ProcStdinOk { written, eof } => Ok((written, eof)),
            m => Err(code(&m).to_string()),
        }
    }

    fn signal(&self, id: &str, signal: i32) -> Message {
        let proc_id = id.into();
        ask(&self.cfg, &Message::ProcSignal { proc_id, signal })
    }

    fn delete(&self, id: &str, force: bool) -> Message {
        let proc_id = id.into();
        ask(&self.cfg, &Message::ProcDelete { proc_id, force })
    }

    fn ids(&self, include_exited: bool) -> Vec<String> {
        match ask(&self.cfg, &Message::ProcList { include_exited }) {
            Message::ProcListOk { processes } => processes.into_iter().map(|p| p.id).collect(),
            m => panic!("{m:?}"),
        }
    }

    fn pid_in(&self, file: &str) -> i32 {
        let p = self.dir.path().join(file);
        let read = || std::fs::read_to_string(&p).ok()?.trim().parse().ok();
        eventually("no pid file", || read().is_some());
        read().unwrap()
    }
}

/// Whether `pid` runs (a zombie does not).
fn alive(pid: i32) -> bool {
    state(pid).is_some_and(|s| s != 'Z')
}

fn state(pid: i32) -> Option<char> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    s.rsplit_once(") ")?.1.chars().next()
}

#[test]
fn a_process_outlives_its_connection_and_keeps_its_output() {
    let t = setup();
    let mut r = sh(
        "p1",
        "echo out; echo err >&2; printf '%s ' \"$A\" \"$PATH\"; pwd; exit 7",
    );
    r.env.insert("A".into(), "b c".into());
    let i = t.start(r);
    assert_eq!(
        (&*i.id, i.buffer_bytes, i.stdin_open),
        ("p1", PROC_DEFAULT_BUFFER_BYTES, false)
    );
    assert_eq!(i.cwd, t.dir.path().to_str().unwrap());
    let i = t.exited("p1");
    assert_eq!((i.exit_code, i.signal), (Some(7), None));
    assert_eq!(
        i.retain_until.unwrap() - i.exited_at.unwrap(),
        i64::from(PROC_DEFAULT_RETAIN_S)
    );
    let (got, end) = t.attach("p1", 0, true).end();
    let cwd = t.dir.path().canonicalize().unwrap();
    assert_eq!(
        String::from_utf8(got.out).unwrap(),
        format!("out\nb c {} {}\n", crate::BASE_PATH, cwd.display())
    );
    assert_eq!(got.err, b"err\n");
    assert_eq!(
        (end.exit_code, end.exited, end.next_cursor),
        (Some(7), true, i.head_cursor)
    );
    assert_eq!(
        (i.tail_cursor, i.dropped_bytes, u64::from(i.buffered_bytes)),
        (0, 0, i.head_cursor)
    );
    eventually("never reaped", || state(i.pid as i32).is_none());
    assert_eq!(t.ids(true), ["p1"]);
    assert!(t.ids(false).is_empty());
}

#[test]
fn bad_starts_are_refused_and_take_no_place() {
    let t = setup();
    let with = |f: &dyn Fn(&mut ProcStart)| {
        let mut r = sh("p", "true");
        f(&mut r);
        code(&ask(&t.cfg, &Message::ProcStart(r))).to_string()
    };
    assert_eq!(with(&|r| r.cmd = vec!["no-such-program".into()]), "bad_request");
    assert_eq!(with(&|r| r.cwd = Some("/no/such/dir".into())), "bad_request");
    assert_eq!(with(&|r| r.cmd.push("a\0b".into())), "bad_request");
    // Longer than the kernel passes on (128 KiB).
    assert_eq!(with(&|r| r.cmd.push("x".repeat(200_000))), "bad_request");
    assert_eq!(with(&|r| r.cwd = Some("a\0b".into())), "bad_request");
    assert_eq!(
        with(&|r| drop(r.env.insert("A=B".into(), "".into()))),
        "bad_request"
    );
    assert_eq!(
        with(&|r| r.buffer_bytes = Some(PROC_MIN_BUFFER_BYTES - 1)),
        "bad_request"
    );
    assert_eq!(
        with(&|r| r.buffer_bytes = Some(PROC_MAX_BUFFER_BYTES + 1)),
        "bad_request"
    );
    assert_eq!(with(&|r| r.retain_s = Some(PROC_MAX_RETAIN_S + 1)), "bad_request");
    assert_eq!(with(&|r| r.proc_id = "a/b".into()), "bad_frame");
    assert!(t.ids(true).is_empty());
    t.start(sh("p", "sleep 60"));
    assert_eq!(with(&|_| ()), "duplicate_proc_id");
    assert_eq!(t.ids(false), ["p"]);
    for m in [
        Message::ProcStatus { proc_id: "q".into() },
        Message::ProcSignal {
            proc_id: "q".into(),
            signal: 9,
        },
        Message::ProcDelete {
            proc_id: "q".into(),
            force: true,
        },
        Message::ProcAttach(ProcAttachReq {
            proc_id: "q".into(),
            cursor: 0,
            follow: true,
        }),
    ] {
        assert_eq!(code(&ask(&t.cfg, &m)), "process_not_found");
    }
    assert_eq!(t.stdin("q", b"", true).unwrap_err(), "process_not_found");
}

/// Attached, hung up and attached again where it stopped, several at once: each sees every byte once.
#[test]
fn attaching_again_at_the_cursor_misses_nothing() {
    let t = setup();
    let script =
        "i=0; while [ $i -lt 3000 ]; do echo line $i; i=$((i+1)); [ $((i % 100)) = 0 ] && sleep 0.01; done";
    t.start(sh("p", script));
    let want: String = (0..3000).map(|i| format!("line {i}\n")).collect();
    std::thread::scope(|s| {
        for hops in 1..5 {
            let (t, want) = (&t, &want);
            s.spawn(move || {
                let (mut all, mut cursor) = (vec![], 0);
                loop {
                    let mut a = t.attach("p", cursor, true);
                    let mut end = None;
                    for _ in 0..hops * 7 {
                        end = a.step();
                        if end.is_some() {
                            break;
                        }
                    }
                    cursor = a.pos;
                    assert_eq!(a.got.dropped, 0);
                    all.extend(a.got.out);
                    if let Some(end) = end {
                        assert_eq!(end.exit_code, Some(0));
                        break;
                    }
                }
                assert_eq!(String::from_utf8(all).unwrap(), *want);
            });
        }
    });
    let past = ProcAttachReq {
        proc_id: "p".into(),
        cursor: want.len() as u64 + 1,
        follow: false,
    };
    assert_eq!(code(&ask(&t.cfg, &Message::ProcAttach(past))), "bad_request");
    // At the very end: nothing but the exit.
    let (got, end) = t.attach("p", want.len() as u64, true).end();
    assert!(got.out.is_empty() && end.exited);
}

#[test]
fn a_wrapped_buffer_says_what_is_gone() {
    let t = setup();
    let mut r = sh(
        "p",
        "head -c 10000 /dev/zero | tr '\\0' a; printf %s end; exec sleep 60",
    );
    r.buffer_bytes = Some(4096);
    t.start(r);
    eventually("no output", || t.status("p").unwrap().head_cursor == 10_003);
    let i = t.status("p").unwrap();
    assert_eq!(
        (i.tail_cursor, i.dropped_bytes, i.buffered_bytes),
        (5907, 5907, 4096)
    );
    // Without `follow` it ends with what there is, though the process runs on.
    for (cursor, dropped) in [(0, 5907), (5906, 1), (5907, 0), (10_000, 0)] {
        let a = t.attach("p", cursor, false);
        let h = &a.head;
        assert_eq!((h.truncated, h.dropped_bytes), (dropped > 0, dropped));
        assert_eq!((h.requested_cursor, h.start_cursor), (cursor, cursor + dropped));
        assert_eq!((h.state, h.exit_code), (ProcState::Running, None));
        let (got, end) = a.end();
        assert_eq!(got.out.len() as u64, 10_003 - cursor - dropped);
        assert!(got.out.ends_with(b"end"));
        assert_eq!(
            (end.exited, end.exit_code, end.next_cursor),
            (false, None, 10_003)
        );
    }
}

/// An attached host that does not read holds nobody up: the process goes on, and the host is told what it missed.
#[test]
fn a_slow_attach_is_told_what_it_missed() {
    let t = setup();
    let mut r = sh(
        "p",
        "read x; head -c 2000000 /dev/zero; echo; echo done > finished",
    );
    r.stdin_open = true;
    r.buffer_bytes = Some(PROC_MIN_BUFFER_BYTES * 4);
    t.start(r);
    let a = t.attach("p", 0, true);
    assert_eq!(t.stdin("p", b"\n", false).unwrap(), (1, false));
    eventually("the process waits for the host", || {
        t.dir.path().join("finished").exists()
    });
    let (got, end) = a.end();
    assert!(!got.late.is_empty());
    assert_eq!(got.out.len() as u64 + got.dropped, 2_000_001);
    assert_eq!((end.next_cursor, end.exit_code), (2_000_001, Some(0)));
}

#[test]
fn stdin_is_written_closed_and_bounded() {
    let t = setup();
    let open = |id: &str, script: &str| ProcStart {
        stdin_open: true,
        ..sh(id, script)
    };
    assert!(t.start(open("cat", "cat")).stdin_open);
    assert_eq!(t.stdin("cat", b"one ", false).unwrap(), (4, false));
    assert_eq!(t.stdin("cat", b"two", true).unwrap(), (3, true));
    let (got, end) = t.attach("cat", 0, true).end();
    assert_eq!((&*got.out, end.exit_code), (&b"one two"[..], Some(0)));
    assert_eq!(t.stdin("cat", b"x", false).unwrap_err(), "conflict");
    assert!(!t.status("cat").unwrap().stdin_open);

    // Nobody reads: what fits the pipe is taken and counted, and then nothing, within the time allowed.
    t.start(open("deaf", "exec sleep 60"));
    let t0 = Instant::now();
    let big = vec![b'x'; PROC_MAX_STDIN_BYTES];
    let (n, eof) = t.stdin("deaf", &big, true).unwrap();
    assert!(n > 0 && n < big.len() as u64 && !eof, "{n}");
    assert!(
        t.status("deaf").unwrap().stdin_open,
        "not closed behind half of it"
    );
    assert_eq!(t.stdin("deaf", b"x", false).unwrap_err(), "stdin_full");
    assert!(t0.elapsed() < Duration::from_secs(15));
    let over = vec![0; PROC_MAX_STDIN_BYTES + 1];
    assert_eq!(t.stdin("deaf", &over, false).unwrap_err(), "payload_too_large");

    // Without a pipe, or with one the process closed.
    t.start(sh("none", "cat; exec sleep 60"));
    assert_eq!(t.stdin("none", b"x", false).unwrap_err(), "conflict");
    t.start(open("closed", "exec <&-; echo; exec sleep 60"));
    eventually("no output", || t.status("closed").unwrap().head_cursor == 1);
    assert_eq!(t.stdin("closed", b"x", false).unwrap_err(), "conflict");
    assert!(!t.status("closed").unwrap().stdin_open);
}

#[test]
fn a_signal_reaches_the_whole_group_and_only_while_it_runs() {
    let t = setup();
    t.start(sh("p", "sleep 60 & echo $! > child; echo $$ > leader; wait"));
    let (child, leader) = (t.pid_in("child"), t.pid_in("leader"));
    assert_eq!(leader as u32, t.status("p").unwrap().pid);
    for bad in [0, 65, -9] {
        assert_eq!(code(&t.signal("p", bad)), "invalid_signal");
    }
    assert_eq!(t.signal("p", libc::SIGTERM), Message::Pong);
    let i = t.exited("p");
    assert_eq!(
        (i.exit_code, i.signal),
        (Some(128 + libc::SIGTERM), Some(libc::SIGTERM))
    );
    eventually("the child survived", || !alive(child));
    // Never to whoever has the pid now.
    assert_eq!(code(&t.signal("p", libc::SIGTERM)), "conflict");
}

/// What an exited process leaves in its group is ended after the grace; what left the group lives on, and does not
/// hold the exit back for good.
#[test]
fn what_a_process_leaves_behind() {
    let t = setup();
    // In the group, with its output closed: the exit is reported at once, the leader stays unreaped until the kill.
    t.start(sh("quiet", "sleep 60 >/dev/null 2>&1 & echo $! > quiet"));
    let i = t.exited("quiet");
    let child = t.pid_in("quiet");
    assert!(alive(child), "the exit waited for the grace");
    assert_eq!(state(i.pid as i32), Some('Z'), "its pid could be reused");
    eventually("the child survived", || !alive(child));
    eventually("never reaped", || state(i.pid as i32).is_none());

    // In a session of its own, still writing: the exit is reported, and nothing it says later counts.
    let script = "setsid sh -c 'echo $$ > own; sleep 5; echo late; echo $? > wrote' & echo hi; sleep 0.3";
    t.start(sh("daemon", script));
    let own = t.pid_in("own");
    t.exited("daemon");
    let head = t.status("daemon").unwrap().head_cursor;
    assert_eq!(head, 3);
    assert!(alive(own));
    eventually("stopped by its closed output", || {
        std::fs::read_to_string(t.dir.path().join("wrote")).is_ok_and(|s| s == "0\n")
    });
    assert_eq!(t.status("daemon").unwrap().head_cursor, head);
}

#[test]
fn delete_needs_force_while_it_runs_and_frees_at_once() {
    let t = setup();
    t.start(sh("p", "trap '' TERM; sleep 60 & echo $! > child; wait; wait"));
    let child = t.pid_in("child");
    assert_eq!(code(&t.delete("p", false)), "conflict");
    let a = t.attach("p", 0, true);
    assert_eq!(
        t.delete("p", true),
        Message::ProcDeleted {
            proc_id: "p".into(),
            killed: true
        }
    );
    assert_eq!(t.status("p").unwrap_err(), "process_not_found");
    assert_eq!(a.end().1.exit_code, Some(128 + libc::SIGKILL));
    eventually("the child survived", || !alive(child));
    t.start(sh("p", "exit 3"));
    t.exited("p");
    assert_eq!(
        t.delete("p", false),
        Message::ProcDeleted {
            proc_id: "p".into(),
            killed: false
        }
    );
    assert!(t.ids(true).is_empty());
}

#[test]
fn exited_processes_are_kept_for_their_time_and_no_longer() {
    let t = setup();
    t.start(ProcStart {
        retain_s: Some(1),
        ..sh("short", "true")
    });
    t.start(ProcStart {
        retain_s: Some(0),
        ..sh("none", "true")
    });
    t.start(sh("long", "true"));
    t.exited("long");
    eventually("not evicted", || t.ids(true) == ["long"]);
    assert_eq!(t.status("short").unwrap_err(), "process_not_found");
}

#[test]
fn counts_and_buffers_are_capped_and_the_oldest_exited_goes_first() {
    let t = setup();
    let small = |id: &str, script: &str| ProcStart {
        buffer_bytes: Some(PROC_MIN_BUFFER_BYTES),
        ..sh(id, script)
    };
    for i in 0..MAX_PROCS_TOTAL {
        t.start(small(&format!("e{i}"), "true"));
        t.exited(&format!("e{i}"));
    }
    t.start(small("one-more", "true"));
    let ids = t.ids(true);
    assert_eq!(ids.len(), MAX_PROCS_TOTAL);
    assert!(!ids.contains(&"e0".into()) && ids.contains(&"e1".into()));
    for i in 0..MAX_PROCS_RUNNING {
        t.start(small(&format!("r{i}"), "exec sleep 60"));
    }
    let refused = |r| code(&ask(&t.cfg, &Message::ProcStart(r))).to_string();
    assert_eq!(refused(small("no", "true")), "limit_exceeded");
    assert_eq!(
        t.ids(false).len(),
        MAX_PROCS_RUNNING,
        "a running one is never evicted"
    );
    for i in 0..MAX_PROCS_RUNNING {
        t.delete(&format!("r{i}"), true);
    }
    // The budget: four of the largest buffers, and not a small one more.
    let large = |id: &str| ProcStart {
        buffer_bytes: Some(PROC_MAX_BUFFER_BYTES),
        ..sh(id, "exec sleep 60")
    };
    let n = PROC_TOTAL_BUFFER_BUDGET_BYTES / PROC_MAX_BUFFER_BYTES as usize;
    for i in 0..n {
        t.start(large(&format!("l{i}")));
    }
    assert_eq!(t.ids(true).len(), n, "the exited ones made room");
    assert_eq!(refused(small("no", "true")), "limit_exceeded");
    t.delete("l0", true);
    t.start(small("yes", "true"));
    t.exited("yes");
    // Refused for want of room beside those that run: the exited one stays.
    t.start(ProcStart {
        buffer_bytes: Some(PROC_MIN_BUFFER_BYTES * 2),
        ..large("m")
    });
    assert_eq!(refused(large("no")), "limit_exceeded");
    assert!(t.ids(true).contains(&"yes".into()));
}

#[test]
fn a_shutdown_kills_them_all_and_starts_none() {
    let t = setup();
    t.start(sh(
        "p",
        "trap '' TERM; echo $$ > leader; sleep 60 & echo $! > child; wait; wait",
    ));
    let (leader, child) = (t.pid_in("leader"), t.pid_in("child"));
    let a = t.attach("p", 0, true);
    assert_eq!(ask(&t.cfg, &Message::Shutdown), Message::Pong);
    assert_eq!(a.end().1.exit_code, Some(128 + libc::SIGKILL));
    eventually("something survived", || !alive(leader) && !alive(child));
    let again = Message::ProcStart(sh("q", "true"));
    assert_eq!(code(&ask(&t.cfg, &again)), "shutting_down");
}

/// Its children start with the OOM score of any command, not the agent's own.
#[test]
fn a_process_does_not_inherit_the_agents_oom_score() {
    crate::testutil::raise_own_oom_score_adj();
    let t = setup();
    t.start(sh("p", "cat /proc/self/oom_score_adj"));
    assert_eq!(t.attach("p", 0, true).end().0.out, b"0\n");
}

#[test]
fn without_a_thread_nothing_is_left_running() {
    let t = setup();
    for name in ["proc-out", "proc-err", "proc-wait"] {
        REFUSE_THREAD.with(|r| r.set(Some(name)));
        let r = crate::procs::start(sh("p", "echo $$ > leader; exec sleep 60"), &t.cfg);
        REFUSE_THREAD.with(|r| r.set(None));
        assert_eq!(r.unwrap_err().code, "resources", "{name}");
        assert!(t.ids(true).is_empty());
        if let Ok(pid) = std::fs::read_to_string(t.dir.path().join("leader")) {
            assert_eq!(state(pid.trim().parse().unwrap_or(0)), None, "{name}: not reaped");
        }
    }
}

/// An idle attach notices that its host has gone, without a byte of output.
#[test]
fn an_idle_attach_ends_with_its_host() {
    let t = setup();
    t.start(sh("p", "exec sleep 60"));
    let active = || t.cfg.active_conns.load(std::sync::atomic::Ordering::SeqCst);
    let a = t.attach("p", 0, true);
    eventually("not the attach alone", || active() == 1);
    drop(a);
    eventually("the attach still counts", || active() == 0);
}

#[test]
fn a_long_command_is_shown_short() {
    let t = setup();
    let mut r = sh("p", "true");
    r.cmd
        .extend((0..100).map(|i| format!("{i}\u{1}{}", "\"".repeat(5000))));
    let i = t.start(r);
    assert_eq!(&i.cmd[..2], ["sh", "-c"]);
    let json = serde_len(&i.cmd);
    assert!(json <= 17 * 1024, "{json}");
    assert_eq!(i.cmd.last().unwrap(), "...");
}

fn serde_len(cmd: &[String]) -> usize {
    cmd.iter().map(|a| crate::fs::json_len(a) + 1).sum()
}

/// A detached process gets from an OCI image what an exec gets: its environment and its directory.
#[test]
fn an_oci_base_gives_a_process_its_environment_and_directory() {
    let mut t = setup();
    let app = t.dir.path().join("app");
    std::fs::create_dir(&app).unwrap();
    t.cfg.oci_runtime = Some(std::sync::Arc::new(crate::oci_runtime::OciRuntime {
        env: ["PATH=/opt/x:/usr/bin:/bin", "WHO=image"]
            .map(String::from)
            .to_vec(),
        working_dir: app.to_str().unwrap().into(),
        home: "/home/app".into(),
        ..Default::default()
    }));
    let i = t.start(sh("p", "echo $PATH $HOME $WHO; pwd"));
    assert_eq!(i.cwd, app.to_str().unwrap());
    let (got, _) = t.attach("p", 0, true).end();
    let want = format!("/opt/x:/usr/bin:/bin /home/app image\n{}\n", app.display());
    assert_eq!(String::from_utf8_lossy(&got.out), want);
}

/// Needs root: and its user, for good. Never as root, and `/dev/null`, its stdin, stays everybody's.
#[test]
fn an_oci_base_drops_a_process_to_its_user() {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not root: skipped");
        return;
    }
    let mut t = setup();
    let rt = crate::oci_runtime::OciRuntime {
        uid: 65532,
        gid: 65531,
        supplementary_gids: vec![65531, 70],
        working_dir: "/".into(),
        ..Default::default()
    };
    t.cfg.oci_runtime = Some(std::sync::Arc::new(rt.clone()));
    let null = || {
        std::fs::metadata("/dev/null")
            .map(|m| (m.uid(), m.gid()))
            .unwrap()
    };
    let before = null();
    let ids =
        "grep -E '^(Uid|Gid|Groups|CapEff):' /proc/self/status | tr -s '\\t ' ' '; echo hi >/dev/stdout";
    let want = format!(
        "Uid: 65532 65532 65532 65532\nGid: 65531 65531 65531 65531\nGroups: 70 65531 \nCapEff: {}\nhi\n",
        "0".repeat(16)
    );
    for (id, stdin_open) in [("null", false), ("pipe", true)] {
        t.start(ProcStart {
            stdin_open,
            ..sh(id, ids)
        });
        let (got, _) = t.attach(id, 0, true).end();
        assert_eq!(String::from_utf8_lossy(&got.out), want, "{id}: {got:?}");
    }
    assert_eq!(null(), before);
    // A user that cannot be taken: it does not start.
    let bad = crate::oci_runtime::OciRuntime { uid: u32::MAX, ..rt };
    t.cfg.oci_runtime = Some(std::sync::Arc::new(bad));
    let refused = ask(&t.cfg, &Message::ProcStart(sh("bad", "id -u")));
    assert_eq!(code(&refused), "bad_request");
}
