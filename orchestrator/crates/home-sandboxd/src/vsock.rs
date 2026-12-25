//! Host side of the guest-agent protocol over Firecracker's hybrid vsock Unix socket.

use sbx_proto::asyncio::{read_msg, vsock_handshake, write_msg};
use sbx_proto::{Message, ProtoError, AGENT_PORT};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::UnixStream;

/// The lowest uid a VM's `vsock.sock` may belong to when the daemon runs as root (`SBX_VM_UID_BASE`, set once by
/// `main`). While it is 0 (unit tests, whose fake guests' sockets belong to whoever runs them) only the file-type
/// checks apply.
static OWNER_UID_FLOOR: AtomicU32 = AtomicU32::new(0);

/// `main`: every VMM runs as `vm_uid_base + cid`, so a `vsock.sock` owned by anything below is not a VMM's.
pub fn set_owner_uid_floor(uid: u32) {
    OWNER_UID_FLOOR.store(uid, Ordering::SeqCst);
}

/// #77 #14: the path the root daemon is about to connect to must really be a VMM's socket, not a link a compromised
/// VMM (which owns its run dir) planted to another VM's socket or anything else: `uds` itself is no symlink and is a
/// Unix socket, its directory is no symlink, and when `euid` is root and a `floor` is set, its owner is a VM uid
/// (`>= floor`, never root).
pub fn check_socket(uds: &Path, euid: u32, floor: u32) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let parent = uds
        .parent()
        .ok_or_else(|| format!("{}: no parent directory", uds.display()))?;
    let pm = std::fs::symlink_metadata(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    if pm.file_type().is_symlink() || !pm.is_dir() {
        return Err(format!(
            "{}: not a directory (a symlink?): refusing",
            parent.display()
        ));
    }
    let m = std::fs::symlink_metadata(uds).map_err(|e| format!("{}: {e}", uds.display()))?;
    if m.file_type().is_symlink() {
        return Err(format!("{}: is a symlink: refusing", uds.display()));
    }
    if !m.file_type().is_socket() {
        return Err(format!("{}: not a Unix socket: refusing", uds.display()));
    }
    if euid == 0 && floor > 0 && (m.uid() == 0 || m.uid() < floor) {
        return Err(format!(
            "{}: owned by uid {}, not a VM uid (>= {floor}): refusing",
            uds.display(),
            m.uid()
        ));
    }
    Ok(())
}

pub async fn connect(uds: &Path) -> Result<UnixStream, String> {
    // SAFETY: geteuid has no failure mode.
    let euid = unsafe { libc::geteuid() };
    check_socket(uds, euid, OWNER_UID_FLOOR.load(Ordering::SeqCst))?;
    let fut = async {
        let mut s = UnixStream::connect(uds).await.map_err(|e| e.to_string())?;
        vsock_handshake(&mut s, AGENT_PORT)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(s)
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "vsock connect timed out".to_string())?
}

pub async fn ping(uds: &Path) -> Result<(), String> {
    let mut s = connect(uds).await?;
    write_msg(&mut s, &Message::Ping)
        .await
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(2), read_msg(&mut s)).await {
        Ok(Ok(Message::Pong)) => Ok(()),
        Ok(Ok(m)) => Err(format!("unexpected answer {m:?}")),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("ping timed out".into()),
    }
}

/// Poll `Ping` until the agent answers or `timeout` passes.
pub async fn wait_ready(uds: &Path, timeout: Duration) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = String::from("no attempt");
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, ping(uds)).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last = e,
            Err(_) => last = "ping timed out".into(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!(
        "guest agent not ready after {}s: {last}",
        timeout.as_secs()
    ))
}

/// Ask the guest to sync and power off.
pub async fn shutdown(uds: &Path) -> Result<(), String> {
    let mut s = connect(uds).await?;
    write_msg(&mut s, &Message::Shutdown)
        .await
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(2), read_msg(&mut s)).await {
        Ok(Ok(Message::Pong)) => Ok(()),
        _ => Err("guest did not acknowledge shutdown".into()),
    }
}

/// `PrepareSnapshot { freeze }`: the guest cleans, trims and (with `freeze`) freezes its upper file system. With
/// `frozen: true` the returned connection holds the freeze: pass it to [`thaw`] as soon as the clone is taken
/// (dropping it thaws too, and the guest thaws by itself after its 10 s deadline).
pub async fn prepare_snapshot(
    uds: &Path,
    freeze: bool,
    timeout: Duration,
) -> Result<(sbx_proto::SnapshotPrep, Option<UnixStream>), String> {
    let mut s = connect(uds).await?;
    write_msg(&mut s, &Message::PrepareSnapshot { freeze })
        .await
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(timeout, read_msg(&mut s)).await {
        Ok(Ok(Message::PrepareSnapshotDone(p))) => {
            let held = p.frozen.then_some(s);
            Ok((p, held))
        }
        Ok(Ok(Message::Error { code, message })) => {
            Err(format!("guest refused the snapshot ({code}): {message}"))
        }
        Ok(Ok(m)) => Err(format!(
            "unexpected answer {m:?} (an agent without snapshot support?)"
        )),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "the guest's snapshot preparation took longer than {} s",
            timeout.as_secs()
        )),
    }
}

/// End a freeze. `Ok(true)` when the guest had already thawed on its own (deadline): the clone is not
/// trustworthy then.
pub async fn thaw(mut s: UnixStream) -> Result<bool, String> {
    write_msg(&mut s, &Message::ThawSnapshot)
        .await
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(5), read_msg(&mut s)).await {
        Ok(Ok(Message::ThawSnapshotDone { auto_thawed })) => Ok(auto_thawed),
        Ok(Ok(m)) => Err(format!("unexpected answer to ThawSnapshot: {m:?}")),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("the guest did not confirm the thaw".into()),
    }
}

/// Why a loopback tunnel into the guest could not be opened.
#[derive(Debug, PartialEq, Eq)]
pub enum TunnelErr {
    /// Nothing listens on that guest port (or the port was refused): a `502` to the client.
    Refused(String),
    /// The agent is unreachable or answered nonsense.
    Agent(String),
}

/// Phase 4: open a raw byte stream to the guest's `127.0.0.1:<port>` (`TcpConnect` -> `TcpConnected`). The guest
/// agent bounds its own connect at 5 s; this waits at most 8 s for its answer.
pub async fn tcp_tunnel(uds: &Path, port: u16) -> Result<UnixStream, TunnelErr> {
    let mut s = connect(uds).await.map_err(TunnelErr::Agent)?;
    write_msg(&mut s, &Message::TcpConnect { port })
        .await
        .map_err(|e| TunnelErr::Agent(e.to_string()))?;
    match tokio::time::timeout(Duration::from_secs(8), read_msg(&mut s)).await {
        Ok(Ok(Message::TcpConnected)) => Ok(s),
        Ok(Ok(Message::Error { code, message })) if code == "connect_failed" || code == "invalid_port" => {
            Err(TunnelErr::Refused(message))
        }
        Ok(Ok(Message::Error { code, message })) => Err(TunnelErr::Agent(format!("{code}: {message}"))),
        Ok(Ok(m)) => Err(TunnelErr::Agent(format!(
            "unexpected answer {m:?} (an agent without TcpConnect?)"
        ))),
        Ok(Err(e)) => Err(TunnelErr::Agent(e.to_string())),
        Err(_) => Err(TunnelErr::Agent("the guest did not answer TcpConnect".into())),
    }
}

/// Run one short internal command in the guest (no stdin) and return its exit code and stderr (at most 4 KiB).
pub async fn exec_simple(uds: &Path, cmd: &[&str], timeout: Duration) -> Result<(i32, String), String> {
    let fut = async {
        let mut s = connect(uds).await?;
        let start = sbx_proto::ExecStart {
            cmd: cmd.iter().map(|a| a.to_string()).collect(),
            env: Default::default(),
            cwd: Some("/".into()),
            // The daemon's own work, whatever user the base's image names.
            root: true,
            ..Default::default()
        };
        write_msg(&mut s, &Message::ExecStart(start))
            .await
            .map_err(|e| e.to_string())?;
        write_msg(&mut s, &Message::StdinEof)
            .await
            .map_err(|e| e.to_string())?;
        let mut err = Vec::new();
        loop {
            match read_msg(&mut s).await.map_err(|e| e.to_string())? {
                Message::Stdout(_) => {}
                Message::Stderr(b) => {
                    if err.len() < 4096 {
                        err.extend_from_slice(&b[..b.len().min(4096 - err.len())]);
                    }
                }
                Message::ExecExit { code } => return Ok((code, String::from_utf8_lossy(&err).into_owned())),
                Message::Error { code, message } => return Err(format!("{code}: {message}")),
                m => return Err(format!("unexpected answer {m:?}")),
            }
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("the guest command took longer than {} s", timeout.as_secs()))?
}

/// Why the guest did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskErr {
    /// A guest agent from before this request.
    Unsupported,
    /// The guest's own refusal, in its own words: untrusted.
    Guest { code: String, message: String },
    /// It did not take the request, or did not answer, in time.
    Timeout,
    /// The request does not fit a frame.
    TooLarge,
    /// The connection broke, for this payload-free reason (`proto_err_kind`).
    Broken(String),
}

impl From<ProtoError> for AskErr {
    fn from(e: ProtoError) -> AskErr {
        AskErr::Broken(crate::api::proto_err_kind(&e))
    }
}

/// What an agent that predates a frame's tag answers it with (`serve_conn`'s `bad_frame`).
fn is_unknown_tag(code: &str, message: &str) -> bool {
    code == "bad_frame" && message.starts_with("unknown frame tag ")
}

/// Send one frame of a request.
pub async fn tell(s: &mut UnixStream, m: &Message, within: Duration) -> Result<(), AskErr> {
    match tokio::time::timeout(within, write_msg(s, m)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(ProtoError::TooLarge(_))) => Err(AskErr::TooLarge),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(AskErr::Timeout),
    }
}

/// The guest's next frame; an `Error` one is an error.
pub async fn hear(s: &mut UnixStream, within: Duration) -> Result<Message, AskErr> {
    match tokio::time::timeout(within, read_msg(s)).await {
        Ok(Ok(Message::Error { code, message })) if is_unknown_tag(&code, &message) => {
            Err(AskErr::Unsupported)
        }
        Ok(Ok(Message::Error { code, message })) => Err(AskErr::Guest { code, message }),
        Ok(Ok(m)) => Ok(m),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(AskErr::Timeout),
    }
}

/// What an out-of-band exec control request (`ExecSignal`/`ExecKill`/`ExecResize`) came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecControlResult {
    /// Done (`Pong`): the signal was sent (or queued for an exec still starting), or the group is killed and reaped.
    Ok,
    /// No such exec: it has ended (or, right after `ExecStart`, the guest has not read it yet).
    NotFound,
    /// A guest agent from before out-of-band control: use the in-band path.
    Unsupported,
    /// Anything else (unreachable agent, timeout, refusal), as a short, single-line, payload-free kind that is safe
    /// for the journal: `connect`, `write_timeout`, `write:<proto kind>`, `no_answer`, a read error's proto kind
    /// (`closed`, `io:<ErrorKind>`, `bad_payload`, `too_large`, `empty`, `unknown_tag`, `handshake`),
    /// `agent:<code>` (the guest's error code, only when it is 1..=32 of `[a-z0-9_]`, else `agent:other`) or
    /// `unexpected:<frame>`. Never anything the guest wrote beyond such a code, never its message.
    Err(String),
}

/// The guest's error code, if it is a plain short code; else `other`. Its message is never used.
pub(crate) fn agent_code_kind(code: &str) -> String {
    let plain = (1..=32).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain {
        format!("agent:{code}")
    } else {
        "agent:other".into()
    }
}

/// A frame's kind, for an answer that makes no sense here (never its contents).
pub(crate) fn frame_kind(m: &Message) -> &'static str {
    match m {
        Message::Ping => "ping",
        Message::Pong => "pong",
        Message::ExecStart(_) => "exec_start",
        Message::Stdin(_) => "stdin",
        Message::StdinEof => "stdin_eof",
        Message::Stdout(_) => "stdout",
        Message::Stderr(_) => "stderr",
        Message::Signal(_) => "signal",
        Message::ExecExit { .. } => "exec_exit",
        Message::SyncStart { .. } => "sync_start",
        Message::SyncChunk(_) => "sync_chunk",
        Message::SyncDone { .. } => "sync_done",
        Message::Shutdown => "shutdown",
        Message::Error { .. } => "error",
        Message::PrepareSnapshot { .. } => "prepare_snapshot",
        Message::PrepareSnapshotDone(_) => "prepare_snapshot_done",
        Message::ThawSnapshot => "thaw_snapshot",
        Message::ThawSnapshotDone { .. } => "thaw_snapshot_done",
        Message::TcpConnect { .. } => "tcp_connect",
        Message::TcpConnected => "tcp_connected",
        Message::ExecSignal { .. } => "exec_signal",
        Message::ExecKill { .. } => "exec_kill",
        Message::Resize { .. } => "resize",
        Message::ExecResize { .. } => "exec_resize",
        Message::FsStat(_) => "fs_stat",
        Message::FsStatOk(_) => "fs_stat_ok",
        Message::FsList(_) => "fs_list",
        Message::FsListOk(_) => "fs_list_ok",
        Message::FsRead(_) => "fs_read",
        Message::FsReadHead(_) => "fs_read_head",
        Message::FsChunk(_) => "fs_chunk",
        Message::FsDone { .. } => "fs_done",
        Message::FsWriteStart(_) => "fs_write_start",
        Message::FsWriteReady => "fs_write_ready",
        Message::FsMkdir(_) => "fs_mkdir",
        Message::FsMove(_) => "fs_move",
        Message::FsRemove(_) => "fs_remove",
        Message::FsRemoved { .. } => "fs_removed",
        Message::FsWatchStart(_) => "fs_watch_start",
        Message::FsWatchReady(_) => "fs_watch_ready",
        Message::FsWatchEvent(_) => "fs_watch_event",
        Message::ProcStart(_) => "proc_start",
        Message::ProcInfo(_) => "proc_info",
        Message::ProcList { .. } => "proc_list",
        Message::ProcListOk { .. } => "proc_list_ok",
        Message::ProcStatus { .. } => "proc_status",
        Message::ProcAttach(_) => "proc_attach",
        Message::ProcAttachHead(_) => "proc_attach_head",
        Message::ProcOutput(_) => "proc_output",
        Message::ProcAttachEnd(_) => "proc_attach_end",
        Message::ProcTruncated(_) => "proc_truncated",
        Message::ProcStdin(_) => "proc_stdin",
        Message::ProcStdinOk { .. } => "proc_stdin_ok",
        Message::ProcSignal { .. } => "proc_signal",
        Message::ProcDelete { .. } => "proc_delete",
        Message::ProcDeleted { .. } => "proc_deleted",
    }
}

/// One control request on a fresh connection, its answer within `reply`.
async fn exec_control(uds: &Path, m: Message, reply: Duration) -> ExecControlResult {
    use crate::api::proto_err_kind;
    let Ok(mut s) = connect(uds).await else {
        return ExecControlResult::Err("connect".into());
    };
    match tokio::time::timeout(Duration::from_secs(2), write_msg(&mut s, &m)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return ExecControlResult::Err(format!("write:{}", proto_err_kind(&e))),
        Err(_) => return ExecControlResult::Err("write_timeout".into()),
    }
    match tokio::time::timeout(reply, read_msg(&mut s)).await {
        Ok(Ok(Message::Pong)) => ExecControlResult::Ok,
        Ok(Ok(Message::Error { code, .. })) if code == "not_found" => ExecControlResult::NotFound,
        // An agent that predates tags 21/22 (or 24) answers the frame it cannot decode like this (serve_conn's
        // bad_frame).
        Ok(Ok(Message::Error { code, message })) if is_unknown_tag(&code, &message) => {
            ExecControlResult::Unsupported
        }
        Ok(Ok(Message::Error { code, .. })) => ExecControlResult::Err(agent_code_kind(&code)),
        Ok(Ok(m)) => ExecControlResult::Err(format!("unexpected:{}", frame_kind(&m))),
        Ok(Err(e)) => ExecControlResult::Err(proto_err_kind(&e)),
        Err(_) => ExecControlResult::Err("no_answer".into()),
    }
}

/// `ExecSignal`: send `signal` (`1..=64`) to the process group of the exec named `id`, out of band (never behind its
/// stdin). The guest answers at once; this waits at most 3 s for it.
pub async fn exec_signal(uds: &Path, id: &str, signal: i32) -> ExecControlResult {
    exec_control(
        uds,
        Message::ExecSignal {
            id: id.to_string(),
            signal,
        },
        Duration::from_secs(3),
    )
    .await
}

/// [`exec_signal`], retried briefly (20, 50, 100 ms) on `NotFound` while the exec started less than 500 ms ago: the
/// guest may not have read its `ExecStart` yet.
pub async fn exec_signal_retrying(
    uds: &Path,
    id: &str,
    signal: i32,
    started: tokio::time::Instant,
) -> ExecControlResult {
    let mut r = exec_signal(uds, id, signal).await;
    for ms in [20, 50, 100] {
        if r != ExecControlResult::NotFound || started.elapsed() >= Duration::from_millis(500) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(ms)).await;
        r = exec_signal(uds, id, signal).await;
    }
    r
}

/// `ExecKill`: SIGKILL the process group of the exec named `id` and wait until the guest has reaped it (the guest
/// waits up to 5 s for that; this waits at most 8 s for its answer).
pub async fn exec_kill(uds: &Path, id: &str) -> ExecControlResult {
    exec_control(
        uds,
        Message::ExecKill { id: id.to_string() },
        Duration::from_secs(8),
    )
    .await
}

/// `ExecResize`: resize the terminal of the `pty` exec named `id` to `cols` x `rows` (`1..=1000` each), out of band
/// (never behind its stdin). The guest answers at once; this waits at most 3 s for it. `Unsupported` is an agent from
/// before PTY support: it has no terminal to resize, and an in-band `Resize` would end its exec's stream (see
/// `sbx_proto`), so a caller must never fall back to one for it.
pub async fn exec_resize(uds: &Path, id: &str, cols: u16, rows: u16) -> ExecControlResult {
    exec_control(
        uds,
        Message::ExecResize {
            id: id.to_string(),
            cols,
            rows,
        },
        Duration::from_secs(3),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake guest at `uds` that answers each control request with the next raw reply (`None`: close at once).
    fn fake_guest(uds: std::path::PathBuf, replies: Vec<Option<Vec<u8>>>) -> tokio::task::JoinHandle<()> {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::UnixListener::bind(&uds).unwrap();
        tokio::spawn(async move {
            for reply in replies {
                let (mut s, _) = l.accept().await.unwrap();
                sbx_proto::asyncio::accept_handshake(&mut s).await.unwrap();
                let _ = read_msg(&mut s).await;
                if let Some(r) = reply {
                    s.write_all(&r).await.unwrap();
                    s.flush().await.unwrap();
                }
            }
        })
    }

    /// P2-3: whatever a hostile guest answers (newlines, huge messages, odd codes, frames that make no sense here),
    /// the error is one short line of fixed vocabulary, never its words.
    #[tokio::test]
    async fn exec_control_errors_are_payload_free() {
        let d = tempfile::tempdir().unwrap();
        let vm = d.path().join("sbx_h");
        std::fs::create_dir(&vm).unwrap();
        let uds = vm.join("vsock.sock");
        let err = |code: &str, message: &str| {
            Some(
                Message::Error {
                    code: code.into(),
                    message: message.into(),
                }
                .encode()
                .unwrap(),
            )
        };
        let huge = "SECRET\n".repeat(50_000);
        let cases: Vec<(Option<Vec<u8>>, ExecControlResult)> = vec![
            (
                err("evil\ninjected SECRET", "SECRET\nline2"),
                ExecControlResult::Err("agent:other".into()),
            ),
            (
                err("kill_timeout", &huge),
                ExecControlResult::Err("agent:kill_timeout".into()),
            ),
            (
                err(&"a".repeat(33), "x"),
                ExecControlResult::Err("agent:other".into()),
            ),
            (err("Bad-Code", "x"), ExecControlResult::Err("agent:other".into())),
            (err("", "x"), ExecControlResult::Err("agent:other".into())),
            (err("not_found", "SECRET"), ExecControlResult::NotFound),
            (
                err("bad_frame", "unknown frame tag 21"),
                ExecControlResult::Unsupported,
            ),
            (
                err("bad_frame", "SECRET\nunknown frame tag"),
                ExecControlResult::Err("agent:bad_frame".into()),
            ),
            (
                Some(Message::Stdout(b"SECRET\n".to_vec()).encode().unwrap()),
                ExecControlResult::Err("unexpected:stdout".into()),
            ),
            (
                Some(Message::ExecExit { code: 3 }.encode().unwrap()),
                ExecControlResult::Err("unexpected:exec_exit".into()),
            ),
            (
                Some(vec![0, 0, 0, 1, 200]),
                ExecControlResult::Err("unknown_tag".into()),
            ),
            (
                Some({
                    let mut f = vec![0, 0, 0, 9, 14];
                    f.extend_from_slice(b"SECRET\n\n");
                    f
                }),
                ExecControlResult::Err("bad_payload".into()),
            ),
            (None, ExecControlResult::Err("closed".into())),
            (Some(Message::Pong.encode().unwrap()), ExecControlResult::Ok),
        ];
        let replies = cases.iter().map(|(r, _)| r.clone()).collect();
        let guest = fake_guest(uds.clone(), replies);
        for (i, (_, want)) in cases.iter().enumerate() {
            let got = if i % 2 == 0 {
                exec_signal(&uds, "ex_t", 15).await
            } else {
                exec_kill(&uds, "ex_t").await
            };
            assert_eq!(&got, want, "case {i}");
            if let ExecControlResult::Err(e) = &got {
                assert!(
                    e.len() <= 40 && !e.contains('\n') && !e.contains("SECRET"),
                    "case {i}: {e:?}"
                );
                assert!(e.bytes().all(|b| b.is_ascii_graphic()), "case {i}: {e:?}");
            }
        }
        guest.await.unwrap();
        // Nobody listening at all.
        let _ = std::fs::remove_file(&uds);
        drop(std::os::unix::net::UnixListener::bind(&uds).unwrap());
        assert_eq!(
            exec_signal(&uds, "ex_t", 15).await,
            ExecControlResult::Err("connect".into())
        );
    }

    /// #77 #14: only a real Unix socket, reached without a symlink, in a real directory, owned by a VM uid when the
    /// daemon is root, is ever connected to.
    #[tokio::test]
    async fn a_symlinked_or_foreign_vsock_socket_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let vm = d.path().join("sbx_a");
        std::fs::create_dir(&vm).unwrap();
        let real = vm.join("vsock.sock");
        let _l = std::os::unix::net::UnixListener::bind(&real).unwrap();
        let me = std::fs::metadata(&real).unwrap().uid();
        check_socket(&real, 1000, 0).unwrap();
        // As root, a socket owned by a VM uid passes; one below the floor (root's, or any other) does not.
        if me != 0 {
            check_socket(&real, 0, me).unwrap();
        } else {
            let err = check_socket(&real, 0, 1).unwrap_err();
            assert!(err.contains("not a VM uid"), "root's own socket: {err}");
        }
        let err = check_socket(&real, 0, me + 1).unwrap_err();
        assert!(err.contains("not a VM uid"), "{err}");
        // A symlink at vsock.sock, to a socket that really is one: refused, and connect never reaches it.
        let other = d.path().join("sbx_b");
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, other.join("vsock.sock")).unwrap();
        let err = check_socket(&other.join("vsock.sock"), 1000, 0).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        let err = connect(&other.join("vsock.sock")).await.unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // A symlinked run dir.
        std::os::unix::fs::symlink(&vm, d.path().join("sbx_c")).unwrap();
        let err = check_socket(&d.path().join("sbx_c/vsock.sock"), 1000, 0).unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        // Not a socket at all.
        std::fs::write(d.path().join("sbx_a/file.sock"), b"").unwrap();
        let err = check_socket(&d.path().join("sbx_a/file.sock"), 1000, 0).unwrap_err();
        assert!(err.contains("not a Unix socket"), "{err}");
    }

    /// `ExecResize` reaches the guest as tag 24 with the id and the size, and its answers read like the other control
    /// requests': `Pong`, `not_found`, an old agent's "unknown frame tag 24" (`Unsupported`), a refusal by code only.
    #[tokio::test]
    async fn exec_resize_sends_tag_24_and_reads_the_answers() {
        use tokio::io::AsyncWriteExt;
        let d = tempfile::tempdir().unwrap();
        let vm = d.path().join("sbx_r");
        std::fs::create_dir(&vm).unwrap();
        let uds = vm.join("vsock.sock");
        let err = |code: &str, message: &str| Message::Error {
            code: code.into(),
            message: message.into(),
        };
        let cases = [
            (Message::Pong, ExecControlResult::Ok),
            (err("not_found", "x"), ExecControlResult::NotFound),
            (
                err("bad_frame", "unknown frame tag 24"),
                ExecControlResult::Unsupported,
            ),
            (
                err("bad_request", "SECRET"),
                ExecControlResult::Err("agent:bad_request".into()),
            ),
        ];
        let l = tokio::net::UnixListener::bind(&uds).unwrap();
        let replies: Vec<Message> = cases.iter().map(|(m, _)| m.clone()).collect();
        let guest = tokio::spawn(async move {
            let mut got = vec![];
            for reply in replies {
                let (mut s, _) = l.accept().await.unwrap();
                sbx_proto::asyncio::accept_handshake(&mut s).await.unwrap();
                let mut len = [0u8; 4];
                tokio::io::AsyncReadExt::read_exact(&mut s, &mut len)
                    .await
                    .unwrap();
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                tokio::io::AsyncReadExt::read_exact(&mut s, &mut body)
                    .await
                    .unwrap();
                got.push(body);
                s.write_all(&reply.encode().unwrap()).await.unwrap();
            }
            got
        });
        for (i, (_, want)) in cases.iter().enumerate() {
            assert_eq!(&exec_resize(&uds, "ex_r", 120, 40).await, want, "case {i}");
        }
        let got = guest.await.unwrap();
        for body in got {
            assert_eq!(body[0], 24);
            assert_eq!(
                Message::decode(&body).unwrap(),
                Message::ExecResize {
                    id: "ex_r".into(),
                    cols: 120,
                    rows: 40
                }
            );
        }
    }
}
