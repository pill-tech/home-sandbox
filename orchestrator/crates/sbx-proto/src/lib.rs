//! Host <-> guest wire protocol for Home Sandbox v2.
//!
//! Transport: Firecracker's hybrid vsock. The host opens the VM's `uds_path` Unix socket, writes
//! `CONNECT 5252\n` and reads `OK <port>\n`; from then on the stream carries frames. Inside the guest,
//! `sbx-guest-agent` listens on `AF_VSOCK` `VMADDR_CID_ANY:5252` and sees the same frames.
//!
//! Frame: `u32` big-endian length `N` (tag + payload, `1..=MAX_FRAME`), one tag byte, `N-1` payload bytes.
//! Byte-stream messages (`Stdin`, `Stdout`, `Stderr`, `SyncChunk`, `FsChunk`) carry raw bytes, `ProcOutput` and
//! `ProcStdin` a short binary head and raw bytes; structured messages carry one JSON object; `Ping`, `Pong`, `StdinEof`,
//! `FsWriteReady` and `Shutdown` carry nothing.
//!
//! One connection carries one request: `Ping` -> `Pong`; `ExecStart` -> (`Stdin`/`StdinEof`/`Signal` in,
//! `Stdout`/`Stderr` out) -> `ExecExit`; `SyncStart` -> `SyncChunk`* -> `SyncDone`; `Shutdown` -> `Pong`
//! then power-off. Any request may be answered with `Error`.
//!
//! Snapshots (Phase 3): `PrepareSnapshot { freeze }` -> `PrepareSnapshotDone { cleaned_bytes, trimmed_bytes,
//! frozen }`. With `frozen: true` the guest's upper file system stays frozen (`FIFREEZE`) only while this same
//! connection stays open: the host clones the upper disk, then sends `ThawSnapshot` and reads
//! `ThawSnapshotDone { auto_thawed }`. The guest thaws on its own when the connection drops or after its
//! safety deadline (`auto_thawed: true`: the host's clone may then be inconsistent and must be discarded).
//!
//! Loopback tunnel (Phase 4): `TcpConnect { port }` -> `TcpConnected` (or `Error { code: "invalid_port" |
//! "connect_failed" }` and close). The guest connects to `127.0.0.1:<port>` only (never another address, never port
//! 0); right after `TcpConnected` the connection stops carrying frames and becomes a raw full-duplex byte stream
//! spliced to that TCP socket, until either side shuts its half down.
//!
//! Out-of-band exec control: an `ExecStart` may carry an `exec_id` (`1..=128` of `[A-Za-z0-9_-]`, see
//! [`valid_exec_id`]; the host makes it unguessable, `ex_<32 hex>`). While that exec runs, a *fresh* connection may
//! send `ExecSignal { id, signal }` (`1..=64`, delivered to the exec's process group) or `ExecKill { id }` (SIGKILL the
//! group, wait until it is reaped, at most about 5 s). Either is answered with `Pong`, or `Error { code }`:
//! `not_found` (no such exec, or it has already ended), `invalid_signal`, `bad_request`, `bad_frame`, and for
//! `ExecKill` only `kill_timeout` (the group was SIGKILLed but its leader was not reaped within the guest's ~5 s wait,
//! e.g. a process stuck in an uninterruptible sleep; the kill stands, only the confirmation is missing). A second
//! `ExecStart` with an `exec_id` that is still active is refused with `duplicate_exec_id`. These frames never wait
//! behind the exec's own stream, so they reach a command that leaves megabytes of stdin unread at once.
//!
//! Compatibility: `exec_id: None` is left off the wire, an `ExecStart` without it decodes as `None`, and an agent from
//! before this ignores the unknown field (no `deny_unknown_fields`): it answers `ExecSignal`/`ExecKill` (tags 21 and
//! 22) with `Error { code: "bad_frame", message: "unknown frame tag 21" }`, and the host falls back to the in-band
//! `Signal` and the hangup.
//!
//! Interactive PTY (OSS Phase 2): an `ExecStart` with `pty: true` runs the command on a pseudo-terminal of `cols` x
//! `rows` (default 80 x 24, clamped to `1..=1000`): its stdin, stdout and stderr are the terminal, so all its output
//! comes back as `Stdout`, and `StdinEof` is ignored (closing the terminal's master would hang the session up). The
//! window is resized in band with `Resize { cols, rows }` (tag 23) on the exec's own stream, or out of band with
//! `ExecResize { id, cols, rows }` (tag 24) on a fresh connection, answered `Pong` or `Error { code }` (`not_found`:
//! no such exec, or it has ended; `bad_request`: a size outside `1..=1000`, or an exec without a terminal). `pty: false`,
//! `cols: None` and `rows: None` are left off the wire, so an `ExecStart` without a terminal is byte for byte what it
//! was. An agent from before this ignores the fields (and runs the command on pipes), answers `ExecResize` with
//! `bad_frame` "unknown frame tag 24", and ends the exec's stream on an in-band `Resize` it cannot decode: a host must
//! only send `Resize` to an agent that has shown it knows tag 24.
//!
//! Files (v1.1, tags 25 to 41), each on a fresh connection, confined to the guest's sync root (`/workspace`). Paths are
//! relative to it, or absolute under it; what comes back is always relative (`"."` is the root itself).
//! * `FsStat` -> `FsStatOk`; `FsList` -> `FsListOk`; `FsMkdir` and `FsMove` -> `FsStatOk` (the new entry); `FsRemove` ->
//!   `FsRemoved`.
//! * `FsRead` -> `FsReadHead`, `FsChunk`*, `FsDone { bytes }`.
//! * `FsWriteStart` -> `FsWriteReady`; then the host sends `FsChunk`* and `FsDone { bytes }` -> `FsStatOk`. Unless it
//!   appends, a connection that ends before `FsDone` leaves the file as it was.
//! * `FsWatchStart` -> `FsWatchReady`, then `FsWatchEvent`s until the host closes, or until `RootRemoved`. Events the
//!   guest could not deliver are always reported, as an `Overflow` event.
//!
//! Detached processes (v1.1, tags 42 to 56): `ProcStart` -> `ProcInfo` and the connection ends; the process lives on in
//! the guest, its output in a ring buffer. Every byte of output has an offset (its cursor), counted from 0 over stdout
//! and stderr together.
//! * `ProcAttach { cursor, follow }` -> `ProcAttachHead`, (`ProcOutput` | `ProcTruncated`)*, `ProcAttachEnd`. Attaching
//!   again at `next_cursor` (or at the end of the last `ProcOutput`) goes on without a gap as long as the buffer still
//!   holds it; `ProcTruncated` says exactly which bytes it no longer does.
//! * `ProcList` -> `ProcListOk`; `ProcStatus` -> `ProcInfo`; `ProcStdin` -> `ProcStdinOk`; `ProcSignal` -> `Pong`;
//!   `ProcDelete` -> `ProcDeleted`.
//!
//! An agent from before v1.1 answers any of tags 25 to 56 with `bad_frame` "unknown frame tag N".

pub mod cred_env;
pub mod oci;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

/// Guest agent vsock port.
pub const AGENT_PORT: u32 = 5252;
/// Largest frame (tag + payload) either side accepts.
pub const MAX_FRAME: usize = 1 << 20;
/// Byte-stream messages are chunked to at most this many payload bytes.
pub const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExecStart {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
    /// Names the exec for out-of-band `ExecSignal`/`ExecKill` on other connections (see the module docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    /// Run the command on a pseudo-terminal (see the module docs); `false` is left off the wire.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pty: bool,
    /// The terminal's initial width (`pty` only; the guest defaults to 80 and clamps to `1..=1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    /// The terminal's initial height (`pty` only; the guest defaults to 24 and clamps to `1..=1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    /// Run the command as root whatever user the base's OCI image names (the daemon's own commands; never set for a
    /// client's exec). `false` is left off the wire, and an agent that does not know it runs everything as root.
    #[serde(default, skip_serializing_if = "is_false")]
    pub root: bool,
}

/// Most bytes one `FsRead` returns, and one `FsWriteStart` takes.
pub const FS_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
pub const FS_MAX_WRITE_BYTES: u64 = 16 * 1024 * 1024;
/// Most stdin bytes one `ProcStdin` carries.
pub const PROC_MAX_STDIN_BYTES: usize = 256 * 1024;
/// A detached process's output buffer: default, smallest and largest.
pub const PROC_DEFAULT_BUFFER_BYTES: u32 = 1 << 20;
pub const PROC_MIN_BUFFER_BYTES: u32 = 4 * 1024;
pub const PROC_MAX_BUFFER_BYTES: u32 = 4 << 20;
/// How long an exited process and its output are kept: default and longest, in seconds.
pub const PROC_DEFAULT_RETAIN_S: u32 = 300;
pub const PROC_MAX_RETAIN_S: u32 = 3600;

/// `ProcOutput::stream`.
pub const STREAM_STDOUT: u8 = 1;
pub const STREAM_STDERR: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsStatReq {
    pub path: String,
    /// Follow symlinks (never out of the sync root) instead of describing the link itself.
    #[serde(default, skip_serializing_if = "is_false")]
    pub follow_symlinks: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FsEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    /// Relative to the sync root, without a leading `/`; `"."` is the root itself.
    pub path: String,
    /// The last component of `path`.
    pub name: String,
    pub kind: FsEntryKind,
    pub size: u64,
    /// Permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// Unix epoch milliseconds.
    pub mtime_ms: i64,
    /// A symlink's own text, for information only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsListReq {
    pub path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive: bool,
    /// Levels below `path` to list (`recursive` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only entries whose path sorts after this one (the previous page's `next_cursor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListResult {
    pub path: String,
    pub entries: Vec<FsEntry>,
    /// Where the next page starts; `None` on the last one.
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// The walk stopped at its cap: entries are missing that no cursor reaches.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsReadReq {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsReadHead {
    pub path: String,
    /// The whole file's size.
    pub size: u64,
    pub offset: u64,
    /// Bytes that follow.
    pub length: u64,
    /// The file goes on after them.
    pub truncated: bool,
    pub mtime_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsWriteStart {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Create missing parent directories.
    #[serde(default, skip_serializing_if = "is_false")]
    pub parents: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub append: bool,
    /// Refuse a file that exists.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exclusive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsMkdirReq {
    pub path: String,
    /// Create missing parents, and take a directory that is already there.
    #[serde(default, skip_serializing_if = "is_false")]
    pub parents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsMoveReq {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsRemoveReq {
    pub path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive: bool,
    /// A path that is not there is no error.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FsWatchStart {
    pub path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive: bool,
    /// Levels below `path` to watch (`recursive` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_watches: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsWatchReady {
    pub watch_id: u64,
    pub root: String,
    pub watched_dirs: u32,
    /// Some directories are not watched (an `Overflow` event says so too).
    pub overflow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsWatchKind {
    Create,
    Modify,
    Remove,
    Rename,
    Attrib,
    Overflow,
    RootRemoved,
}

/// `FsWatchEvent::reason`.
pub const OVERFLOW_KERNEL: &str = "kernel_queue_overflow";
pub const OVERFLOW_WATCHES: &str = "watch_limit_reached";
pub const OVERFLOW_BACKPRESSURE: &str = "stream_backpressure";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsWatchEvent {
    /// 1, 2, 3... per stream.
    pub seq: u64,
    pub kind: FsWatchKind,
    pub path: String,
    /// Best effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_type: Option<FsEntryKind>,
    /// The same on both halves of a rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<u32>,
    /// `Overflow` only: `OVERFLOW_*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `Overflow` only: how many events are missing, when that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcStart {
    /// See [`valid_proc_id`]; the host makes it unguessable (`proc_<32 hex>`).
    pub proc_id: String,
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_s: Option<u32>,
    /// Keep a pipe to its stdin for `ProcStdin`; otherwise its stdin is `/dev/null`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stdin_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcState {
    Running,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcInfo {
    pub id: String,
    /// The command, cut short (its last item then ends in `...`) when it is very long.
    pub cmd: Vec<String>,
    pub cwd: String,
    pub pid: u32,
    pub state: ProcState,
    /// `128 + signal` when a signal ended it.
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    /// Unix seconds, as the two below.
    pub started_at: i64,
    #[serde(default)]
    pub exited_at: Option<i64>,
    /// When an exited process and its output are dropped.
    #[serde(default)]
    pub retain_until: Option<i64>,
    pub buffer_bytes: u32,
    pub buffered_bytes: u32,
    /// The oldest byte still in the buffer.
    pub tail_cursor: u64,
    /// Where the next byte of output goes.
    pub head_cursor: u64,
    pub dropped_bytes: u64,
    pub stdin_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcAttachReq {
    pub proc_id: String,
    #[serde(default)]
    pub cursor: u64,
    /// Go on until the process exits, not only to the end of what is buffered.
    #[serde(default)]
    pub follow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcAttachHead {
    pub proc_id: String,
    pub state: ProcState,
    pub requested_cursor: u64,
    pub start_cursor: u64,
    pub head_cursor: u64,
    /// Output between `requested_cursor` and `start_cursor` is gone.
    pub truncated: bool,
    pub dropped_bytes: u64,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

/// A piece of output: at most `CHUNK` bytes of one stream, the first at `offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcOutput {
    /// `STREAM_STDOUT` or `STREAM_STDERR`.
    pub stream: u8,
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcAttachEnd {
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub next_cursor: u64,
    pub exited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcTruncated {
    pub from_cursor: u64,
    pub to_cursor: u64,
    pub dropped_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStdin {
    pub proc_id: String,
    /// Close stdin after `data`.
    pub eof: bool,
    /// At most `PROC_MAX_STDIN_BYTES`; the agent refuses more with `payload_too_large`.
    pub data: Vec<u8>,
}

/// A detached process's id: `1..=64` bytes of ASCII letters, digits, `-` and `_`.
pub fn valid_proc_id(s: &str) -> bool {
    s.len() <= 64 && valid_exec_id(s)
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The largest terminal width or height either side accepts (the smallest is 1).
pub const MAX_WINSIZE: u16 = 1000;

/// A terminal size the guest applies as asked: both `1..=MAX_WINSIZE`.
pub fn valid_winsize(cols: u16, rows: u16) -> bool {
    (1..=MAX_WINSIZE).contains(&cols) && (1..=MAX_WINSIZE).contains(&rows)
}

/// An exec id: `1..=128` bytes of ASCII letters, digits, `-` and `_`.
pub fn valid_exec_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Ping,
    Pong,
    ExecStart(ExecStart),
    Stdin(Vec<u8>),
    StdinEof,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Signal(i32),
    ExecExit {
        code: i32,
    },
    SyncStart {
        path: Option<String>,
    },
    SyncChunk(Vec<u8>),
    SyncDone {
        bytes: u64,
    },
    Shutdown,
    Error {
        code: String,
        message: String,
    },
    PrepareSnapshot {
        freeze: bool,
    },
    PrepareSnapshotDone(SnapshotPrep),
    ThawSnapshot,
    ThawSnapshotDone {
        auto_thawed: bool,
    },
    /// Open a TCP connection to the guest's own `127.0.0.1:<port>` (`1..=65535`) and splice it to this vsock stream.
    TcpConnect {
        port: u16,
    },
    /// The guest is connected: from the next byte on, the connection is a raw byte stream.
    TcpConnected,
    /// Out of band, on a fresh connection: send `signal` (`1..=64`) to the process group of the active exec `id`.
    ExecSignal {
        id: String,
        signal: i32,
    },
    /// Out of band, on a fresh connection: SIGKILL the process group of the active exec `id` and answer once it is
    /// reaped.
    ExecKill {
        id: String,
    },
    /// In band, on a `pty` exec's own stream: resize its terminal to `cols` x `rows`.
    Resize {
        cols: u16,
        rows: u16,
    },
    /// Out of band, on a fresh connection: resize the terminal of the active `pty` exec `id`.
    ExecResize {
        id: String,
        cols: u16,
        rows: u16,
    },
    // Files and detached processes: see the module docs.
    FsStat(FsStatReq),
    FsStatOk(FsEntry),
    FsList(FsListReq),
    FsListOk(FsListResult),
    FsRead(FsReadReq),
    FsReadHead(FsReadHead),
    /// At most `CHUNK` bytes of a file, either way.
    FsChunk(Vec<u8>),
    FsDone {
        bytes: u64,
    },
    FsWriteStart(FsWriteStart),
    FsWriteReady,
    FsMkdir(FsMkdirReq),
    FsMove(FsMoveReq),
    FsRemove(FsRemoveReq),
    FsRemoved {
        path: String,
        removed: bool,
    },
    FsWatchStart(FsWatchStart),
    FsWatchReady(FsWatchReady),
    FsWatchEvent(FsWatchEvent),
    ProcStart(ProcStart),
    ProcInfo(ProcInfo),
    ProcList {
        include_exited: bool,
    },
    ProcListOk {
        processes: Vec<ProcInfo>,
    },
    ProcStatus {
        proc_id: String,
    },
    ProcAttach(ProcAttachReq),
    ProcAttachHead(ProcAttachHead),
    ProcOutput(ProcOutput),
    ProcAttachEnd(ProcAttachEnd),
    ProcTruncated(ProcTruncated),
    ProcStdin(ProcStdin),
    ProcStdinOk {
        written: u64,
        eof: bool,
    },
    ProcSignal {
        proc_id: String,
        signal: i32,
    },
    ProcDelete {
        proc_id: String,
        force: bool,
    },
    ProcDeleted {
        proc_id: String,
        killed: bool,
    },
}

/// What the guest did before a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SnapshotPrep {
    /// Bytes the hygiene pass freed on the upper file system (its used blocks before minus after).
    pub cleaned_bytes: u64,
    /// Bytes `FITRIM` reported discarded on the upper file system.
    pub trimmed_bytes: u64,
    /// The upper file system is frozen until `ThawSnapshot` (or the guest's safety deadline).
    pub frozen: bool,
}

mod tag {
    pub const PING: u8 = 1;
    pub const PONG: u8 = 2;
    pub const EXEC_START: u8 = 3;
    pub const STDIN: u8 = 4;
    pub const STDIN_EOF: u8 = 5;
    pub const STDOUT: u8 = 6;
    pub const STDERR: u8 = 7;
    pub const SIGNAL: u8 = 8;
    pub const EXEC_EXIT: u8 = 9;
    pub const SYNC_START: u8 = 10;
    pub const SYNC_CHUNK: u8 = 11;
    pub const SYNC_DONE: u8 = 12;
    pub const SHUTDOWN: u8 = 13;
    pub const ERROR: u8 = 14;
    pub const PREPARE_SNAPSHOT: u8 = 15;
    pub const PREPARE_SNAPSHOT_DONE: u8 = 16;
    pub const THAW_SNAPSHOT: u8 = 17;
    pub const THAW_SNAPSHOT_DONE: u8 = 18;
    pub const TCP_CONNECT: u8 = 19;
    pub const TCP_CONNECTED: u8 = 20;
    pub const EXEC_SIGNAL: u8 = 21;
    pub const EXEC_KILL: u8 = 22;
    pub const RESIZE: u8 = 23;
    pub const EXEC_RESIZE: u8 = 24;
    pub const FS_STAT: u8 = 25;
    pub const FS_STAT_OK: u8 = 26;
    pub const FS_LIST: u8 = 27;
    pub const FS_LIST_OK: u8 = 28;
    pub const FS_READ: u8 = 29;
    pub const FS_READ_HEAD: u8 = 30;
    pub const FS_CHUNK: u8 = 31;
    pub const FS_DONE: u8 = 32;
    pub const FS_WRITE_START: u8 = 33;
    pub const FS_WRITE_READY: u8 = 34;
    pub const FS_MKDIR: u8 = 35;
    pub const FS_MOVE: u8 = 36;
    pub const FS_REMOVE: u8 = 37;
    pub const FS_REMOVED: u8 = 38;
    pub const FS_WATCH_START: u8 = 39;
    pub const FS_WATCH_READY: u8 = 40;
    pub const FS_WATCH_EVENT: u8 = 41;
    pub const PROC_START: u8 = 42;
    pub const PROC_INFO: u8 = 43;
    pub const PROC_LIST: u8 = 44;
    pub const PROC_LIST_OK: u8 = 45;
    pub const PROC_STATUS: u8 = 46;
    pub const PROC_ATTACH: u8 = 47;
    pub const PROC_ATTACH_HEAD: u8 = 48;
    pub const PROC_OUTPUT: u8 = 49;
    pub const PROC_ATTACH_END: u8 = 50;
    pub const PROC_TRUNCATED: u8 = 51;
    pub const PROC_STDIN: u8 = 52;
    pub const PROC_STDIN_OK: u8 = 53;
    pub const PROC_SIGNAL: u8 = 54;
    pub const PROC_DELETE: u8 = 55;
    pub const PROC_DELETED: u8 = 56;
}

#[derive(Debug)]
pub enum ProtoError {
    Io(io::Error),
    /// Peer closed the stream cleanly between frames.
    Closed,
    TooLarge(usize),
    Empty,
    UnknownTag(u8),
    BadPayload(String),
    Handshake(String),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::Io(e) => write!(f, "io: {e}"),
            ProtoError::Closed => write!(f, "peer closed the stream"),
            ProtoError::TooLarge(n) => write!(f, "frame of {n} bytes exceeds {MAX_FRAME}"),
            ProtoError::Empty => write!(f, "zero-length frame"),
            ProtoError::UnknownTag(t) => write!(f, "unknown frame tag {t}"),
            ProtoError::BadPayload(m) => write!(f, "bad payload: {m}"),
            ProtoError::Handshake(m) => write!(f, "vsock handshake: {m}"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<io::Error> for ProtoError {
    fn from(e: io::Error) -> Self {
        ProtoError::Io(e)
    }
}

#[derive(Serialize, Deserialize)]
struct CodeJson {
    code: i32,
}
#[derive(Serialize, Deserialize)]
struct SigJson {
    signal: i32,
}
#[derive(Serialize, Deserialize)]
struct PathJson {
    #[serde(default)]
    path: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct BytesJson {
    bytes: u64,
}
#[derive(Serialize, Deserialize)]
struct FreezeJson {
    freeze: bool,
}
#[derive(Serialize, Deserialize)]
struct ThawJson {
    auto_thawed: bool,
}
#[derive(Serialize, Deserialize)]
struct PortJson {
    port: u16,
}
#[derive(Serialize, Deserialize)]
struct ExecSignalJson {
    id: String,
    signal: i32,
}
#[derive(Serialize, Deserialize)]
struct ExecKillJson {
    id: String,
}
#[derive(Serialize, Deserialize)]
struct ResizeJson {
    cols: u16,
    rows: u16,
}
#[derive(Serialize, Deserialize)]
struct ExecResizeJson {
    id: String,
    cols: u16,
    rows: u16,
}
#[derive(Serialize, Deserialize)]
struct RemovedJson {
    path: String,
    removed: bool,
}
#[derive(Serialize, Deserialize)]
struct ProcListJson {
    #[serde(default)]
    include_exited: bool,
}
#[derive(Serialize, Deserialize)]
struct ProcListOkJson {
    processes: Vec<ProcInfo>,
}
#[derive(Serialize, Deserialize)]
struct ProcIdJson {
    proc_id: String,
}
#[derive(Serialize, Deserialize)]
struct ProcStdinOkJson {
    written: u64,
    eof: bool,
}
#[derive(Serialize, Deserialize)]
struct ProcSignalJson {
    proc_id: String,
    signal: i32,
}
#[derive(Serialize, Deserialize)]
struct ProcDeleteJson {
    proc_id: String,
    #[serde(default)]
    force: bool,
}
#[derive(Serialize, Deserialize)]
struct ProcDeletedJson {
    proc_id: String,
    killed: bool,
}
#[derive(Serialize, Deserialize)]
struct ErrJson {
    code: String,
    message: String,
}

fn json<T: Serialize>(t: &T) -> Vec<u8> {
    serde_json::to_vec(t).expect("plain structs always serialize")
}

fn parse<T: for<'de> Deserialize<'de>>(p: &[u8]) -> Result<T, ProtoError> {
    serde_json::from_slice(p).map_err(|e| ProtoError::BadPayload(e.to_string()))
}

fn check_exec_id(id: &str) -> Result<(), ProtoError> {
    if valid_exec_id(id) {
        Ok(())
    } else {
        Err(ProtoError::BadPayload(
            "exec id must be 1..=128 of [A-Za-z0-9_-]".into(),
        ))
    }
}

fn check_proc_id(id: &str) -> Result<(), ProtoError> {
    if valid_proc_id(id) {
        Ok(())
    } else {
        Err(ProtoError::BadPayload(
            "proc id must be 1..=64 of [A-Za-z0-9_-]".into(),
        ))
    }
}

fn check_chunk(n: usize) -> Result<(), ProtoError> {
    if n > CHUNK {
        return Err(ProtoError::BadPayload(format!(
            "a chunk of {n} bytes exceeds {CHUNK}"
        )));
    }
    Ok(())
}

/// `ProcOutput`: `[stream][offset: u64 BE][bytes]`.
fn output_payload(o: &ProcOutput) -> Vec<u8> {
    let mut p = Vec::with_capacity(9 + o.data.len());
    p.push(o.stream);
    p.extend_from_slice(&o.offset.to_be_bytes());
    p.extend_from_slice(&o.data);
    p
}

fn parse_output(p: &[u8]) -> Result<ProcOutput, ProtoError> {
    let short = || ProtoError::BadPayload("short process output".into());
    let (&stream, rest) = p.split_first().ok_or_else(short)?;
    let (offset, data) = rest.split_first_chunk::<8>().ok_or_else(short)?;
    if !matches!(stream, STREAM_STDOUT | STREAM_STDERR) {
        return Err(ProtoError::BadPayload(format!("unknown output stream {stream}")));
    }
    check_chunk(data.len())?;
    Ok(ProcOutput {
        stream,
        offset: u64::from_be_bytes(*offset),
        data: data.to_vec(),
    })
}

/// `ProcStdin::eof` in the flags byte; the other bits must be 0.
const STDIN_FLAG_EOF: u8 = 1;

/// `ProcStdin`: `[flags][id length: u16 BE][id][bytes]`.
fn stdin_payload(s: &ProcStdin) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 + s.proc_id.len() + s.data.len());
    p.push(if s.eof { STDIN_FLAG_EOF } else { 0 });
    p.extend_from_slice(&(s.proc_id.len() as u16).to_be_bytes());
    p.extend_from_slice(s.proc_id.as_bytes());
    p.extend_from_slice(&s.data);
    p
}

fn parse_stdin(p: &[u8]) -> Result<ProcStdin, ProtoError> {
    let short = || ProtoError::BadPayload("short process stdin".into());
    let (&flags, rest) = p.split_first().ok_or_else(short)?;
    if flags & !STDIN_FLAG_EOF != 0 {
        return Err(ProtoError::BadPayload(format!("unknown stdin flags {flags:#x}")));
    }
    let (n, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let n = usize::from(u16::from_be_bytes(*n));
    if rest.len() < n {
        return Err(short());
    }
    let (id, data) = rest.split_at(n);
    let id = std::str::from_utf8(id).map_err(|_| ProtoError::BadPayload("proc id is not UTF-8".into()))?;
    check_proc_id(id)?;
    Ok(ProcStdin {
        proc_id: id.to_string(),
        eof: flags & STDIN_FLAG_EOF != 0,
        data: data.to_vec(),
    })
}

impl Message {
    fn tag_and_payload(&self) -> (u8, Vec<u8>) {
        match self {
            Message::Ping => (tag::PING, vec![]),
            Message::Pong => (tag::PONG, vec![]),
            Message::ExecStart(e) => (tag::EXEC_START, json(e)),
            Message::Stdin(b) => (tag::STDIN, b.clone()),
            Message::StdinEof => (tag::STDIN_EOF, vec![]),
            Message::Stdout(b) => (tag::STDOUT, b.clone()),
            Message::Stderr(b) => (tag::STDERR, b.clone()),
            Message::Signal(s) => (tag::SIGNAL, json(&SigJson { signal: *s })),
            Message::ExecExit { code } => (tag::EXEC_EXIT, json(&CodeJson { code: *code })),
            Message::SyncStart { path } => (tag::SYNC_START, json(&PathJson { path: path.clone() })),
            Message::SyncChunk(b) => (tag::SYNC_CHUNK, b.clone()),
            Message::SyncDone { bytes } => (tag::SYNC_DONE, json(&BytesJson { bytes: *bytes })),
            Message::Shutdown => (tag::SHUTDOWN, vec![]),
            Message::Error { code, message } => (
                tag::ERROR,
                json(&ErrJson {
                    code: code.clone(),
                    message: message.clone(),
                }),
            ),
            Message::PrepareSnapshot { freeze } => {
                (tag::PREPARE_SNAPSHOT, json(&FreezeJson { freeze: *freeze }))
            }
            Message::PrepareSnapshotDone(p) => (tag::PREPARE_SNAPSHOT_DONE, json(p)),
            Message::ThawSnapshot => (tag::THAW_SNAPSHOT, vec![]),
            Message::ThawSnapshotDone { auto_thawed } => (
                tag::THAW_SNAPSHOT_DONE,
                json(&ThawJson {
                    auto_thawed: *auto_thawed,
                }),
            ),
            Message::TcpConnect { port } => (tag::TCP_CONNECT, json(&PortJson { port: *port })),
            Message::TcpConnected => (tag::TCP_CONNECTED, vec![]),
            Message::ExecSignal { id, signal } => (
                tag::EXEC_SIGNAL,
                json(&ExecSignalJson {
                    id: id.clone(),
                    signal: *signal,
                }),
            ),
            Message::ExecKill { id } => (tag::EXEC_KILL, json(&ExecKillJson { id: id.clone() })),
            Message::Resize { cols, rows } => (
                tag::RESIZE,
                json(&ResizeJson {
                    cols: *cols,
                    rows: *rows,
                }),
            ),
            Message::ExecResize { id, cols, rows } => (
                tag::EXEC_RESIZE,
                json(&ExecResizeJson {
                    id: id.clone(),
                    cols: *cols,
                    rows: *rows,
                }),
            ),
            Message::FsStat(r) => (tag::FS_STAT, json(r)),
            Message::FsStatOk(e) => (tag::FS_STAT_OK, json(e)),
            Message::FsList(r) => (tag::FS_LIST, json(r)),
            Message::FsListOk(r) => (tag::FS_LIST_OK, json(r)),
            Message::FsRead(r) => (tag::FS_READ, json(r)),
            Message::FsReadHead(h) => (tag::FS_READ_HEAD, json(h)),
            Message::FsChunk(b) => (tag::FS_CHUNK, b.clone()),
            Message::FsDone { bytes } => (tag::FS_DONE, json(&BytesJson { bytes: *bytes })),
            Message::FsWriteStart(r) => (tag::FS_WRITE_START, json(r)),
            Message::FsWriteReady => (tag::FS_WRITE_READY, vec![]),
            Message::FsMkdir(r) => (tag::FS_MKDIR, json(r)),
            Message::FsMove(r) => (tag::FS_MOVE, json(r)),
            Message::FsRemove(r) => (tag::FS_REMOVE, json(r)),
            Message::FsRemoved { path, removed } => (
                tag::FS_REMOVED,
                json(&RemovedJson {
                    path: path.clone(),
                    removed: *removed,
                }),
            ),
            Message::FsWatchStart(r) => (tag::FS_WATCH_START, json(r)),
            Message::FsWatchReady(r) => (tag::FS_WATCH_READY, json(r)),
            Message::FsWatchEvent(e) => (tag::FS_WATCH_EVENT, json(e)),
            Message::ProcStart(r) => (tag::PROC_START, json(r)),
            Message::ProcInfo(i) => (tag::PROC_INFO, json(i)),
            Message::ProcList { include_exited } => (
                tag::PROC_LIST,
                json(&ProcListJson {
                    include_exited: *include_exited,
                }),
            ),
            Message::ProcListOk { processes } => (
                tag::PROC_LIST_OK,
                json(&ProcListOkJson {
                    processes: processes.clone(),
                }),
            ),
            Message::ProcStatus { proc_id } => (
                tag::PROC_STATUS,
                json(&ProcIdJson {
                    proc_id: proc_id.clone(),
                }),
            ),
            Message::ProcAttach(r) => (tag::PROC_ATTACH, json(r)),
            Message::ProcAttachHead(h) => (tag::PROC_ATTACH_HEAD, json(h)),
            Message::ProcOutput(o) => (tag::PROC_OUTPUT, output_payload(o)),
            Message::ProcAttachEnd(e) => (tag::PROC_ATTACH_END, json(e)),
            Message::ProcTruncated(t) => (tag::PROC_TRUNCATED, json(t)),
            Message::ProcStdin(s) => (tag::PROC_STDIN, stdin_payload(s)),
            Message::ProcStdinOk { written, eof } => (
                tag::PROC_STDIN_OK,
                json(&ProcStdinOkJson {
                    written: *written,
                    eof: *eof,
                }),
            ),
            Message::ProcSignal { proc_id, signal } => (
                tag::PROC_SIGNAL,
                json(&ProcSignalJson {
                    proc_id: proc_id.clone(),
                    signal: *signal,
                }),
            ),
            Message::ProcDelete { proc_id, force } => (
                tag::PROC_DELETE,
                json(&ProcDeleteJson {
                    proc_id: proc_id.clone(),
                    force: *force,
                }),
            ),
            Message::ProcDeleted { proc_id, killed } => (
                tag::PROC_DELETED,
                json(&ProcDeletedJson {
                    proc_id: proc_id.clone(),
                    killed: *killed,
                }),
            ),
        }
    }

    /// What `decode` would refuse whatever the frame's size.
    fn check(&self) -> Result<(), ProtoError> {
        match self {
            Message::FsChunk(b) => check_chunk(b.len()),
            Message::ProcOutput(o) => check_chunk(o.data.len()),
            Message::ProcStdin(s) => check_proc_id(&s.proc_id),
            _ => Ok(()),
        }
    }

    /// Encode to one complete frame (length prefix included).
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        self.check()?;
        let (t, payload) = self.tag_and_payload();
        let n = payload.len() + 1;
        if n > MAX_FRAME {
            return Err(ProtoError::TooLarge(n));
        }
        let mut out = Vec::with_capacity(4 + n);
        out.extend_from_slice(&(n as u32).to_be_bytes());
        out.push(t);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decode a frame body (tag + payload, without the length prefix).
    pub fn decode(body: &[u8]) -> Result<Message, ProtoError> {
        let (&t, p) = body.split_first().ok_or(ProtoError::Empty)?;
        let empty = |m: Message| {
            if p.is_empty() {
                Ok(m)
            } else {
                Err(ProtoError::BadPayload(format!("tag {t} takes no payload")))
            }
        };
        match t {
            tag::PING => empty(Message::Ping),
            tag::PONG => empty(Message::Pong),
            tag::STDIN_EOF => empty(Message::StdinEof),
            tag::SHUTDOWN => empty(Message::Shutdown),
            tag::THAW_SNAPSHOT => empty(Message::ThawSnapshot),
            tag::TCP_CONNECTED => empty(Message::TcpConnected),
            tag::TCP_CONNECT => Ok(Message::TcpConnect {
                port: parse::<PortJson>(p)?.port,
            }),
            tag::PREPARE_SNAPSHOT => Ok(Message::PrepareSnapshot {
                freeze: parse::<FreezeJson>(p)?.freeze,
            }),
            tag::PREPARE_SNAPSHOT_DONE => Ok(Message::PrepareSnapshotDone(parse(p)?)),
            tag::THAW_SNAPSHOT_DONE => Ok(Message::ThawSnapshotDone {
                auto_thawed: parse::<ThawJson>(p)?.auto_thawed,
            }),
            tag::EXEC_START => {
                let e: ExecStart = parse(p)?;
                if e.cmd.is_empty() {
                    return Err(ProtoError::BadPayload("empty cmd".into()));
                }
                if let Some(id) = &e.exec_id {
                    check_exec_id(id)?;
                }
                Ok(Message::ExecStart(e))
            }
            tag::STDIN => Ok(Message::Stdin(p.to_vec())),
            tag::STDOUT => Ok(Message::Stdout(p.to_vec())),
            tag::STDERR => Ok(Message::Stderr(p.to_vec())),
            tag::SYNC_CHUNK => Ok(Message::SyncChunk(p.to_vec())),
            tag::SIGNAL => Ok(Message::Signal(parse::<SigJson>(p)?.signal)),
            tag::EXEC_SIGNAL => {
                let j: ExecSignalJson = parse(p)?;
                check_exec_id(&j.id)?;
                Ok(Message::ExecSignal {
                    id: j.id,
                    signal: j.signal,
                })
            }
            tag::EXEC_KILL => {
                let j: ExecKillJson = parse(p)?;
                check_exec_id(&j.id)?;
                Ok(Message::ExecKill { id: j.id })
            }
            tag::RESIZE => {
                let j: ResizeJson = parse(p)?;
                Ok(Message::Resize {
                    cols: j.cols,
                    rows: j.rows,
                })
            }
            tag::EXEC_RESIZE => {
                let j: ExecResizeJson = parse(p)?;
                check_exec_id(&j.id)?;
                Ok(Message::ExecResize {
                    id: j.id,
                    cols: j.cols,
                    rows: j.rows,
                })
            }
            tag::EXEC_EXIT => Ok(Message::ExecExit {
                code: parse::<CodeJson>(p)?.code,
            }),
            tag::SYNC_START => Ok(Message::SyncStart {
                path: parse::<PathJson>(p)?.path,
            }),
            tag::SYNC_DONE => Ok(Message::SyncDone {
                bytes: parse::<BytesJson>(p)?.bytes,
            }),
            tag::ERROR => {
                let e: ErrJson = parse(p)?;
                Ok(Message::Error {
                    code: e.code,
                    message: e.message,
                })
            }
            tag::FS_STAT => Ok(Message::FsStat(parse(p)?)),
            tag::FS_STAT_OK => Ok(Message::FsStatOk(parse(p)?)),
            tag::FS_LIST => Ok(Message::FsList(parse(p)?)),
            tag::FS_LIST_OK => Ok(Message::FsListOk(parse(p)?)),
            tag::FS_READ => Ok(Message::FsRead(parse(p)?)),
            tag::FS_READ_HEAD => Ok(Message::FsReadHead(parse(p)?)),
            tag::FS_CHUNK => {
                check_chunk(p.len())?;
                Ok(Message::FsChunk(p.to_vec()))
            }
            tag::FS_DONE => Ok(Message::FsDone {
                bytes: parse::<BytesJson>(p)?.bytes,
            }),
            tag::FS_WRITE_START => Ok(Message::FsWriteStart(parse(p)?)),
            tag::FS_WRITE_READY => empty(Message::FsWriteReady),
            tag::FS_MKDIR => Ok(Message::FsMkdir(parse(p)?)),
            tag::FS_MOVE => Ok(Message::FsMove(parse(p)?)),
            tag::FS_REMOVE => Ok(Message::FsRemove(parse(p)?)),
            tag::FS_REMOVED => {
                let j: RemovedJson = parse(p)?;
                Ok(Message::FsRemoved {
                    path: j.path,
                    removed: j.removed,
                })
            }
            tag::FS_WATCH_START => Ok(Message::FsWatchStart(parse(p)?)),
            tag::FS_WATCH_READY => Ok(Message::FsWatchReady(parse(p)?)),
            tag::FS_WATCH_EVENT => Ok(Message::FsWatchEvent(parse(p)?)),
            tag::PROC_START => {
                let r: ProcStart = parse(p)?;
                if r.cmd.is_empty() {
                    return Err(ProtoError::BadPayload("empty cmd".into()));
                }
                check_proc_id(&r.proc_id)?;
                Ok(Message::ProcStart(r))
            }
            tag::PROC_INFO => Ok(Message::ProcInfo(parse(p)?)),
            tag::PROC_LIST => Ok(Message::ProcList {
                include_exited: parse::<ProcListJson>(p)?.include_exited,
            }),
            tag::PROC_LIST_OK => Ok(Message::ProcListOk {
                processes: parse::<ProcListOkJson>(p)?.processes,
            }),
            tag::PROC_STATUS => {
                let proc_id = parse::<ProcIdJson>(p)?.proc_id;
                check_proc_id(&proc_id)?;
                Ok(Message::ProcStatus { proc_id })
            }
            tag::PROC_ATTACH => {
                let r: ProcAttachReq = parse(p)?;
                check_proc_id(&r.proc_id)?;
                Ok(Message::ProcAttach(r))
            }
            tag::PROC_ATTACH_HEAD => Ok(Message::ProcAttachHead(parse(p)?)),
            tag::PROC_OUTPUT => Ok(Message::ProcOutput(parse_output(p)?)),
            tag::PROC_ATTACH_END => Ok(Message::ProcAttachEnd(parse(p)?)),
            tag::PROC_TRUNCATED => Ok(Message::ProcTruncated(parse(p)?)),
            tag::PROC_STDIN => Ok(Message::ProcStdin(parse_stdin(p)?)),
            tag::PROC_STDIN_OK => {
                let j: ProcStdinOkJson = parse(p)?;
                Ok(Message::ProcStdinOk {
                    written: j.written,
                    eof: j.eof,
                })
            }
            tag::PROC_SIGNAL => {
                let j: ProcSignalJson = parse(p)?;
                check_proc_id(&j.proc_id)?;
                Ok(Message::ProcSignal {
                    proc_id: j.proc_id,
                    signal: j.signal,
                })
            }
            tag::PROC_DELETE => {
                let j: ProcDeleteJson = parse(p)?;
                check_proc_id(&j.proc_id)?;
                Ok(Message::ProcDelete {
                    proc_id: j.proc_id,
                    force: j.force,
                })
            }
            tag::PROC_DELETED => {
                let j: ProcDeletedJson = parse(p)?;
                Ok(Message::ProcDeleted {
                    proc_id: j.proc_id,
                    killed: j.killed,
                })
            }
            other => Err(ProtoError::UnknownTag(other)),
        }
    }
}

fn check_len(n: u32) -> Result<usize, ProtoError> {
    let n = n as usize;
    if n == 0 {
        return Err(ProtoError::Empty);
    }
    if n > MAX_FRAME {
        return Err(ProtoError::TooLarge(n));
    }
    Ok(n)
}

/// Write one frame (blocking).
pub fn write_msg<W: Write>(w: &mut W, m: &Message) -> Result<(), ProtoError> {
    w.write_all(&m.encode()?)?;
    w.flush()?;
    Ok(())
}

/// Read one frame (blocking). A clean EOF before the first length byte is `ProtoError::Closed`.
pub fn read_msg<R: Read>(r: &mut R) -> Result<Message, ProtoError> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Err(ProtoError::Closed),
            Ok(0) => return Err(ProtoError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(k) => got += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let n = check_len(u32::from_be_bytes(len))?;
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Message::decode(&body)
}

/// The 5-byte head (length prefix and tag) of a `Stdin` frame carrying `len` payload bytes: write it, then the bytes,
/// and the stream holds exactly `Message::Stdin(bytes).encode()`, without copying the bytes into a frame buffer.
pub fn stdin_frame_head(len: usize) -> Result<[u8; 5], ProtoError> {
    let n = len + 1;
    if n > MAX_FRAME {
        return Err(ProtoError::TooLarge(n));
    }
    let mut h = [0u8; 5];
    h[..4].copy_from_slice(&(n as u32).to_be_bytes());
    h[4] = tag::STDIN;
    Ok(h)
}

/// Split a byte buffer into `CHUNK`-sized messages built by `f`.
pub fn chunked(data: &[u8], f: fn(Vec<u8>) -> Message) -> impl Iterator<Item = Message> + '_ {
    data.chunks(CHUNK).map(move |c| f(c.to_vec()))
}

/// Parse Firecracker's hybrid-vsock reply line (`OK <port>`).
pub fn parse_handshake_reply(line: &str) -> Result<u32, ProtoError> {
    let line = line.trim_end_matches(['\r', '\n']);
    match line.strip_prefix("OK ") {
        Some(p) => p
            .trim()
            .parse()
            .map_err(|_| ProtoError::Handshake(format!("bad port in {line:?}"))),
        None => Err(ProtoError::Handshake(format!("unexpected reply {line:?}"))),
    }
}

#[cfg(feature = "tokio")]
pub mod asyncio {
    //! The same framing for tokio streams (host side).
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

    pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, m: &Message) -> Result<(), ProtoError> {
        w.write_all(&m.encode()?).await?;
        w.flush().await?;
        Ok(())
    }

    /// One `Stdin` frame straight from `data` (at most `MAX_FRAME - 1` bytes): the same bytes on the wire as
    /// `write_msg(w, &Message::Stdin(data.to_vec()))`, without copying `data`.
    pub async fn write_stdin<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<(), ProtoError> {
        w.write_all(&stdin_frame_head(data.len())?).await?;
        w.write_all(data).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn read_msg<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<Message, ProtoError> {
        let mut len = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            match r.read(&mut len[got..]).await? {
                0 if got == 0 => return Err(ProtoError::Closed),
                0 => return Err(ProtoError::Io(io::ErrorKind::UnexpectedEof.into())),
                k => got += k,
            }
        }
        let n = check_len(u32::from_be_bytes(len))?;
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).await?;
        Message::decode(&body)
    }

    /// Firecracker hybrid vsock: `CONNECT <port>\n` -> `OK <host_port>\n`. Reads the reply one byte at a
    /// time so no frame bytes are swallowed into a buffer.
    pub async fn vsock_handshake<S>(s: &mut S, port: u32) -> Result<(), ProtoError>
    where
        S: tokio::io::AsyncRead + AsyncWrite + Unpin,
    {
        s.write_all(format!("CONNECT {port}\n").as_bytes()).await?;
        s.flush().await?;
        let mut line = Vec::with_capacity(32);
        let mut b = [0u8; 1];
        loop {
            if s.read(&mut b).await? == 0 {
                return Err(ProtoError::Handshake("closed before reply".into()));
            }
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > 64 {
                return Err(ProtoError::Handshake("reply too long".into()));
            }
        }
        parse_handshake_reply(&String::from_utf8_lossy(&line)).map(|_| ())
    }

    /// Guest-side emulation of Firecracker's handshake (mock backends and tests): read `CONNECT <port>\n`,
    /// answer `OK <fake>\n`, return the requested port.
    pub async fn accept_handshake<S>(s: &mut S) -> Result<u32, ProtoError>
    where
        S: tokio::io::AsyncRead + AsyncWrite + Unpin,
    {
        let mut r = BufReader::new(&mut *s);
        let mut line = String::new();
        r.read_line(&mut line).await?;
        let port = line
            .trim_end()
            .strip_prefix("CONNECT ")
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or_else(|| ProtoError::Handshake(format!("bad request {:?}", line.trim_end())))?;
        if !r.buffer().is_empty() {
            return Err(ProtoError::Handshake("data before OK".into()));
        }
        drop(r);
        s.write_all(b"OK 1073741824\n").await?;
        s.flush().await?;
        Ok(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn all() -> Vec<Message> {
        let mut env = BTreeMap::new();
        env.insert("A".into(), "b c".into());
        vec![
            Message::Ping,
            Message::Pong,
            Message::ExecStart(ExecStart {
                cmd: vec!["sh".into(), "-c".into(), "echo hi".into()],
                env,
                cwd: Some("/workspace".into()),
                exec_id: None,
                ..Default::default()
            }),
            Message::ExecStart(ExecStart {
                cmd: vec!["cat".into()],
                exec_id: Some("ex_0123456789abcdef0123456789abcdef".into()),
                ..Default::default()
            }),
            Message::Stdin(b"\x00\xffraw".to_vec()),
            Message::StdinEof,
            Message::Stdout(vec![]),
            Message::Stderr(b"err".to_vec()),
            Message::Signal(15),
            Message::ExecExit { code: -1 },
            Message::SyncStart { path: None },
            Message::SyncStart {
                path: Some("src".into()),
            },
            Message::SyncChunk(vec![7; CHUNK]),
            Message::SyncDone { bytes: u64::MAX },
            Message::Shutdown,
            Message::Error {
                code: "bad_path".into(),
                message: "nope".into(),
            },
            Message::PrepareSnapshot { freeze: true },
            Message::PrepareSnapshot { freeze: false },
            Message::PrepareSnapshotDone(SnapshotPrep {
                cleaned_bytes: 1 << 40,
                trimmed_bytes: 7,
                frozen: true,
            }),
            Message::ThawSnapshot,
            Message::ThawSnapshotDone { auto_thawed: false },
            Message::ThawSnapshotDone { auto_thawed: true },
            Message::TcpConnect { port: 41932 },
            Message::TcpConnect { port: 0 },
            Message::TcpConnect { port: 65535 },
            Message::TcpConnected,
            Message::ExecSignal {
                id: "ex_00ff".into(),
                signal: 19,
            },
            Message::ExecSignal {
                id: "A-b_9".into(),
                signal: 64,
            },
            Message::ExecKill { id: "x".repeat(128) },
            Message::ExecStart(ExecStart {
                cmd: vec!["bash".into()],
                exec_id: Some("ex_pty".into()),
                pty: true,
                cols: Some(132),
                rows: Some(43),
                ..Default::default()
            }),
            Message::ExecStart(ExecStart {
                cmd: vec!["sh".into()],
                pty: true,
                ..Default::default()
            }),
            Message::Resize { cols: 80, rows: 24 },
            Message::Resize {
                cols: 0,
                rows: u16::MAX,
            },
            Message::ExecResize {
                id: "ex_00ff".into(),
                cols: 1000,
                rows: 1,
            },
        ]
    }

    #[test]
    fn roundtrip_every_message() {
        let mut buf = Vec::new();
        for m in all() {
            write_msg(&mut buf, &m).unwrap();
        }
        let mut c = Cursor::new(buf);
        for m in all() {
            assert_eq!(read_msg(&mut c).unwrap(), m);
        }
        assert!(matches!(read_msg(&mut c), Err(ProtoError::Closed)));
    }

    #[test]
    fn rejects_oversize_and_garbage() {
        assert!(matches!(
            Message::Stdout(vec![0; MAX_FRAME]).encode(),
            Err(ProtoError::TooLarge(_))
        ));
        let mut c = Cursor::new(((MAX_FRAME + 1) as u32).to_be_bytes().to_vec());
        assert!(matches!(read_msg(&mut c), Err(ProtoError::TooLarge(_))));
        let mut c = Cursor::new(vec![0, 0, 0, 0]);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::Empty)));
        let mut c = Cursor::new(vec![0, 0, 0, 1, 200]);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::UnknownTag(200))));
        let mut c = Cursor::new(vec![0, 0, 0, 2, tag::PING, 1]);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::BadPayload(_))));
        let mut c = Cursor::new(vec![0, 0]);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::Io(_))));
        let mut c = Cursor::new(vec![0, 0, 0, 3, tag::EXEC_START, b'{', b'}']);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::BadPayload(_))));
        let mut c = Cursor::new(vec![0, 0, 0, 2, tag::THAW_SNAPSHOT, 1]);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::BadPayload(_))));
        let mut c = Cursor::new(vec![0, 0, 0, 3, tag::PREPARE_SNAPSHOT, b'{', b'}']);
        assert!(matches!(read_msg(&mut c), Err(ProtoError::BadPayload(_))));
    }

    #[test]
    fn phase2_wire_tags_are_unchanged() {
        // Phase 2 guests and hosts keep talking to each other: the old tags keep their numbers.
        let tags: Vec<u8> = [Message::Ping, Message::Pong, Message::StdinEof, Message::Shutdown]
            .iter()
            .map(|m| m.encode().unwrap()[4])
            .collect();
        assert_eq!(tags, [1, 2, 5, 13]);
        assert_eq!(Message::ThawSnapshot.encode().unwrap()[4], 17);
        let mut want = vec![0, 0, 0, 16, 15];
        want.extend_from_slice(br#"{"freeze":true}"#);
        assert_eq!(Message::PrepareSnapshot { freeze: true }.encode().unwrap(), want);
    }

    #[test]
    fn tcp_tunnel_tags_are_19_and_20() {
        let mut want = vec![0, 0, 0, 15, 19];
        want.extend_from_slice(br#"{"port":41932}"#);
        assert_eq!(Message::TcpConnect { port: 41932 }.encode().unwrap(), want);
        assert_eq!(Message::TcpConnected.encode().unwrap(), vec![0, 0, 0, 1, 20]);
        // A port past u16 or missing is a bad payload, never a silent truncation.
        for bad in [
            &br#"{"port":65536}"#[..],
            br#"{"port":-1}"#,
            br#"{}"#,
            br#"{"port":"80"}"#,
        ] {
            let mut body = vec![19];
            body.extend_from_slice(bad);
            assert!(
                matches!(Message::decode(&body), Err(ProtoError::BadPayload(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            Message::decode(&[20, 1]),
            Err(ProtoError::BadPayload(_))
        ));
    }

    #[test]
    fn exec_control_tags_are_21_and_22() {
        let mut want = vec![0, 0, 0, 26, 21];
        want.extend_from_slice(br#"{"id":"ex_1","signal":15}"#);
        assert_eq!(
            Message::ExecSignal {
                id: "ex_1".into(),
                signal: 15
            }
            .encode()
            .unwrap(),
            want
        );
        let mut want = vec![0, 0, 0, 14, 22];
        want.extend_from_slice(br#"{"id":"ex_1"}"#);
        assert_eq!(Message::ExecKill { id: "ex_1".into() }.encode().unwrap(), want);
        // The tags before them keep their numbers.
        assert_eq!(Message::TcpConnected.encode().unwrap()[4], 20);
        assert_eq!(Message::Signal(9).encode().unwrap()[4], 8);
    }

    #[test]
    fn exec_id_is_optional_on_the_wire_both_ways() {
        // No id: the key is left off, so the frame is what a host from before exec ids sent.
        let legacy = ExecStart {
            cmd: vec!["true".into()],
            ..Default::default()
        };
        let enc = Message::ExecStart(legacy.clone()).encode().unwrap();
        let body = std::str::from_utf8(&enc[5..]).unwrap();
        assert!(!body.contains("exec_id"), "{body}");
        // An old host's ExecStart decodes with no id.
        let mut old = vec![tag::EXEC_START];
        old.extend_from_slice(br#"{"cmd":["true"],"env":{},"cwd":null}"#);
        assert_eq!(Message::decode(&old).unwrap(), Message::ExecStart(legacy));
        // A new host's id is carried as given.
        let mut new = vec![tag::EXEC_START];
        new.extend_from_slice(br#"{"cmd":["true"],"exec_id":"ex_ab"}"#);
        match Message::decode(&new).unwrap() {
            Message::ExecStart(e) => assert_eq!(e.exec_id.as_deref(), Some("ex_ab")),
            m => panic!("{m:?}"),
        }
        // An old agent's ExecStart shape (no exec_id field at all) still reads a new host's frame: unknown fields
        // are ignored.
        #[derive(Deserialize)]
        struct OldExecStart {
            cmd: Vec<String>,
        }
        let o: OldExecStart = serde_json::from_slice(&new[1..]).unwrap();
        assert_eq!(o.cmd, ["true"]);
    }

    #[test]
    fn invalid_exec_ids_are_bad_payloads() {
        let long = "a".repeat(129);
        for bad in ["", "a b", "ex/1", "é", "a\0b", "ex.1", long.as_str()] {
            assert!(!valid_exec_id(bad), "{bad:?}");
            let id = serde_json::to_string(bad).unwrap();
            let mut start = vec![tag::EXEC_START];
            start.extend_from_slice(format!(r#"{{"cmd":["true"],"exec_id":{id}}}"#).as_bytes());
            let mut sig = vec![tag::EXEC_SIGNAL];
            sig.extend_from_slice(format!(r#"{{"id":{id},"signal":15}}"#).as_bytes());
            let mut kill = vec![tag::EXEC_KILL];
            kill.extend_from_slice(format!(r#"{{"id":{id}}}"#).as_bytes());
            for body in [start, sig, kill] {
                assert!(
                    matches!(Message::decode(&body), Err(ProtoError::BadPayload(_))),
                    "{bad:?} tag {}",
                    body[0]
                );
            }
        }
        assert!(valid_exec_id(&"z".repeat(128)));
        assert!(valid_exec_id("ex_0123-ABC_z"));
        // Missing fields are bad payloads too.
        assert!(matches!(
            Message::decode(&[21, b'{', b'}']),
            Err(ProtoError::BadPayload(_))
        ));
        assert!(matches!(
            Message::decode(&[22, b'{', b'}']),
            Err(ProtoError::BadPayload(_))
        ));
    }

    #[test]
    fn a_stdin_frame_head_plus_its_bytes_is_the_encoded_frame() {
        for data in [vec![], vec![7u8], vec![0xab; CHUNK], vec![1; MAX_FRAME - 1]] {
            let mut got = stdin_frame_head(data.len()).unwrap().to_vec();
            got.extend_from_slice(&data);
            assert_eq!(got, Message::Stdin(data.clone()).encode().unwrap());
        }
        assert!(matches!(
            stdin_frame_head(MAX_FRAME),
            Err(ProtoError::TooLarge(_))
        ));
    }

    #[test]
    fn chunking_splits_large_buffers() {
        let data = vec![1u8; CHUNK * 2 + 5];
        let parts: Vec<_> = chunked(&data, Message::Stdout).collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2], Message::Stdout(vec![1; 5]));
    }

    #[test]
    fn handshake_reply() {
        assert_eq!(parse_handshake_reply("OK 1073741824\n").unwrap(), 1073741824);
        assert!(parse_handshake_reply("ERR\n").is_err());
        assert!(parse_handshake_reply("OK x").is_err());
    }

    #[test]
    fn resize_tags_are_23_and_24() {
        let mut want = vec![0, 0, 0, 23, 23];
        want.extend_from_slice(br#"{"cols":120,"rows":40}"#);
        assert_eq!(Message::Resize { cols: 120, rows: 40 }.encode().unwrap(), want);
        let mut want = vec![0, 0, 0, 35, 24];
        want.extend_from_slice(br#"{"id":"ex_1","cols":120,"rows":40}"#);
        assert_eq!(
            Message::ExecResize {
                id: "ex_1".into(),
                cols: 120,
                rows: 40
            }
            .encode()
            .unwrap(),
            want
        );
        // Every tag before them keeps its number.
        assert_eq!(Message::ExecKill { id: "x".into() }.encode().unwrap()[4], 22);
        assert_eq!(
            Message::ExecSignal {
                id: "x".into(),
                signal: 1
            }
            .encode()
            .unwrap()[4],
            21
        );
        assert_eq!(Message::Signal(9).encode().unwrap()[4], 8);
        // A size past u16, a missing field or a bad id is a bad payload, never a silent truncation.
        for bad in [
            &br#"{"cols":65536,"rows":1}"#[..],
            br#"{"cols":-1,"rows":1}"#,
            br#"{"cols":80}"#,
            br#"{}"#,
            br#"{"cols":"80","rows":24}"#,
        ] {
            let mut body = vec![23];
            body.extend_from_slice(bad);
            assert!(
                matches!(Message::decode(&body), Err(ProtoError::BadPayload(_))),
                "{bad:?}"
            );
        }
        for bad in [
            &br#"{"id":"ex_1","cols":80}"#[..],
            br#"{"cols":80,"rows":24}"#,
            br#"{"id":"","cols":80,"rows":24}"#,
            br#"{"id":"a b","cols":80,"rows":24}"#,
        ] {
            let mut body = vec![24];
            body.extend_from_slice(bad);
            assert!(
                matches!(Message::decode(&body), Err(ProtoError::BadPayload(_))),
                "{bad:?}"
            );
        }
        // The guest's range check.
        assert!(valid_winsize(1, 1) && valid_winsize(MAX_WINSIZE, MAX_WINSIZE));
        assert!(!valid_winsize(0, 24) && !valid_winsize(80, 0) && !valid_winsize(1001, 24));
    }

    #[test]
    fn pty_fields_are_optional_on_the_wire_both_ways() {
        // Without a terminal the frame is byte for byte what a host from before PTY support sent.
        let plain = ExecStart {
            cmd: vec!["true".into()],
            exec_id: Some("ex_ab".into()),
            ..Default::default()
        };
        let enc = Message::ExecStart(plain.clone()).encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&enc[5..]).unwrap(),
            r#"{"cmd":["true"],"env":{},"cwd":null,"exec_id":"ex_ab"}"#
        );
        // `root` is off the wire unless the daemon asks for it.
        let own = ExecStart {
            cmd: vec!["true".into()],
            root: true,
            ..Default::default()
        };
        let enc = Message::ExecStart(own.clone()).encode().unwrap();
        assert_eq!(&enc[5..], br#"{"cmd":["true"],"env":{},"cwd":null,"root":true}"#);
        assert_eq!(Message::decode(&enc[4..]).unwrap(), Message::ExecStart(own));
        // An old host's ExecStart decodes as no terminal.
        let mut old = vec![tag::EXEC_START];
        old.extend_from_slice(br#"{"cmd":["true"],"env":{},"cwd":null,"exec_id":"ex_ab"}"#);
        assert_eq!(Message::decode(&old).unwrap(), Message::ExecStart(plain));
        // A new host's terminal request is carried as given; only `pty` is needed, the sizes are optional.
        let mut new = vec![tag::EXEC_START];
        new.extend_from_slice(br#"{"cmd":["sh"],"pty":true,"cols":100,"rows":30}"#);
        match Message::decode(&new).unwrap() {
            Message::ExecStart(e) => {
                assert!(e.pty);
                assert_eq!((e.cols, e.rows), (Some(100), Some(30)));
            }
            m => panic!("{m:?}"),
        }
        let mut bare = vec![tag::EXEC_START];
        bare.extend_from_slice(br#"{"cmd":["sh"],"pty":true}"#);
        match Message::decode(&bare).unwrap() {
            Message::ExecStart(e) => assert!(e.pty && e.cols.is_none() && e.rows.is_none()),
            m => panic!("{m:?}"),
        }
        // Fields this build does not know (a later host's) are ignored, not refused.
        let mut later = vec![tag::EXEC_START];
        later.extend_from_slice(br#"{"cmd":["sh"],"pty":true,"cols":90,"term_hint":"x","future":{"a":1}}"#);
        match Message::decode(&later).unwrap() {
            Message::ExecStart(e) => assert!(e.pty && e.cols == Some(90)),
            m => panic!("{m:?}"),
        }
        // An old agent's ExecStart shape (no pty fields) still reads a new host's frame.
        #[derive(Deserialize)]
        struct OldExecStart {
            cmd: Vec<String>,
            #[serde(default)]
            exec_id: Option<String>,
        }
        let mut both = vec![tag::EXEC_START];
        both.extend_from_slice(
            &Message::ExecStart(ExecStart {
                cmd: vec!["sh".into()],
                exec_id: Some("ex_x".into()),
                pty: true,
                cols: Some(1),
                rows: Some(1000),
                ..Default::default()
            })
            .encode()
            .unwrap()[5..],
        );
        let o: OldExecStart = serde_json::from_slice(&both[1..]).unwrap();
        assert_eq!(
            (o.cmd, o.exec_id.as_deref()),
            (vec!["sh".to_string()], Some("ex_x"))
        );
    }

    fn proc_info() -> ProcInfo {
        ProcInfo {
            id: "proc_00ff".into(),
            cmd: vec!["sleep".into(), "9".into()],
            cwd: "/workspace".into(),
            pid: 42,
            state: ProcState::Exited,
            exit_code: Some(137),
            signal: Some(9),
            started_at: 1,
            exited_at: Some(2),
            retain_until: Some(302),
            buffer_bytes: 4096,
            buffered_bytes: 10,
            tail_cursor: 5,
            head_cursor: 15,
            dropped_bytes: 5,
            stdin_open: false,
        }
    }

    /// One of each message of tags 25 to 56, in tag order.
    fn files_and_processes() -> Vec<Message> {
        let entry = FsEntry {
            path: "a/l".into(),
            name: "l".into(),
            kind: FsEntryKind::Symlink,
            size: 3,
            mode: 0o777,
            mtime_ms: -1,
            link_target: Some("../x".into()),
        };
        let event = FsWatchEvent {
            seq: 1,
            kind: FsWatchKind::Overflow,
            path: ".".into(),
            entry_type: None,
            cookie: None,
            reason: Some(OVERFLOW_BACKPRESSURE.into()),
            dropped: Some(7),
            ts_ms: 9,
        };
        let id = || "proc_00ff".to_string();
        vec![
            Message::FsStat(FsStatReq {
                path: "a".into(),
                follow_symlinks: true,
            }),
            Message::FsStatOk(entry.clone()),
            Message::FsList(FsListReq {
                path: ".".into(),
                recursive: true,
                max_depth: Some(3),
                limit: Some(10),
                cursor: Some("a/b".into()),
            }),
            Message::FsListOk(FsListResult {
                path: ".".into(),
                entries: vec![entry],
                next_cursor: Some("a/l".into()),
                truncated: false,
            }),
            Message::FsRead(FsReadReq {
                path: "a".into(),
                offset: Some(1),
                limit: Some(2),
            }),
            Message::FsReadHead(FsReadHead {
                path: "a".into(),
                size: 9,
                offset: 1,
                length: 2,
                truncated: true,
                mtime_ms: 5,
            }),
            Message::FsChunk(vec![0xff; CHUNK]),
            Message::FsDone { bytes: u64::MAX },
            Message::FsWriteStart(FsWriteStart {
                path: "a".into(),
                mode: Some(0o600),
                parents: true,
                append: false,
                exclusive: true,
                expected_size: Some(1),
            }),
            Message::FsWriteReady,
            Message::FsMkdir(FsMkdirReq {
                path: "d".into(),
                parents: true,
                mode: None,
            }),
            Message::FsMove(FsMoveReq {
                from: "a".into(),
                to: "b".into(),
                overwrite: true,
            }),
            Message::FsRemove(FsRemoveReq {
                path: "d".into(),
                recursive: true,
                force: true,
            }),
            Message::FsRemoved {
                path: "d".into(),
                removed: false,
            },
            Message::FsWatchStart(FsWatchStart {
                path: ".".into(),
                recursive: true,
                max_depth: None,
                max_watches: Some(2),
            }),
            Message::FsWatchReady(FsWatchReady {
                watch_id: 1,
                root: ".".into(),
                watched_dirs: 2,
                overflow: true,
            }),
            Message::FsWatchEvent(event),
            Message::ProcStart(ProcStart {
                proc_id: id(),
                cmd: vec!["cat".into()],
                env: BTreeMap::from([("A".into(), "b".into())]),
                cwd: Some("/".into()),
                buffer_bytes: Some(4096),
                retain_s: Some(0),
                stdin_open: true,
            }),
            Message::ProcInfo(proc_info()),
            Message::ProcList { include_exited: true },
            Message::ProcListOk {
                processes: vec![proc_info()],
            },
            Message::ProcStatus { proc_id: id() },
            Message::ProcAttach(ProcAttachReq {
                proc_id: id(),
                cursor: 5,
                follow: true,
            }),
            Message::ProcAttachHead(ProcAttachHead {
                proc_id: id(),
                state: ProcState::Running,
                requested_cursor: 0,
                start_cursor: 5,
                head_cursor: 15,
                truncated: true,
                dropped_bytes: 5,
                exit_code: None,
            }),
            Message::ProcOutput(ProcOutput {
                stream: STREAM_STDERR,
                offset: u64::MAX - 1,
                data: vec![0; CHUNK],
            }),
            Message::ProcAttachEnd(ProcAttachEnd {
                exit_code: Some(0),
                next_cursor: 15,
                exited: true,
            }),
            Message::ProcTruncated(ProcTruncated {
                from_cursor: 1,
                to_cursor: 4,
                dropped_bytes: 3,
            }),
            Message::ProcStdin(ProcStdin {
                proc_id: id(),
                eof: true,
                data: vec![0x80; PROC_MAX_STDIN_BYTES],
            }),
            Message::ProcStdinOk {
                written: 3,
                eof: true,
            },
            Message::ProcSignal {
                proc_id: id(),
                signal: 15,
            },
            Message::ProcDelete {
                proc_id: id(),
                force: true,
            },
            Message::ProcDeleted {
                proc_id: id(),
                killed: true,
            },
        ]
    }

    #[test]
    fn files_and_processes_are_tags_25_to_56_and_round_trip() {
        let all = files_and_processes();
        assert_eq!(all.len(), 32);
        for (i, m) in all.into_iter().enumerate() {
            let b = m.encode().unwrap();
            assert_eq!(b[4] as usize, 25 + i, "{m:?}");
            assert_eq!(read_msg(&mut Cursor::new(b)).unwrap(), m);
        }
        // The next one is still free, and says so the way an older agent does for all of the above.
        let e = Message::decode(&[57]).unwrap_err();
        assert_eq!(e.to_string(), "unknown frame tag 57");
    }

    /// Exactly what the earlier releases put on the wire.
    #[test]
    fn tags_1_to_24_encode_as_before() {
        let id = || "ex_1".to_string();
        let golden: Vec<(Message, u8, &str)> = vec![
            (Message::Ping, 1, ""),
            (Message::Pong, 2, ""),
            (
                Message::ExecStart(ExecStart {
                    cmd: vec!["a".into()],
                    ..Default::default()
                }),
                3,
                r#"{"cmd":["a"],"env":{},"cwd":null}"#,
            ),
            (Message::Stdin(b"in".to_vec()), 4, "in"),
            (Message::StdinEof, 5, ""),
            (Message::Stdout(b"o".to_vec()), 6, "o"),
            (Message::Stderr(b"e".to_vec()), 7, "e"),
            (Message::Signal(9), 8, r#"{"signal":9}"#),
            (Message::ExecExit { code: 3 }, 9, r#"{"code":3}"#),
            (Message::SyncStart { path: None }, 10, r#"{"path":null}"#),
            (Message::SyncChunk(b"t".to_vec()), 11, "t"),
            (Message::SyncDone { bytes: 5 }, 12, r#"{"bytes":5}"#),
            (Message::Shutdown, 13, ""),
            (
                Message::Error {
                    code: "c".into(),
                    message: "m".into(),
                },
                14,
                r#"{"code":"c","message":"m"}"#,
            ),
            (
                Message::PrepareSnapshot { freeze: true },
                15,
                r#"{"freeze":true}"#,
            ),
            (
                Message::PrepareSnapshotDone(SnapshotPrep::default()),
                16,
                r#"{"cleaned_bytes":0,"trimmed_bytes":0,"frozen":false}"#,
            ),
            (Message::ThawSnapshot, 17, ""),
            (
                Message::ThawSnapshotDone { auto_thawed: true },
                18,
                r#"{"auto_thawed":true}"#,
            ),
            (Message::TcpConnect { port: 80 }, 19, r#"{"port":80}"#),
            (Message::TcpConnected, 20, ""),
            (
                Message::ExecSignal { id: id(), signal: 2 },
                21,
                r#"{"id":"ex_1","signal":2}"#,
            ),
            (Message::ExecKill { id: id() }, 22, r#"{"id":"ex_1"}"#),
            (
                Message::Resize { cols: 80, rows: 24 },
                23,
                r#"{"cols":80,"rows":24}"#,
            ),
            (
                Message::ExecResize {
                    id: id(),
                    cols: 80,
                    rows: 24,
                },
                24,
                r#"{"id":"ex_1","cols":80,"rows":24}"#,
            ),
        ];
        assert_eq!(golden.len(), 24);
        for (m, tag, payload) in golden {
            let mut want = ((payload.len() + 1) as u32).to_be_bytes().to_vec();
            want.push(tag);
            want.extend_from_slice(payload.as_bytes());
            assert_eq!(m.encode().unwrap(), want, "{m:?}");
        }
    }

    #[test]
    fn optional_fields_stay_off_the_wire_and_unknown_ones_are_ignored() {
        let b = Message::FsStat(FsStatReq {
            path: "a".into(),
            follow_symlinks: false,
        });
        assert_eq!(&b.encode().unwrap()[5..], br#"{"path":"a"}"#);
        let mut body = vec![25];
        body.extend_from_slice(br#"{"path":"a","later":1}"#);
        assert_eq!(Message::decode(&body).unwrap(), b);
        let mut body = vec![42];
        body.extend_from_slice(br#"{"proc_id":"p","cmd":["x"]}"#);
        match Message::decode(&body).unwrap() {
            Message::ProcStart(p) => {
                assert_eq!((p.stdin_open, p.buffer_bytes, p.retain_s), (false, None, None))
            }
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn binary_frames_are_bounded_and_checked() {
        let bad = |body: &[u8]| {
            assert!(
                matches!(Message::decode(body), Err(ProtoError::BadPayload(_))),
                "{:?}",
                &body[..body.len().min(8)]
            )
        };
        // One byte over a chunk, encoded or decoded.
        let over = vec![0u8; CHUNK + 1];
        assert!(Message::FsChunk(over.clone()).encode().is_err());
        let out = ProcOutput {
            stream: STREAM_STDOUT,
            offset: 0,
            data: over.clone(),
        };
        assert!(Message::ProcOutput(out).encode().is_err());
        bad(&[&[31], &over[..]].concat());
        bad(&[&[49, 1, 0, 0, 0, 0, 0, 0, 0, 0], &over[..]].concat());
        // Output: too short, or no such stream.
        bad(&[49]);
        bad(&[49, 1, 0, 0, 0, 0, 0, 0, 0]);
        bad(&[49, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bad(&[49, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            Message::decode(&[49, 2, 0, 0, 0, 0, 0, 0, 1, 2, b'x']).unwrap(),
            Message::ProcOutput(ProcOutput {
                stream: STREAM_STDERR,
                offset: 258,
                data: b"x".to_vec()
            })
        );
        // Stdin: too short, an id longer than the frame, a bad id, flags nobody knows.
        bad(&[52]);
        bad(&[52, 0, 0]);
        bad(&[52, 0, 0, 5, b'p']);
        bad(&[52, 0, 0, 0]);
        bad(&[52, 0, 0, 1, b'/']);
        bad(&[52, 0, 0, 1, 0xff]);
        bad(&[52, 2, 0, 1, b'p']);
        assert_eq!(
            Message::decode(&[52, 1, 0, 1, b'p', b'h', b'i']).unwrap(),
            Message::ProcStdin(ProcStdin {
                proc_id: "p".into(),
                eof: true,
                data: b"hi".to_vec()
            })
        );
        // Nothing gets past the frame limit.
        let huge = ProcStdin {
            proc_id: "p".into(),
            eof: false,
            data: vec![0; MAX_FRAME],
        };
        assert!(matches!(
            Message::ProcStdin(huge).encode(),
            Err(ProtoError::TooLarge(_))
        ));
        bad(&[34, 0]);
    }

    #[test]
    fn proc_ids_are_checked_on_decode() {
        assert!(valid_proc_id("proc_00ff") && valid_proc_id(&"a".repeat(64)));
        for id in ["", "a b", "../x", "é", "a\n", &"a".repeat(65)] {
            assert!(!valid_proc_id(id), "{id:?}");
            let quoted = serde_json::to_string(id).unwrap();
            for (tag, body) in [
                (42, format!(r#"{{"proc_id":{quoted},"cmd":["x"]}}"#)),
                (46, format!(r#"{{"proc_id":{quoted}}}"#)),
                (47, format!(r#"{{"proc_id":{quoted},"cursor":0,"follow":true}}"#)),
                (54, format!(r#"{{"proc_id":{quoted},"signal":9}}"#)),
                (55, format!(r#"{{"proc_id":{quoted},"force":true}}"#)),
            ] {
                let mut b = vec![tag];
                b.extend_from_slice(body.as_bytes());
                assert!(
                    matches!(Message::decode(&b), Err(ProtoError::BadPayload(_))),
                    "{tag} {id:?}"
                );
            }
        }
        // No command.
        let mut b = vec![42];
        b.extend_from_slice(br#"{"proc_id":"p","cmd":[]}"#);
        assert!(matches!(Message::decode(&b), Err(ProtoError::BadPayload(_))));
    }
}
