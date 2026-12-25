//! Files under the sync root (`/workspace`): stat, list, read, write, mkdir, move, remove. The watch is in
//! [`crate::watch`].
//!
//! Confinement. The workload owns the workspace and may change it while the agent works in it, so no path is ever
//! checked first and opened later. Every operation opens the sync root and walks down from there one component at a
//! time with `openat(.., O_NOFOLLOW)`, and acts on the last component through its parent's descriptor. `..` is never
//! passed to the kernel. Symlinks:
//! * writes, `mkdir`, `move`, `remove`, `list` and the watch refuse one anywhere on the way (`bad_path`). As the last
//!   component, `remove` and `move` act on the link itself;
//! * `read` and `stat` with `follow_symlinks` resolve them here, in userspace ([`resolve`]): at most
//!   [`MAX_SYMLINK_HOPS`], never out of the root, and every directory is still opened with `O_NOFOLLOW`.
//!
//! Only regular files are ever opened for reading or writing (and with `O_NONBLOCK`), so a FIFO or a device in the
//! workspace cannot hold a thread.

use crate::{send, send_err, AgentConfig, Shared};
use sbx_proto::{
    read_msg, FsEntry, FsEntryKind, FsListReq, FsListResult, FsMkdirReq, FsMoveReq, FsReadHead, FsReadReq,
    FsRemoveReq, FsStatReq, FsWriteStart, Message, ProtoError, CHUNK, FS_MAX_READ_BYTES, FS_MAX_WRITE_BYTES,
};
use std::collections::VecDeque;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// Longest path, and longest component of one, that a request may carry.
const MAX_PATH_BYTES: usize = 4096;
const MAX_NAME_BYTES: usize = 255;
/// Symlinks followed for one path.
pub(crate) const MAX_SYMLINK_HOPS: usize = 16;
/// Components looked at while following them.
const MAX_RESOLVE_STEPS: usize = 4096;

const LIST_DEFAULT_LIMIT: u32 = 500;
const LIST_MAX_LIMIT: u32 = 2000;
/// Entries one `FsList` looks at before it gives up on the rest (`truncated`).
const LIST_MAX_VISITED: usize = 10_000;
/// Entries' JSON in one `FsListOk`: a page ends early rather than outgrow a frame.
const LIST_MAX_PAGE_BYTES: usize = 768 * 1024;
/// Levels a recursive list or watch goes down: default and most.
const DEFAULT_DEPTH: u32 = 8;
const MAX_DEPTH: u32 = 16;
/// Levels a recursive remove goes down (it holds one descriptor per level).
const MAX_REMOVE_DEPTH: usize = 128;
/// Names a remove reads at once.
const REMOVE_BATCH: usize = if cfg!(test) { 50 } else { 4096 };

/// How long a write waits for the host's next frame.
const WRITE_IDLE: Duration = Duration::from_secs(60);
/// After a write failed: how long, at most, what the host still sends is read, so that it sees the error.
const WRITE_DRAIN: Duration = Duration::from_secs(2);

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// An `Error` answer.
#[derive(Debug)]
pub(crate) struct FsErr {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

pub(crate) type Res<T> = Result<T, FsErr>;

pub(crate) fn err<T>(code: &'static str, message: impl Into<String>) -> Res<T> {
    Err(FsErr {
        code,
        message: message.into(),
    })
}

/// The answer for a failed system call on `at` (a path relative to the root).
pub(crate) fn os_err(e: &io::Error, at: &str) -> FsErr {
    let code = match e.raw_os_error().unwrap_or(0) {
        libc::ENOENT => "file_not_found",
        libc::EEXIST => "already_exists",
        libc::ENOTDIR => "not_a_directory",
        libc::EISDIR => "is_a_directory",
        libc::ENOTEMPTY => "not_empty",
        libc::ELOOP | libc::ENAMETOOLONG => "bad_path",
        // `ENXIO`: a FIFO took the file's place just before it was opened.
        libc::EXDEV
        | libc::EACCES
        | libc::EPERM
        | libc::EROFS
        | libc::EBUSY
        | libc::ETXTBSY
        | libc::ENXIO => "conflict",
        libc::ENOSPC | libc::EDQUOT => "no_space",
        _ => "io_error",
    };
    FsErr {
        code,
        message: format!("{at}: {e}"),
    }
}

fn check<T: PartialOrd + Default>(r: T) -> io::Result<T> {
    if r < T::default() {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

pub(crate) fn openat(dir: BorrowedFd<'_>, name: &OsStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let c = cstr(name)?;
    // SAFETY: a valid descriptor and a NUL-terminated name; the descriptor returned is ours alone.
    unsafe {
        let fd = check(libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, mode))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

pub(crate) fn lstat_at(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<libc::stat> {
    let c = cstr(name)?;
    // SAFETY: a valid descriptor, a NUL-terminated name and a zeroed stat to fill.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        check(libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        ))?;
        Ok(st)
    }
}

pub(crate) fn fstat(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    // SAFETY: a valid descriptor and a zeroed stat to fill.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        check(libc::fstat(fd.as_raw_fd(), &mut st))?;
        Ok(st)
    }
}

fn mkdirat(dir: BorrowedFd<'_>, name: &OsStr, mode: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: a valid descriptor and a NUL-terminated name.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode) }).map(|_| ())
}

fn unlinkat(dir: BorrowedFd<'_>, name: &OsStr, flags: i32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: a valid descriptor and a NUL-terminated name.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), flags) }).map(|_| ())
}

fn fchmod(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    // SAFETY: a valid descriptor.
    check(unsafe { libc::fchmod(fd.as_raw_fd(), mode) }).map(|_| ())
}

fn renameat(from: BorrowedFd<'_>, a: &OsStr, to: BorrowedFd<'_>, b: &OsStr, flags: u32) -> io::Result<()> {
    let (a, b) = (cstr(a)?, cstr(b)?);
    // SAFETY: valid descriptors and NUL-terminated names. The raw syscall: musl has no renameat2 wrapper everywhere.
    check(unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            a.as_ptr(),
            to.as_raw_fd(),
            b.as_ptr(),
            flags,
        )
    })
    .map(|_| ())
}

fn readlinkat(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<OsString> {
    let c = cstr(name)?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: a valid descriptor, a NUL-terminated name and a buffer of the length given.
    let n =
        check(unsafe { libc::readlinkat(dir.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) })?;
    buf.truncate(n as usize);
    Ok(OsString::from_vec(buf))
}

/// Up to `most` names in `dir` (not `.` and `..`), and whether there are more.
pub(crate) fn read_names(dir: BorrowedFd<'_>, most: usize) -> io::Result<(Vec<OsString>, bool)> {
    // An open file description of its own: the position of `dir` is left alone.
    let own = openat(dir, OsStr::new("."), DIR_FLAGS, 0)?;
    // SAFETY: fdopendir takes the descriptor over on success (and only then); the stream is closed below.
    let d = unsafe { libc::fdopendir(own.as_raw_fd()) };
    if d.is_null() {
        return Err(io::Error::last_os_error());
    }
    std::mem::forget(own);
    let mut names = Vec::new();
    let r = loop {
        // SAFETY: errno is this thread's own.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: a valid directory stream used by this thread alone.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            let e = io::Error::last_os_error();
            break match e.raw_os_error() {
                Some(0) | None => Ok(false),
                _ => Err(e),
            };
        }
        // SAFETY: d_name is NUL-terminated and valid until the next readdir.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == most {
            break Ok(true);
        }
        names.push(OsString::from_vec(name.to_vec()));
    };
    // SAFETY: the stream is not used after this.
    unsafe { libc::closedir(d) };
    r.map(|more| (names, more))
}

pub(crate) fn kind_of(st: &libc::stat) -> FsEntryKind {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => FsEntryKind::File,
        libc::S_IFDIR => FsEntryKind::Dir,
        libc::S_IFLNK => FsEntryKind::Symlink,
        _ => FsEntryKind::Other,
    }
}

fn mtime_ms(st: &libc::stat) -> i64 {
    st.st_mtime
        .saturating_mul(1000)
        .saturating_add(st.st_mtime_nsec / 1_000_000)
}

fn entry(rel: &[OsString], st: &libc::stat, link_target: Option<String>) -> FsEntry {
    FsEntry {
        path: rel_str(rel),
        name: rel
            .last()
            .map_or_else(|| ".".into(), |n| n.to_string_lossy().into_owned()),
        kind: kind_of(st),
        size: st.st_size.max(0) as u64,
        mode: st.st_mode & 0o7777,
        mtime_ms: mtime_ms(st),
        link_target,
    }
}

/// The entry `name` (the last of `rel`) in `dir`.
fn entry_at(dir: BorrowedFd<'_>, rel: &[OsString]) -> io::Result<FsEntry> {
    let Some(name) = rel.last() else {
        return Ok(entry(rel, &fstat(dir)?, None));
    };
    let st = lstat_at(dir, name)?;
    let link = match kind_of(&st) {
        FsEntryKind::Symlink => Some(readlinkat(dir, name)?.to_string_lossy().into_owned()),
        _ => None,
    };
    Ok(entry(rel, &st, link))
}

/// A path as the API shows it.
pub(crate) fn rel_str(rel: &[OsString]) -> String {
    if rel.is_empty() {
        return ".".into();
    }
    let mut s = String::new();
    for c in rel {
        if !s.is_empty() {
            s.push('/');
        }
        s.push_str(&c.to_string_lossy());
    }
    s
}

/// The components of a requested path below `root` (none: the root itself): relative, or absolute under `root`.
pub(crate) fn components(root: &Path, req: &str) -> Res<Vec<OsString>> {
    if req.contains('\0') {
        return err("bad_path", "NUL in the path");
    }
    if req.len() > MAX_PATH_BYTES {
        return err(
            "bad_path",
            format!("the path is longer than {MAX_PATH_BYTES} bytes"),
        );
    }
    let p = Path::new(req);
    let p = if p.is_absolute() {
        match p.strip_prefix(root) {
            Ok(rest) => rest,
            Err(_) => return err("bad_path", "the path is outside the workspace"),
        }
    } else {
        p
    };
    let mut out = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(n) if n.len() > MAX_NAME_BYTES => {
                return err(
                    "bad_path",
                    format!("a component is longer than {MAX_NAME_BYTES} bytes"),
                )
            }
            Component::Normal(n) => out.push(n.to_os_string()),
            Component::CurDir => {}
            _ => return err("bad_path", "'..' is not allowed"),
        }
    }
    Ok(out)
}

pub(crate) fn open_root(root: &Path) -> Res<OwnedFd> {
    let name = root.as_os_str();
    // The root itself may be reached over a symlink: it is the agent's own setting, not the workload's.
    // SAFETY: AT_FDCWD is always valid here.
    let cwd = unsafe { BorrowedFd::borrow_raw(libc::AT_FDCWD) };
    openat(cwd, name, DIR_FLAGS & !libc::O_NOFOLLOW, 0).map_err(|e| os_err(&e, "."))
}

/// The directory `name` in `dir`, never over a symlink. `at`: its path, for the error.
fn open_dir(dir: BorrowedFd<'_>, name: &OsStr, at: &[OsString]) -> Res<OwnedFd> {
    openat(dir, name, DIR_FLAGS, 0).map_err(|e| {
        // The kernel says ENOTDIR for a symlink too.
        if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
            && lstat_at(dir, name).is_ok_and(|st| kind_of(&st) == FsEntryKind::Symlink)
        {
            return FsErr {
                code: "bad_path",
                message: format!("{}: a symlink is not followed here", rel_str(at)),
            };
        }
        os_err(&e, &rel_str(at))
    })
}

/// Who gets the files and directories made here: the user an OCI image's commands run as ([`crate::oci_runtime`]), so that
/// they can change what the host put in their workspace. Without such a user they stay the agent's.
#[derive(Clone, Copy)]
pub(crate) struct Owner(Option<(u32, u32)>);

impl Owner {
    pub(crate) fn of(cfg: &AgentConfig) -> Owner {
        let user = cfg.oci_runtime.as_ref().and_then(|o| o.drop_to());
        // As in `UserDrop::apply`: -1 would mean "leave it".
        Owner(
            user.filter(|u| u.uid != u32::MAX && u.gid != u32::MAX)
                .map(|u| (u.uid, u.gid)),
        )
    }

    /// Give it the file behind `fd`, which was made just now. Best effort: an agent that is not root cannot.
    fn give(&self, fd: BorrowedFd<'_>) {
        if let Some((uid, gid)) = self.0 {
            // SAFETY: a valid descriptor.
            unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) };
        }
    }
}

/// The directory `rel` below `root`; with `create`, missing ones are made (0755) for that owner.
pub(crate) fn walk(root: &OwnedFd, rel: &[OsString], create: Option<Owner>) -> Res<OwnedFd> {
    let mut dir = root.try_clone().map_err(|e| os_err(&e, "."))?;
    for (i, name) in rel.iter().enumerate() {
        let at = &rel[..=i];
        dir = match open_dir(dir.as_fd(), name, at) {
            Err(e) if e.code == "file_not_found" => {
                let Some(owner) = create else { return Err(e) };
                let made = match mkdirat(dir.as_fd(), name, 0o755) {
                    Ok(()) => true,
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => false,
                    Err(e) => return Err(os_err(&e, &rel_str(at))),
                };
                let new = open_dir(dir.as_fd(), name, at)?;
                if made {
                    owner.give(new.as_fd());
                }
                new
            }
            r => r?,
        };
    }
    Ok(dir)
}

/// The parent of `rel` (which is not the root) and its last component.
fn parent<'a>(root: &OwnedFd, rel: &'a [OsString], create: Option<Owner>) -> Res<(OwnedFd, &'a OsStr)> {
    let (name, up) = rel.split_last().expect("not the root");
    Ok((walk(root, up, create)?, name))
}

/// `rel` with every symlink in it followed, the last one included: a path without symlinks as of now (whoever uses it
/// still opens it with `O_NOFOLLOW`). `cfg_root`: what an absolute link must start with.
fn resolve(cfg_root: &Path, root: &OwnedFd, rel: Vec<OsString>) -> Res<Vec<OsString>> {
    let shown = rel_str(&rel);
    let outside = || {
        err(
            "bad_path",
            format!("{shown}: a symlink leads outside the workspace"),
        )
    };
    let mut todo: VecDeque<OsString> = rel.into();
    let mut done: Vec<OsString> = Vec::new();
    let mut dir = walk(root, &[], None)?;
    let (mut hops, mut steps) = (0, 0);
    while let Some(c) = todo.pop_front() {
        steps += 1;
        if steps > MAX_RESOLVE_STEPS {
            return err(
                "bad_path",
                format!("{shown}: too many components in its symlinks"),
            );
        }
        if c.as_bytes() == b".." {
            if done.pop().is_none() {
                return outside();
            }
            // From the root again: `..` of an open directory is wherever that directory is by now.
            dir = walk(root, &done, None)?;
            continue;
        }
        done.push(c);
        let name = done.last().expect("just pushed");
        let st = lstat_at(dir.as_fd(), name).map_err(|e| os_err(&e, &rel_str(&done)))?;
        if kind_of(&st) != FsEntryKind::Symlink {
            if !todo.is_empty() {
                dir = open_dir(dir.as_fd(), name, &done)?;
            }
            continue;
        }
        hops += 1;
        if hops > MAX_SYMLINK_HOPS {
            return err(
                "bad_path",
                format!("{shown}: more than {MAX_SYMLINK_HOPS} symlinks"),
            );
        }
        let target = readlinkat(dir.as_fd(), name).map_err(|e| os_err(&e, &rel_str(&done)))?;
        done.pop();
        let mut target = Path::new(&target);
        if target.is_absolute() {
            target = match target.strip_prefix(cfg_root) {
                Ok(rest) => rest,
                Err(_) => return outside(),
            };
            done.clear();
            dir = walk(root, &[], None)?;
        }
        for c in target.components().rev() {
            match c {
                Component::Normal(n) => todo.push_front(n.to_os_string()),
                Component::ParentDir => todo.push_front("..".into()),
                _ => {}
            }
        }
    }
    Ok(done)
}

/// How deep a list or watch goes: 1 is the directory's own entries.
pub(crate) fn depth(recursive: bool, max_depth: Option<u32>) -> usize {
    if !recursive {
        return 1;
    }
    max_depth.unwrap_or(DEFAULT_DEPTH).clamp(1, MAX_DEPTH) as usize
}

pub(crate) fn stat(r: &FsStatReq, cfg: &AgentConfig) -> Res<FsEntry> {
    let mut rel = components(&cfg.sync_root, &r.path)?;
    let root = open_root(&cfg.sync_root)?;
    if r.follow_symlinks {
        rel = resolve(&cfg.sync_root, &root, rel)?;
    }
    let dir = match rel.is_empty() {
        true => root,
        false => parent(&root, &rel, None)?.0,
    };
    entry_at(dir.as_fd(), &rel).map_err(|e| os_err(&e, &rel_str(&rel)))
}

pub(crate) fn list(r: &FsListReq, cfg: &AgentConfig) -> Res<FsListResult> {
    let rel = components(&cfg.sync_root, &r.path)?;
    let dir = walk(&open_root(&cfg.sync_root)?, &rel, None)?;
    let mut all = Vec::new();
    let mut at = rel.clone();
    let truncated = collect(
        dir.as_fd(),
        &mut at,
        depth(r.recursive, r.max_depth),
        LIST_MAX_VISITED,
        &mut all,
    )
    .map_err(|e| os_err(&e, &rel_str(&rel)))?;
    all.sort_by(|a, b| a.path.cmp(&b.path));
    let from = match &r.cursor {
        Some(c) => all.partition_point(|e| e.path.as_str() <= c.as_str()),
        None => 0,
    };
    let limit = r.limit.unwrap_or(LIST_DEFAULT_LIMIT).clamp(1, LIST_MAX_LIMIT) as usize;
    let left = all.len() - from;
    let mut bytes = 0;
    let entries: Vec<FsEntry> = all
        .into_iter()
        .skip(from)
        .take(limit)
        .take_while(|e| {
            bytes +=
                json_len(&e.path) + json_len(&e.name) + e.link_target.as_deref().map_or(0, json_len) + 160;
            bytes <= LIST_MAX_PAGE_BYTES
        })
        .collect();
    Ok(FsListResult {
        path: rel_str(&rel),
        next_cursor: (entries.len() < left)
            .then(|| entries.last().map(|e| e.path.clone()))
            .flatten(),
        entries,
        truncated,
    })
}

/// At least the length of `s` as a JSON string.
pub(crate) fn json_len(s: &str) -> usize {
    2 + s
        .chars()
        .map(|c| match c {
            '"' | '\\' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum::<usize>()
}

/// The entries of `dir` (at `at`) and, down to `levels`, of the directories in it. What disappears meanwhile is left
/// out. Returns whether it stopped at `most` entries.
fn collect(
    dir: BorrowedFd<'_>,
    at: &mut Vec<OsString>,
    levels: usize,
    most: usize,
    out: &mut Vec<FsEntry>,
) -> io::Result<bool> {
    let (names, mut more) = read_names(dir, most - out.len())?;
    let mut dirs = Vec::new();
    for name in names {
        at.push(name);
        if let Ok(e) = entry_at(dir, at) {
            if e.kind == FsEntryKind::Dir && levels > 1 {
                dirs.push(at.last().cloned().unwrap_or_default());
            }
            out.push(e);
        }
        at.pop();
    }
    for name in dirs {
        if more {
            break;
        }
        // Replaced by something else, or gone, since it was looked at: not a directory of this listing any more.
        let Ok(sub) = openat(dir, &name, DIR_FLAGS, 0) else {
            continue;
        };
        at.push(name);
        more = collect(sub.as_fd(), at, levels - 1, most, out).unwrap_or(false);
        at.pop();
    }
    Ok(more)
}

fn not_regular<T>(kind: FsEntryKind, at: &str) -> Res<T> {
    match kind {
        FsEntryKind::Dir => err("is_a_directory", format!("{at}: is a directory")),
        _ => err("bad_request", format!("{at}: not a regular file")),
    }
}

/// `FsRead`: the head, the bytes, `FsDone`. `Ok(Err(_))`: the host is gone.
pub(crate) fn read(r: &FsReadReq, w: &Shared, cfg: &AgentConfig) -> Res<Result<(), ProtoError>> {
    let rel = components(&cfg.sync_root, &r.path)?;
    let root = open_root(&cfg.sync_root)?;
    let rel = resolve(&cfg.sync_root, &root, rel)?;
    let at = rel_str(&rel);
    if rel.is_empty() {
        return not_regular(FsEntryKind::Dir, &at);
    }
    let (dir, name) = parent(&root, &rel, None)?;
    // Looked at first, so that nothing special is even opened; looked at again once open, as it may have changed.
    let kind = kind_of(&lstat_at(dir.as_fd(), name).map_err(|e| os_err(&e, &at))?);
    if kind != FsEntryKind::File {
        return not_regular(kind, &at);
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let f = openat(dir.as_fd(), name, flags, 0).map_err(|e| os_err(&e, &at))?;
    let st = fstat(f.as_fd()).map_err(|e| os_err(&e, &at))?;
    if kind_of(&st) != FsEntryKind::File {
        return not_regular(kind_of(&st), &at);
    }
    let size = st.st_size.max(0) as u64;
    let offset = r.offset.unwrap_or(0);
    let left = size.saturating_sub(offset);
    if r.limit.unwrap_or(left) > FS_MAX_READ_BYTES {
        return err(
            "payload_too_large",
            format!("{at}: at most {FS_MAX_READ_BYTES} bytes at once: pass offset and limit"),
        );
    }
    let length = r.limit.unwrap_or(left).min(left);
    let head = Message::FsReadHead(FsReadHead {
        path: at.clone(),
        size,
        offset,
        length,
        truncated: length < left,
        mtime_ms: mtime_ms(&st),
    });
    if let Err(e) = send(w, &head) {
        return Ok(Err(e));
    }
    let f = std::fs::File::from(f);
    let mut sent = 0;
    while sent < length {
        let mut buf = vec![0u8; CHUNK.min((length - sent) as usize)];
        match f.read_at(&mut buf, offset + sent) {
            // Cut short since: the head promised more, so this is an error, not an end.
            Ok(0) => return err("conflict", format!("{at}: changed while it was read")),
            Ok(n) => {
                buf.truncate(n);
                sent += n as u64;
                if let Err(e) = send(w, &Message::FsChunk(buf)) {
                    return Ok(Err(e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(os_err(&e, &at)),
        }
    }
    Ok(send(w, &Message::FsDone { bytes: sent }))
}

/// 16 hex digits nobody else in the workspace uses.
fn random_hex() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let mut b = [0u8; 8];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    if read.is_err() {
        // Unique within this agent; `O_EXCL` settles the rest.
        b = N.fetch_add(1, Ordering::SeqCst).to_be_bytes();
    }
    format!("{:016x}", u64::from_be_bytes(b))
}

/// A file made for a write: unlinked again unless the write is `keep`t.
struct Fresh<'a> {
    dir: &'a OwnedFd,
    name: OsString,
    kept: bool,
}

impl Drop for Fresh<'_> {
    fn drop(&mut self) {
        if !self.kept {
            let _ = unlinkat(self.dir.as_fd(), &self.name, 0);
        }
    }
}

/// `FsWriteStart`: takes the file's bytes from the host and answers with its entry.
///
/// By default they go to a sibling temporary file that replaces the target in one step once everything is there; any
/// failure before that leaves the target as it was. `append` writes in place, so what arrived before a failure stays.
pub(crate) fn write(r: &FsWriteStart, reader: &mut UnixStream, w: &Shared, cfg: &AgentConfig) {
    match write_file(r, reader, w, cfg) {
        Ok(e) => {
            let _ = send(w, &Message::FsStatOk(e));
        }
        Err(e) => {
            send_err(w, e.code, e.message);
            // Closing on unread bytes may reset the connection before the host has read the answer.
            drain(reader);
        }
    }
}

fn drain(reader: &mut UnixStream) {
    let until = Instant::now() + WRITE_DRAIN;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || !matches!(poll_in(reader, left), Ok(true)) {
            return;
        }
        if !matches!(reader.read(&mut buf), Ok(n) if n > 0) {
            return;
        }
    }
}

/// Whether `s` has something to read (an EOF counts) within `t`.
pub(crate) fn poll_in(s: &UnixStream, t: Duration) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    match check(unsafe { libc::poll(&mut p, 1, t.as_millis().min(60_000) as i32) }) {
        Ok(n) => Ok(n > 0),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(e) => Err(e),
    }
}

/// The host's next frame of a write.
fn next_frame(reader: &mut UnixStream, cfg: &AgentConfig) -> Res<Message> {
    let gone = |m: String| FsErr {
        code: "bad_request",
        message: format!("the write was cut short: {m}"),
    };
    let until = Instant::now() + WRITE_IDLE;
    // In short steps: a shutdown must not wait for a host that stopped sending (and still removes the partial file).
    while !poll_in(reader, Duration::from_millis(100)).map_err(|e| gone(e.to_string()))? {
        if cfg.is_shutting_down() {
            return err("shutting_down", "the guest is shutting down");
        }
        if Instant::now() >= until {
            return Err(gone("nothing came for too long".into()));
        }
    }
    read_msg(reader).map_err(|e| gone(e.to_string()))
}

fn write_file(r: &FsWriteStart, reader: &mut UnixStream, w: &Shared, cfg: &AgentConfig) -> Res<FsEntry> {
    if r.append && r.exclusive {
        return err("bad_request", "append and exclusive exclude each other");
    }
    let too_large = |n: u64| {
        err(
            "payload_too_large",
            format!("{n} bytes: a write takes at most {FS_MAX_WRITE_BYTES}"),
        )
    };
    if let Some(n) = r.expected_size.filter(|n| *n > FS_MAX_WRITE_BYTES) {
        return too_large(n);
    }
    let rel = components(&cfg.sync_root, &r.path)?;
    let at = rel_str(&rel);
    if rel.is_empty() {
        return not_regular(FsEntryKind::Dir, &at);
    }
    let root = open_root(&cfg.sync_root)?;
    let owner = Owner::of(cfg);
    let (dir, name) = parent(&root, &rel, r.parents.then_some(owner))?;
    let old = target(&dir, name, &at)?;
    if old.is_some() && r.exclusive {
        return err("already_exists", format!("{at}: exists"));
    }
    // An overwrite without a mode keeps the file's own, so a private file or a script stays one.
    let mode = match (r.mode, &old) {
        (Some(m), _) => m & 0o777,
        (None, Some(st)) => st.st_mode & 0o777,
        (None, None) => 0o644,
    };
    let base = libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let (f, mut fresh) = if r.append {
        let f = openat(dir.as_fd(), name, base | libc::O_APPEND, mode).map_err(|e| os_err(&e, &at))?;
        let st = fstat(f.as_fd()).map_err(|e| os_err(&e, &at))?;
        if kind_of(&st) != FsEntryKind::File {
            return not_regular(kind_of(&st), &at);
        }
        (f, None)
    } else {
        let own = match r.exclusive {
            true => name.to_os_string(),
            false => format!(".hsbx-tmp-{}", random_hex()).into(),
        };
        let f = openat(dir.as_fd(), &own, base | libc::O_EXCL, 0o600).map_err(|e| os_err(&e, &at))?;
        let fresh = Fresh {
            dir: &dir,
            name: own,
            kept: false,
        };
        (f, Some(fresh))
    };
    if fresh.is_some() || old.is_none() {
        // Best effort, and before the mode: a change of owner may clear bits of it.
        match &old {
            // SAFETY: a valid descriptor.
            Some(st) => _ = unsafe { libc::fchown(f.as_raw_fd(), st.st_uid, st.st_gid) },
            // An append opens what the workload may have linked there since: only a file with no other name is new.
            None if fstat(f.as_fd()).is_ok_and(|st| st.st_nlink == 1) => owner.give(f.as_fd()),
            None => {}
        }
        fchmod(f.as_fd(), mode).map_err(|e| os_err(&e, &at))?;
    }
    send(w, &Message::FsWriteReady).map_err(|e| FsErr {
        code: "bad_request",
        message: e.to_string(),
    })?;
    let mut f = std::fs::File::from(f);
    let mut total = 0u64;
    loop {
        match next_frame(reader, cfg)? {
            Message::FsChunk(b) => {
                total += b.len() as u64;
                if total > FS_MAX_WRITE_BYTES {
                    return too_large(total);
                }
                f.write_all(&b).map_err(|e| os_err(&e, &at))?;
            }
            Message::FsDone { bytes } => {
                if bytes != total || r.expected_size.is_some_and(|n| n != total) {
                    return err(
                        "bad_request",
                        format!("{total} bytes came, not what was announced"),
                    );
                }
                break;
            }
            _ => return err("bad_request", "unexpected frame in a write"),
        }
    }
    drop(f);
    if let Some(fresh) = &mut fresh {
        if !r.exclusive {
            target(&dir, name, &at)?;
            renameat(dir.as_fd(), &fresh.name, dir.as_fd(), name, 0).map_err(|e| os_err(&e, &at))?;
        }
        fresh.kept = true;
    }
    entry_at(dir.as_fd(), &rel).map_err(|e| os_err(&e, &at))
}

/// What a write to `name` would replace or append to: nothing, or a regular file.
fn target(dir: &OwnedFd, name: &OsStr, at: &str) -> Res<Option<libc::stat>> {
    match lstat_at(dir.as_fd(), name) {
        Ok(st) => match kind_of(&st) {
            FsEntryKind::File => Ok(Some(st)),
            FsEntryKind::Symlink => err("bad_path", format!("{at}: cannot write through symlink")),
            k => not_regular(k, at),
        },
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(os_err(&e, at)),
    }
}

pub(crate) fn mkdir(r: &FsMkdirReq, cfg: &AgentConfig) -> Res<FsEntry> {
    let rel = components(&cfg.sync_root, &r.path)?;
    let at = rel_str(&rel);
    let root = open_root(&cfg.sync_root)?;
    let exists = || err("already_exists", format!("{at}: exists"));
    if rel.is_empty() {
        return match r.parents {
            true => entry_at(root.as_fd(), &rel).map_err(|e| os_err(&e, &at)),
            false => exists(),
        };
    }
    let owner = Owner::of(cfg);
    let (dir, name) = parent(&root, &rel, r.parents.then_some(owner))?;
    match mkdirat(dir.as_fd(), name, 0o700) {
        Ok(()) => {
            let new = open_dir(dir.as_fd(), name, &rel)?;
            owner.give(new.as_fd());
            fchmod(new.as_fd(), r.mode.unwrap_or(0o755) & 0o777).map_err(|e| os_err(&e, &at))?;
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let is_dir = lstat_at(dir.as_fd(), name).is_ok_and(|st| kind_of(&st) == FsEntryKind::Dir);
            if !(r.parents && is_dir) {
                return exists();
            }
        }
        Err(e) => return Err(os_err(&e, &at)),
    }
    entry_at(dir.as_fd(), &rel).map_err(|e| os_err(&e, &at))
}

pub(crate) fn rename(r: &FsMoveReq, cfg: &AgentConfig) -> Res<FsEntry> {
    let from = components(&cfg.sync_root, &r.from)?;
    let to = components(&cfg.sync_root, &r.to)?;
    if from.is_empty() || to.is_empty() {
        return err("bad_request", "the workspace itself cannot be moved or replaced");
    }
    if to.len() > from.len() && to.starts_with(&from) {
        return err("bad_request", "a directory cannot move into itself");
    }
    let root = open_root(&cfg.sync_root)?;
    let (from_dir, from_name) = parent(&root, &from, None)?;
    lstat_at(from_dir.as_fd(), from_name).map_err(|e| os_err(&e, &rel_str(&from)))?;
    let (to_dir, to_name) = parent(&root, &to, None)?;
    let (a, b) = (from_dir.as_fd(), to_dir.as_fd());
    let at = rel_str(&to);
    let done = if r.overwrite {
        renameat(a, from_name, b, to_name, 0)
    } else {
        match renameat(a, from_name, b, to_name, libc::RENAME_NOREPLACE) {
            // A file system without it: looked at first instead, which a writer in the guest can race.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                if lstat_at(b, to_name).is_ok() {
                    return err("already_exists", format!("{at}: exists"));
                }
                renameat(a, from_name, b, to_name, 0)
            }
            r => r,
        }
    };
    done.map_err(|e| match e.raw_os_error() {
        Some(libc::EEXIST) if r.overwrite => os_err(&io::Error::from_raw_os_error(libc::ENOTEMPTY), &at),
        Some(libc::EINVAL) => FsErr {
            code: "bad_request",
            message: format!("{at}: {e}"),
        },
        _ => os_err(&e, &at),
    })?;
    entry_at(b, &to).map_err(|e| os_err(&e, &at))
}

/// The path removed, and whether there was anything to remove.
pub(crate) fn remove(r: &FsRemoveReq, cfg: &AgentConfig) -> Res<(String, bool)> {
    let rel = components(&cfg.sync_root, &r.path)?;
    let at = rel_str(&rel);
    if rel.is_empty() {
        return err("bad_request", "the workspace itself cannot be removed");
    }
    let root = open_root(&cfg.sync_root)?;
    let done = parent(&root, &rel, None).and_then(|(dir, name)| {
        let st = lstat_at(dir.as_fd(), name).map_err(|e| os_err(&e, &at))?;
        if kind_of(&st) != FsEntryKind::Dir {
            return unlinkat(dir.as_fd(), name, 0).map_err(|e| os_err(&e, &at));
        }
        if r.recursive {
            empty(dir.as_fd(), name, &at, MAX_REMOVE_DEPTH, cfg)?;
        }
        unlinkat(dir.as_fd(), name, libc::AT_REMOVEDIR).map_err(|e| match e.raw_os_error() {
            Some(libc::EEXIST) => os_err(&io::Error::from_raw_os_error(libc::ENOTEMPTY), &at),
            _ => os_err(&e, &at),
        })
    });
    match done {
        Ok(()) => Ok((at, true)),
        Err(e) if r.force && e.code == "file_not_found" => Ok((at, false)),
        Err(e) => Err(e),
    }
}

/// Remove everything in the directory `name` of `dir`, never following a symlink. `at`: the path asked for.
fn empty(dir: BorrowedFd<'_>, name: &OsStr, at: &str, levels: usize, cfg: &AgentConfig) -> Res<()> {
    if levels == 0 {
        return err(
            "bad_request",
            format!("{at}: deeper than {MAX_REMOVE_DEPTH} directories; what is above was not removed"),
        );
    }
    let gone = |e: &io::Error| e.raw_os_error() == Some(libc::ENOENT);
    let this = match openat(dir, name, DIR_FLAGS, 0) {
        Ok(d) => d,
        Err(e) if gone(&e) => return Ok(()),
        Err(e) => return Err(os_err(&e, at)),
    };
    loop {
        if cfg.is_shutting_down() {
            return err("shutting_down", "the guest is shutting down");
        }
        let (names, more) = read_names(this.as_fd(), REMOVE_BATCH).map_err(|e| os_err(&e, at))?;
        for n in &names {
            let is_dir = match lstat_at(this.as_fd(), n) {
                Ok(st) => kind_of(&st) == FsEntryKind::Dir,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(os_err(&e, at)),
            };
            let flags = if is_dir {
                empty(this.as_fd(), n, at, levels - 1, cfg)?;
                libc::AT_REMOVEDIR
            } else {
                0
            };
            match unlinkat(this.as_fd(), n, flags) {
                Err(e) if !gone(&e) => return Err(os_err(&e, at)),
                _ => {}
            }
        }
        if !more {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The walk stops at its cap wherever that falls, and says so; exactly as many entries as the cap are all of them.
    #[test]
    fn a_walk_stops_at_its_cap_and_says_so() {
        let d = tempfile::tempdir().unwrap();
        for f in ["a", "b", "sub/c", "sub/d"] {
            std::fs::create_dir_all(d.path().join(f).parent().unwrap()).unwrap();
            std::fs::write(d.path().join(f), "").unwrap();
        }
        let root = open_root(d.path()).unwrap();
        for (most, n, truncated) in [
            (1, 1, true),
            (3, 3, true),
            (4, 4, true),
            (5, 5, false),
            (9, 5, false),
        ] {
            let mut all = vec![];
            let stopped = collect(root.as_fd(), &mut vec![], 9, most, &mut all).unwrap();
            assert_eq!((all.len(), stopped), (n, truncated), "{most}");
        }
    }
}
