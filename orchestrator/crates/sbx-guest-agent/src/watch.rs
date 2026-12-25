//! `FsWatchStart`: a directory under the sync root watched with inotify, its events streamed to the host.
//!
//! One thread does it all, so nothing is shared: it polls the inotify descriptor and the connection. The host's hangup
//! or a `Shutdown` ends it within [`TICK`], and with it every watch it held.
//!
//! Nothing goes missing silently. An `Overflow` event says so when
//! * the kernel's own queue overflowed (`kernel_queue_overflow`; the tree is then scanned again, so that directories
//!   made meanwhile are watched);
//! * a directory could not be watched because a cap was reached (`watch_limit_reached`, at that directory);
//! * the host reads slower than events come (`stream_backpressure`): events go through a queue of [`QUEUE_CAP`]. When
//!   it is full new ones are counted, not kept, until half of it is sent; then one event tells how many. A burst alone
//!   does not fill it: while the host keeps up, no more is taken from the kernel than there is room for, and only once
//!   the host has been behind for [`PATIENCE`] is everything taken.
//!
//! Confinement: every directory is opened from the watched one down with `O_NOFOLLOW` ([`crate::fs`]), and watched
//! through its descriptor (`/proc/self/fd/N/.`), never by its path.

use crate::fs::{
    components, depth, err, fstat, kind_of, lstat_at, open_root, read_names, rel_str, walk, Res,
};
use crate::{reserve, AgentConfig, Shared};
use sbx_proto::{
    write_msg, FsEntryKind, FsWatchEvent, FsWatchKind, FsWatchReady, FsWatchStart, Message, ProtoError,
    OVERFLOW_BACKPRESSURE, OVERFLOW_KERNEL, OVERFLOW_WATCHES,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Watches in one stream: default and most.
const DEFAULT_WATCHES: u32 = 512;
const MAX_WATCHES: u32 = 1024;
/// Watches in one guest, over all streams, and streams.
const MAX_WATCHES_PER_GUEST: usize = 2048;
pub(crate) const MAX_WATCH_STREAMS_PER_GUEST: usize = 8;
/// Events waiting for the host.
pub(crate) const QUEUE_CAP: usize = 512;
/// Overflow events may go past `QUEUE_CAP` by this many.
const QUEUE_OVERFLOWS: usize = 64;
/// Events are sent in writes of about this many bytes.
const BATCH: usize = 32 * 1024;
/// Entries of one directory looked at for directories to watch.
const MAX_DIR_ENTRIES: usize = 100_000;

/// How long the loop sleeps at most.
const TICK: Duration = Duration::from_millis(100);
/// How often, at least, the watched directory is looked for under its path.
const ROOT_CHECK: Duration = Duration::from_secs(1);
/// How long the two halves of a directory's rename may be apart before it counts as moved out of the tree.
const RENAME_WAIT: Duration = Duration::from_millis(200);
/// Directories waiting for the other half of their rename. The two halves come together, so one more means that the oldest
/// has left the tree.
const MAX_MOVED: usize = 64;
/// How long the host may be behind before events are dropped for it. The kernel queues them meanwhile.
const PATIENCE: Duration = TICK;
/// How long the last events may take once the watched directory is gone.
const LAST_FLUSH: Duration = Duration::from_secs(5);

const MASK: u32 = libc::IN_CREATE
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_DONT_FOLLOW
    | libc::IN_EXCL_UNLINK
    | libc::IN_ONLYDIR;

/// What all watches of one agent share.
#[derive(Debug, Default)]
pub(crate) struct WatchLimits {
    streams: AtomicUsize,
    watches: AtomicUsize,
    next_id: AtomicU64,
}

impl WatchLimits {
    pub(crate) fn streams(&self) -> usize {
        self.streams.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn watches(&self) -> usize {
        self.watches.load(Ordering::SeqCst)
    }
}

struct Stream<'a>(&'a WatchLimits);

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The events on their way to the host.
#[derive(Default)]
struct Queue {
    events: VecDeque<FsWatchEvent>,
    /// Not kept since the last `stream_backpressure` event.
    dropped: u64,
    seq: u64,
}

impl Queue {
    fn push(&mut self, e: FsWatchEvent) {
        let cap = match e.kind {
            FsWatchKind::Overflow => QUEUE_CAP + QUEUE_OVERFLOWS,
            // Always the last one.
            FsWatchKind::RootRemoved => usize::MAX,
            _ if self.dropped > 0 => 0,
            _ => QUEUE_CAP,
        };
        // A write is a modify and a close: one event while the first is still here.
        let again = |l: &FsWatchEvent| {
            e.kind == FsWatchKind::Modify && l.kind == e.kind && l.path == e.path && self.dropped == 0
        };
        if self.events.back().is_some_and(again) {
            return;
        }
        if self.events.len() < cap {
            self.events.push_back(e);
        } else {
            self.dropped += 1;
        }
    }

    /// The next event to send, numbered. `root`: where a `stream_backpressure` event says it is.
    fn pop(&mut self, root: &str) -> Option<FsWatchEvent> {
        if self.dropped > 0 && self.events.len() <= QUEUE_CAP / 2 {
            let dropped = std::mem::take(&mut self.dropped);
            let e = overflow(root.to_string(), OVERFLOW_BACKPRESSURE, Some(dropped));
            // The root's removal is the last thing said, whatever was missed before it.
            let last = matches!(self.events.back(), Some(l) if l.kind == FsWatchKind::RootRemoved);
            let at = self.events.len() - usize::from(last);
            self.events.insert(at, e);
        }
        let mut e = self.events.pop_front()?;
        self.seq += 1;
        e.seq = self.seq;
        Some(e)
    }

    /// Room for one more of the kernel's events and what may come with it (what a new directory holds already).
    fn has_room(&self) -> bool {
        self.dropped == 0 && self.events.len() < QUEUE_CAP / 2
    }
}

fn event(kind: FsWatchKind, path: String) -> FsWatchEvent {
    FsWatchEvent {
        seq: 0,
        kind,
        path,
        entry_type: None,
        cookie: None,
        reason: None,
        dropped: None,
        ts_ms: now_ms(),
    }
}

fn overflow(path: String, reason: &str, dropped: Option<u64>) -> FsWatchEvent {
    FsWatchEvent {
        reason: Some(reason.into()),
        dropped,
        ..event(FsWatchKind::Overflow, path)
    }
}

/// A directory renamed away, whose new name has not come (yet).
struct Moved {
    cookie: u32,
    rel: Vec<OsString>,
    /// The watches on it and below it: by then another directory may have its name.
    wds: Vec<i32>,
    since: Instant,
}

/// Bytes on their way to the host.
#[derive(Default)]
struct Out {
    buf: Vec<u8>,
    sent: usize,
}

enum Added {
    /// Watched (now, or already), by this watch.
    Dir(OwnedFd, i32),
    Full,
    /// Not there, or not a directory, any more.
    Gone,
}

struct Watcher<'a> {
    limits: &'a WatchLimits,
    ino: OwnedFd,
    /// The watched directory; every `rel` below is a path from it.
    root: OwnedFd,
    /// Its own path.
    at: Vec<OsString>,
    levels: usize,
    most: usize,
    dirs: HashMap<i32, Vec<OsString>>,
    /// During a [`Watcher::rescan`]: the watches of `dirs` it has not come by.
    unseen: HashSet<i32>,
    /// Oldest first.
    moved: Vec<Moved>,
    /// Read from the kernel and not taken yet.
    raw: Vec<u8>,
    /// The kernel dropped events: rescan once `raw` is taken.
    lost: bool,
    queue: Queue,
    root_gone: bool,
}

impl Drop for Watcher<'_> {
    fn drop(&mut self) {
        self.limits.watches.fetch_sub(self.dirs.len(), Ordering::SeqCst);
    }
}

impl<'a> Watcher<'a> {
    fn new(
        limits: &'a WatchLimits,
        ino: OwnedFd,
        root: OwnedFd,
        at: Vec<OsString>,
        levels: usize,
        most: usize,
    ) -> Self {
        Watcher {
            limits,
            ino,
            root,
            at,
            levels,
            most,
            dirs: HashMap::new(),
            unseen: HashSet::new(),
            moved: vec![],
            raw: vec![],
            lost: false,
            queue: Queue::default(),
            root_gone: false,
        }
    }

    fn path(&self, rel: &[OsString]) -> String {
        rel_str(&[&self.at[..], rel].concat())
    }

    fn release(&self, n: usize) {
        self.limits.watches.fetch_sub(n, Ordering::SeqCst);
    }

    /// Watch the directory `rel`.
    fn add(&mut self, rel: &[OsString]) -> Added {
        let Ok(dir) = walk(&self.root, rel, None) else {
            return Added::Gone;
        };
        // `/.`: the descriptor's own directory, with `IN_DONT_FOLLOW` in force.
        let Ok(path) = CString::new(format!("/proc/self/fd/{}/.", dir.as_raw_fd())) else {
            return Added::Gone;
        };
        let room = self.dirs.len() < self.most && reserve(&self.limits.watches, MAX_WATCHES_PER_GUEST);
        // SAFETY: a valid inotify descriptor and a NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.ino.as_raw_fd(), path.as_ptr(), MASK) };
        if wd < 0 {
            let e = io::Error::last_os_error();
            if room {
                self.release(1);
            }
            return match e.raw_os_error() {
                Some(libc::ENOSPC | libc::ENOMEM) => Added::Full,
                _ => Added::Gone,
            };
        }
        // One already watched has its place, even when there is no other left.
        let known = self.dirs.contains_key(&wd);
        if known && room {
            self.release(1);
        }
        if !known && !room {
            // SAFETY: a valid inotify descriptor, and the watch it just gave.
            unsafe { libc::inotify_rm_watch(self.ino.as_raw_fd(), wd) };
            return Added::Full;
        }
        if known {
            self.unseen.remove(&wd);
            // Back in the tree, if it had left.
            for m in &mut self.moved {
                m.wds.retain(|w| *w != wd);
            }
        }
        self.dirs.insert(wd, rel.to_vec());
        Added::Dir(dir, wd)
    }

    /// [`Self::find`]. `false`, with an overflow event at `blame` (or at the directory in question), when some could not
    /// be watched.
    fn scan(&mut self, rel: Vec<OsString>, announce: bool, blame: Option<&[OsString]>) -> bool {
        let Err(at) = self.find(rel, announce) else {
            return true;
        };
        let path = self.path(blame.unwrap_or(&at));
        self.queue.push(overflow(path, OVERFLOW_WATCHES, None));
        false
    }

    /// Watch `rel` and the directories below it, as deep as asked for. `announce`: what is in it already gets a
    /// `create` event (it may have come before the watch did; one that came right after gets two). Ends at the first
    /// directory that cannot be watched, or has too many entries: `Err` with it.
    fn find(&mut self, rel: Vec<OsString>, announce: bool) -> Result<(), Vec<OsString>> {
        let mut todo = vec![rel];
        while let Some(rel) = todo.pop() {
            let dir = match self.add(&rel) {
                Added::Dir(d, _) => d,
                Added::Gone => continue,
                Added::Full => return Err(rel),
            };
            let deeper = rel.len() + 1 < self.levels;
            if !announce && !deeper {
                continue;
            }
            let Ok((names, more)) = read_names(dir.as_fd(), MAX_DIR_ENTRIES) else {
                continue;
            };
            if more {
                return Err(rel);
            }
            for name in names {
                let Ok(st) = lstat_at(dir.as_fd(), &name) else {
                    continue;
                };
                let kind = kind_of(&st);
                let mut sub = rel.clone();
                sub.push(name);
                if announce {
                    let mut e = event(FsWatchKind::Create, self.path(&sub));
                    e.entry_type = Some(kind);
                    self.queue.push(e);
                }
                if deeper && kind == FsEntryKind::Dir {
                    todo.push(sub);
                }
            }
        }
        Ok(())
    }

    /// The watches on `rel` and everything below it.
    fn below(&self, rel: &[OsString]) -> Vec<i32> {
        let all = self.dirs.iter().filter(|(_, r)| r.starts_with(rel));
        all.map(|(wd, _)| *wd).collect()
    }

    fn unwatch(&mut self, wds: &[i32]) {
        for wd in wds {
            if self.dirs.remove(wd).is_some() {
                // SAFETY: a valid inotify descriptor. The `IN_IGNORED` that follows finds nothing in `dirs`.
                unsafe { libc::inotify_rm_watch(self.ino.as_raw_fd(), *wd) };
                self.release(1);
            }
        }
    }

    /// After the kernel dropped events: watch the tree as it is now. Every watch keeps its place until it is known that
    /// its directory has left the tree: given back too early, another stream might take it.
    fn rescan(&mut self, cfg: &AgentConfig) {
        self.moved.clear();
        self.unseen = self.dirs.keys().copied().collect();
        let mut found = self.find(vec![], false);
        // Directories it did not come by have left; or, if it ended early, were perhaps only not reached.
        let short = found.is_err();
        let mut left = vec![];
        for wd in std::mem::take(&mut self.unseen) {
            // The watched directory itself: `root_has_left` tells.
            let below = self.dirs.get(&wd).is_some_and(|rel| !rel.is_empty());
            if below && !(short && self.still_there(wd)) {
                left.push(wd);
            }
        }
        self.unwatch(&left);
        if short && !left.is_empty() {
            // Those that left had the places it lacked.
            found = self.find(vec![], false);
        }
        if found.is_err() {
            let e = overflow(self.path(&[]), OVERFLOW_WATCHES, None);
            self.queue.push(e);
        }
        if self.root_has_left(cfg) {
            self.root_removed();
        }
    }

    /// Whether the directory `wd` watches is still where it was.
    fn still_there(&mut self, wd: i32) -> bool {
        let Some(rel) = self.dirs.get(&wd).cloned() else {
            return false;
        };
        matches!(self.add(&rel), Added::Dir(_, now) if now == wd)
    }

    /// Whether the watched path no longer leads to the watched directory. Asked of the path, as inotify does not say it:
    /// a directory held open here makes no event of its own when it is removed, and none when one above it is renamed.
    /// (Nor would its link count tell on overlayfs, where a merged directory always has 1.)
    fn root_has_left(&self, cfg: &AgentConfig) -> bool {
        let id = |d: &OwnedFd| fstat(d.as_fd()).ok().map(|st| (st.st_dev, st.st_ino));
        match open_root(&cfg.sync_root).and_then(|r| walk(&r, &self.at, None)) {
            Ok(now) => id(&now) != id(&self.root),
            Err(e) => matches!(e.code, "file_not_found" | "not_a_directory" | "bad_path"),
        }
    }

    fn root_removed(&mut self) {
        if !self.root_gone {
            self.root_gone = true;
            let e = event(FsWatchKind::RootRemoved, self.path(&[]));
            self.queue.push(e);
        }
    }

    /// Take what the kernel has: the rest of the last read, or else one more. Only as much as the queue has room for,
    /// unless `all`.
    fn drain(&mut self, cfg: &AgentConfig, all: bool) -> io::Result<()> {
        const HEAD: usize = std::mem::size_of::<libc::inotify_event>();
        let mut raw = std::mem::take(&mut self.raw);
        if raw.is_empty() {
            raw = vec![0u8; 64 * 1024];
            // SAFETY: a valid descriptor and a buffer of the length given.
            let n = unsafe { libc::read(self.ino.as_raw_fd(), raw.as_mut_ptr().cast(), raw.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(()),
                    _ => Err(e),
                };
            }
            raw.truncate(n as usize);
        }
        let mut left = &raw[..];
        while left.len() >= HEAD && !self.root_gone {
            if !all && !self.queue.has_room() {
                self.raw = left.to_vec();
                return Ok(());
            }
            let word = |i: usize| u32::from_ne_bytes([left[i], left[i + 1], left[i + 2], left[i + 3]]);
            let (wd, mask, cookie, len) = (word(0) as i32, word(4), word(8), word(12) as usize);
            let end = (HEAD + len).min(left.len());
            let name = &left[HEAD..end];
            let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(name.len())];
            if mask & libc::IN_Q_OVERFLOW != 0 {
                let e = overflow(self.path(&[]), OVERFLOW_KERNEL, None);
                self.queue.push(e);
                self.lost = true;
            } else {
                self.take(wd, mask, cookie, name);
            }
            left = &left[end..];
        }
        if std::mem::take(&mut self.lost) && !self.root_gone {
            self.rescan(cfg);
        }
        Ok(())
    }

    fn take(&mut self, wd: i32, mask: u32, cookie: u32, name: &[u8]) {
        if mask & libc::IN_IGNORED != 0 {
            if let Some(rel) = self.dirs.remove(&wd) {
                self.release(1);
                if rel.is_empty() {
                    self.root_removed();
                }
            }
            return;
        }
        let Some(mut rel) = self.dirs.get(&wd).cloned() else {
            return;
        };
        if mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_UNMOUNT) != 0 {
            if rel.is_empty() {
                self.root_removed();
            }
            return;
        }
        if !name.is_empty() {
            rel.push(OsString::from_vec(name.to_vec()));
        } else if !rel.is_empty() {
            return; // About a directory below the root: its parent's watch says it too.
        }
        let is = |m: u32| mask & m != 0;
        let is_dir = is(libc::IN_ISDIR) || name.is_empty();
        let kind = if is(libc::IN_CREATE) {
            FsWatchKind::Create
        } else if is(libc::IN_MODIFY | libc::IN_CLOSE_WRITE) {
            FsWatchKind::Modify
        } else if is(libc::IN_DELETE) {
            FsWatchKind::Remove
        } else if is(libc::IN_MOVED_FROM | libc::IN_MOVED_TO) {
            FsWatchKind::Rename
        } else {
            FsWatchKind::Attrib
        };
        let mut e = event(kind, self.path(&rel));
        e.entry_type = if is_dir {
            Some(FsEntryKind::Dir)
        } else if is(libc::IN_DELETE | libc::IN_MOVED_FROM) {
            None
        } else if kind == FsWatchKind::Modify {
            Some(FsEntryKind::File)
        } else {
            self.kind_at(&rel)
        };
        e.cookie = (kind == FsWatchKind::Rename).then_some(cookie);
        self.queue.push(e);
        if !is_dir || self.levels < 2 {
            return;
        }
        if is(libc::IN_MOVED_FROM) {
            let wds = self.below(&rel);
            if wds.is_empty() {
                return;
            }
            if self.moved.len() >= MAX_MOVED {
                let oldest = self.moved.remove(0);
                self.unwatch(&oldest.wds);
            }
            self.moved.push(Moved {
                cookie,
                rel,
                wds,
                since: Instant::now(),
            });
        } else if is(libc::IN_MOVED_TO) {
            if let Some(i) = self.moved.iter().position(|m| m.cookie == cookie) {
                let Moved { rel: old, wds, .. } = self.moved.remove(i);
                for wd in wds {
                    if let Some(r) = self.dirs.get_mut(&wd).filter(|r| r.starts_with(&old)) {
                        *r = [&rel[..], &r[old.len()..]].concat();
                    }
                }
                self.drop_too_deep();
            }
            if rel.len() < self.levels {
                self.scan(rel, false, None);
            }
        } else if is(libc::IN_CREATE) && rel.len() < self.levels {
            self.scan(rel, true, None);
        }
    }

    /// A directory moved further down may now be below what was asked for.
    fn drop_too_deep(&mut self) {
        let deep = self.dirs.iter().filter(|(_, r)| r.len() >= self.levels);
        let deep: Vec<i32> = deep.map(|(wd, _)| *wd).collect();
        self.unwatch(&deep);
    }

    fn kind_at(&self, rel: &[OsString]) -> Option<FsEntryKind> {
        let (name, up) = rel.split_last()?;
        let dir = walk(&self.root, up, None).ok()?;
        lstat_at(dir.as_fd(), name).ok().map(|st| kind_of(&st))
    }

    /// Directories whose new name never came were moved out of the tree.
    fn expire_moved(&mut self) {
        while self
            .moved
            .first()
            .is_some_and(|m| m.since.elapsed() > RENAME_WAIT)
        {
            let gone = self.moved.remove(0);
            self.unwatch(&gone.wds);
        }
    }

    /// Send what is queued. Whether all of it is out: if not, the connection takes no more for now.
    fn flush(&mut self, conn: &mut UnixStream, out: &mut Out, root: &str) -> Result<bool, ProtoError> {
        loop {
            if out.sent == out.buf.len() {
                out.buf.clear();
                out.sent = 0;
                while out.buf.len() < BATCH {
                    let Some(e) = self.queue.pop(root) else { break };
                    out.buf.extend_from_slice(&Message::FsWatchEvent(e).encode()?);
                }
                if out.buf.is_empty() {
                    return Ok(true);
                }
            }
            match conn.write(&out.buf[out.sent..]) {
                Ok(n) => out.sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Stream until the host is gone, the root is, or the guest shuts down.
    fn run(&mut self, conn: &mut UnixStream, cfg: &AgentConfig) -> Result<(), ProtoError> {
        conn.set_nonblocking(true)?;
        let root = self.path(&[]);
        let mut out = Out::default();
        // Since when the host has not taken all there was.
        let mut behind: Option<Instant> = None;
        let mut last = None;
        let mut looked = Instant::now();
        loop {
            if cfg.is_shutting_down() {
                return Ok(());
            }
            let flushed = self.flush(conn, &mut out, &root)?;
            behind = (!flushed).then(|| behind.unwrap_or_else(Instant::now));
            if self.root_gone {
                let until = *last.get_or_insert_with(|| Instant::now() + LAST_FLUSH);
                if flushed || Instant::now() >= until {
                    return Ok(());
                }
            }
            let late = behind.is_some_and(|t| t.elapsed() >= PATIENCE);
            let take = !self.root_gone && (late || self.queue.has_room());
            let more = take && !self.raw.is_empty();
            let want_out = if flushed { 0 } else { libc::POLLOUT };
            let mut fds = [
                libc::pollfd {
                    fd: conn.as_raw_fd(),
                    events: libc::POLLIN | want_out,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.ino.as_raw_fd(),
                    events: if take { libc::POLLIN } else { 0 },
                    revents: 0,
                },
            ];
            let wait = if more { 0 } else { TICK.as_millis() as i32 };
            // SAFETY: two valid pollfds.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e.into());
                }
                continue;
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                // The host has nothing more to say on this connection: whatever comes ends it, as its hangup does.
                match conn.read(&mut [0u8; 1]) {
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                    _ => return Ok(()),
                }
            }
            if more || fds[1].revents != 0 {
                self.drain(cfg, late)?;
            }
            // While events wait to be read they come first, but not for ever.
            let quiet = take && !more && fds[1].revents == 0;
            let due = if quiet { TICK } else { ROOT_CHECK };
            if !self.root_gone && looked.elapsed() >= due {
                looked = Instant::now();
                if self.root_has_left(cfg) {
                    self.root_removed();
                }
            }
            self.expire_moved();
        }
    }
}

/// `FsWatchStart`. `Ok(Err(_))`: the stream started and its connection broke.
pub(crate) fn watch(r: &FsWatchStart, w: &Shared, cfg: &AgentConfig) -> Res<Result<(), ProtoError>> {
    let at = components(&cfg.sync_root, &r.path)?;
    let root = walk(&open_root(&cfg.sync_root)?, &at, None)?;
    let limits = &cfg.watches;
    if !reserve(&limits.streams, MAX_WATCH_STREAMS_PER_GUEST) {
        return err(
            "limit_exceeded",
            format!("{MAX_WATCH_STREAMS_PER_GUEST} watches are already open in this sandbox"),
        );
    }
    let _stream = Stream(limits);
    // SAFETY: no pointers; the descriptor returned is ours alone.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return err(
            "limit_exceeded",
            format!("the guest cannot open a watch: {}", io::Error::last_os_error()),
        );
    }
    // SAFETY: a fresh descriptor, owned from here on.
    let ino = unsafe { OwnedFd::from_raw_fd(fd) };
    let most = r.max_watches.unwrap_or(DEFAULT_WATCHES).clamp(1, MAX_WATCHES) as usize;
    let mut watcher = Watcher::new(limits, ino, root, at, depth(r.recursive, r.max_depth), most);
    let all = watcher.scan(vec![], false, Some(&[]));
    // It may have taken a while, and a shutdown does not wait for a stream that begins after it.
    if cfg.is_shutting_down() {
        return err("shutting_down", "the guest is shutting down");
    }
    if watcher.dirs.is_empty() {
        return match all {
            true => err("file_not_found", format!("{}: is gone", watcher.path(&[]))),
            false => err("limit_exceeded", "no watch is left in this sandbox"),
        };
    }
    let ready = Message::FsWatchReady(FsWatchReady {
        watch_id: limits.next_id.fetch_add(1, Ordering::SeqCst) + 1,
        root: watcher.path(&[]),
        watched_dirs: watcher.dirs.len() as u32,
        overflow: !all,
    });
    // Nothing else writes on this connection.
    let mut conn = w.lock().unwrap_or_else(|p| p.into_inner());
    if let Err(e) = write_msg(&mut *conn, &ready) {
        return Ok(Err(e));
    }
    Ok(watcher.run(&mut conn, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn watcher<'a>(limits: &'a WatchLimits, dir: &Path, most: usize) -> Watcher<'a> {
        // SAFETY: a fresh descriptor, owned by the watcher.
        let ino = unsafe { OwnedFd::from_raw_fd(libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)) };
        Watcher::new(limits, ino, open_root(dir).unwrap(), vec![], 8, most)
    }

    fn watched(w: &Watcher) -> Vec<String> {
        let mut dirs: Vec<String> = w.dirs.values().map(|r| rel_str(r)).collect();
        dirs.sort();
        dirs
    }

    fn overflows(w: &Watcher) -> usize {
        let all = w.queue.events.iter();
        all.filter(|e| e.kind == FsWatchKind::Overflow).count()
    }

    /// `n` changes of two files in turn: the kernel makes one event of two alike.
    fn changes(files: &[std::fs::File; 2], n: usize) {
        for i in 0..n {
            files[i % 2]
                .set_permissions(PermissionsExt::from_mode(0o600))
                .unwrap();
        }
    }

    /// Another stream takes every place that comes free, all the time: a rescan does not lose one it holds, and the
    /// watched directory, which is still there, is not reported as removed.
    #[test]
    fn a_rescan_keeps_its_places_while_others_want_them() {
        use std::sync::atomic::AtomicBool;
        let d = tempfile::tempdir().unwrap();
        for sub in ["a/b", "c"] {
            std::fs::create_dir_all(d.path().join(sub)).unwrap();
        }
        let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
        let mut w = watcher(&limits, d.path(), 100);
        assert!(w.scan(vec![], false, None));
        let (all, done) = (watched(&w), AtomicBool::new(false));
        assert_eq!(all, [".", "a", "a/b", "c"]);
        while reserve(&limits.watches, MAX_WATCHES_PER_GUEST) {}
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    reserve(&limits.watches, MAX_WATCHES_PER_GUEST);
                }
            });
            for _ in 0..2000 {
                w.rescan(&cfg);
                if w.root_gone || w.dirs.len() != all.len() {
                    break;
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        while reserve(&limits.watches, MAX_WATCHES_PER_GUEST) {}
        assert!(!w.root_gone, "the watched directory is still there");
        assert_eq!((watched(&w), overflows(&w)), (all, 0));
        assert_eq!(limits.watches(), MAX_WATCHES_PER_GUEST);
        // One more finds no room, which costs none of those there are.
        std::fs::create_dir(d.path().join("new")).unwrap();
        w.rescan(&cfg);
        assert_eq!((w.dirs.len(), overflows(&w), w.root_gone), (4, 1, false));
        // And it still notices when the watched directory has really gone.
        std::fs::remove_dir_all(d.path()).unwrap();
        w.rescan(&cfg);
        assert!(w.root_gone);
    }

    /// At the limit, a directory that has gone makes room for one that has come, whichever the rescan meets first.
    #[test]
    fn a_rescan_gives_the_places_of_the_gone_to_the_new() {
        for new in ["0", "z"] {
            let d = tempfile::tempdir().unwrap();
            for sub in ["a", "b", "c"] {
                std::fs::create_dir(d.path().join(sub)).unwrap();
            }
            let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
            let mut w = watcher(&limits, d.path(), 4);
            assert!(w.scan(vec![], false, None));
            std::fs::remove_dir(d.path().join("b")).unwrap();
            std::fs::create_dir(d.path().join(new)).unwrap();
            w.rescan(&cfg);
            let mut want = [".", "a", "c", new];
            want.sort();
            assert_eq!(
                (watched(&w), overflows(&w)),
                (want.iter().map(|s| s.to_string()).collect(), 0)
            );
            assert_eq!(limits.watches(), 4);
        }
    }

    /// Directories moved out of the tree: only watched ones wait for their new name, a bounded number of them, and in
    /// the end none is watched.
    #[test]
    fn few_directories_wait_for_their_new_name() {
        let (d, out) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
        let n = 3 * MAX_MOVED;
        for i in 0..n {
            std::fs::create_dir_all(d.path().join(format!("d{i}/deep"))).unwrap();
        }
        let mut w = watcher(&limits, d.path(), 1000);
        w.levels = 2;
        assert!(w.scan(vec![], false, None));
        assert_eq!(limits.watches(), n + 1);
        for i in 0..n {
            std::fs::rename(
                d.path().join(format!("d{i}/deep")),
                out.path().join(format!("deep{i}")),
            )
            .unwrap();
        }
        w.drain(&cfg, true).unwrap();
        assert!(w.moved.is_empty(), "they were not watched");
        for i in 0..n {
            std::fs::rename(d.path().join(format!("d{i}")), out.path().join(format!("d{i}"))).unwrap();
        }
        w.drain(&cfg, true).unwrap();
        assert_eq!(w.moved.len(), MAX_MOVED);
        assert_eq!(limits.watches(), MAX_MOVED + 1);
        std::thread::sleep(RENAME_WAIT + Duration::from_millis(20));
        w.expire_moved();
        assert_eq!((watched(&w), limits.watches()), (vec![".".to_string()], 1));
    }

    /// Out of the tree and back, or replaced by another of the same name, before the wait for the new name is over: what
    /// is there now stays watched.
    #[test]
    fn a_directory_that_came_back_stays_watched() {
        for how in ["back", "replaced"] {
            let (d, out) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
            let (here, away) = (d.path().join("a"), out.path().join("a"));
            std::fs::create_dir_all(here.join("b")).unwrap();
            let mut w = watcher(&limits, d.path(), 100);
            assert!(w.scan(vec![], false, None));
            std::fs::rename(&here, &away).unwrap();
            w.drain(&cfg, true).unwrap();
            assert_eq!(w.moved.len(), 1);
            match how {
                "back" => std::fs::rename(&away, &here).unwrap(),
                _ => std::fs::create_dir_all(here.join("b")).unwrap(),
            }
            w.drain(&cfg, true).unwrap();
            std::thread::sleep(RENAME_WAIT + Duration::from_millis(20));
            w.expire_moved();
            assert_eq!(watched(&w), [".", "a", "a/b"], "{how}");
            assert_eq!(limits.watches(), 3, "{how}");
            w.queue = Queue::default();
            std::fs::write(here.join("b/f"), "x").unwrap();
            w.drain(&cfg, true).unwrap();
            assert!(w.queue.events.iter().any(|e| e.path == "a/b/f"), "{how}");
        }
    }

    /// Far more changes at once than the queue holds, to a host that reads: each one is delivered.
    #[test]
    fn a_burst_is_not_the_hosts_fault() {
        const N: usize = 8000; // the kernel queues 16384
        let d = tempfile::tempdir().unwrap();
        let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
        let files = ["a", "b"].map(|n| std::fs::File::create(d.path().join(n)).unwrap());
        let mut w = watcher(&limits, d.path(), 100);
        assert!(w.scan(vec![], false, None));
        // All of it is there before the first is taken.
        changes(&files, N);
        let (mut host, mut conn) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        std::thread::scope(|s| {
            let run = s.spawn(|| w.run(&mut conn, &cfg).is_ok());
            for i in 0..N {
                match sbx_proto::read_msg(&mut host).unwrap() {
                    Message::FsWatchEvent(e) => {
                        assert_eq!((e.kind, e.seq), (FsWatchKind::Attrib, i as u64 + 1), "{e:?}");
                    }
                    m => panic!("{m:?}"),
                }
            }
            drop(host);
            assert!(run.join().unwrap());
        });
    }

    /// More changes than the kernel queues: said once, without a number, and a directory made meanwhile, whose own
    /// event is among the lost, is watched all the same.
    #[test]
    fn after_a_kernel_overflow_the_tree_is_watched_as_it_is() {
        let most = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events").unwrap();
        let most: usize = most.trim().parse().unwrap();
        let d = tempfile::tempdir().unwrap();
        let (cfg, limits) = (AgentConfig::simulated(d.path()), WatchLimits::default());
        let mut w = watcher(&limits, d.path(), 100);
        std::fs::create_dir(d.path().join("old")).unwrap();
        assert!(w.scan(vec![], false, None));
        std::fs::remove_dir(d.path().join("old")).unwrap();
        let files = ["a", "b"].map(|n| std::fs::File::create(d.path().join(n)).unwrap());
        changes(&files, most + 10);
        std::fs::create_dir_all(d.path().join("new/er")).unwrap();
        let mut told = vec![];
        while !told
            .iter()
            .any(|e: &FsWatchEvent| e.kind == FsWatchKind::Overflow)
        {
            w.drain(&cfg, true).unwrap();
            // As fast as they come: only the kernel's queue is at fault here.
            told.extend(std::mem::take(&mut w.queue.events));
            w.queue.dropped = 0;
        }
        let lost: Vec<_> = told.iter().filter(|e| e.kind == FsWatchKind::Overflow).collect();
        assert_eq!(lost.len(), 1);
        assert_eq!(
            (lost[0].reason.as_deref(), lost[0].dropped),
            (Some(OVERFLOW_KERNEL), None)
        );
        assert_eq!(watched(&w), [".", "new", "new/er"]);
        assert_eq!(limits.watches(), 3);
        std::fs::write(d.path().join("new/er/f"), "x").unwrap();
        w.drain(&cfg, true).unwrap();
        assert!(w.queue.events.iter().any(|e| e.path == "new/er/f"));
        drop(w);
        assert_eq!(limits.watches(), 0);
    }

    fn created(i: usize) -> FsWatchEvent {
        event(FsWatchKind::Create, format!("f{i}"))
    }

    /// Every event is either delivered or counted, in one overflow event where the gap is.
    #[test]
    fn a_full_queue_counts_what_it_does_not_keep() {
        let mut q = Queue::default();
        for i in 0..QUEUE_CAP + 100 {
            q.push(created(i));
        }
        let mut got = vec![];
        // Until half of it is out, what comes is still counted.
        for _ in 0..QUEUE_CAP / 2 - 1 {
            got.push(q.pop(".").unwrap());
        }
        q.push(created(1));
        assert_eq!(q.dropped, 101);
        while let Some(e) = q.pop(".") {
            got.push(e);
        }
        q.push(created(2));
        got.push(q.pop(".").unwrap());
        assert_eq!((q.events.len(), q.dropped), (0, 0));
        assert!(got.iter().enumerate().all(|(i, e)| e.seq == i as u64 + 1));
        assert_eq!(got.len(), QUEUE_CAP + 2);
        for (i, e) in got[..QUEUE_CAP].iter().enumerate() {
            assert_eq!(e.path, format!("f{i}"));
        }
        let gap = &got[QUEUE_CAP];
        assert_eq!(
            (gap.kind, gap.reason.as_deref(), gap.dropped),
            (FsWatchKind::Overflow, Some(OVERFLOW_BACKPRESSURE), Some(101))
        );
        assert_eq!(got[QUEUE_CAP + 1].path, "f2");
    }

    #[test]
    fn the_roots_removal_is_said_last_even_when_the_queue_is_full() {
        let mut q = Queue::default();
        for i in 0..QUEUE_CAP + 1 {
            q.push(created(i));
        }
        q.push(event(FsWatchKind::RootRemoved, ".".into()));
        let kinds: Vec<_> = std::iter::from_fn(|| q.pop(".")).map(|e| e.kind).collect();
        assert_eq!(kinds.len(), QUEUE_CAP + 2);
        assert_eq!(
            kinds[QUEUE_CAP..],
            [FsWatchKind::Overflow, FsWatchKind::RootRemoved]
        );
    }

    #[test]
    fn a_write_is_one_modify_while_it_waits() {
        let mut q = Queue::default();
        let modify = |p: &str| event(FsWatchKind::Modify, p.into());
        for p in ["a", "a", "b", "a"] {
            q.push(modify(p));
        }
        let paths: Vec<_> = std::iter::from_fn(|| q.pop(".")).map(|e| e.path).collect();
        assert_eq!(paths, ["a", "b", "a"]);
    }
}
