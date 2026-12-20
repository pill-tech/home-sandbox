//! OSS Phase 2: read a stopped sandbox's upper disk (`upper.ext4`, a file system the guest built and may have crafted)
//! without ever mounting it on the host (spec §3.1: no `mount`, no `losetup`, no kernel ext4 parser on guest bytes).
//! The image is opened `O_RDONLY | O_NOFOLLOW` and parsed by `ext4-view`, a memory-safe userspace reader that replays
//! the journal in memory only (the file is never written).
//!
//! Only regular files, directories and symlinks are ever taken out of it: symlinks as links (their target verbatim,
//! never followed), character and block devices (which covers OverlayFS whiteouts, `c 0,0`: `ext4-view` exposes no
//! `rdev`, so every device is skipped), sockets and FIFOs are skipped. Every traversal is bounded by a byte cap (the
//! sum of regular file sizes) and an entry cap ([`MAX_ENTRIES`]), so an inode or sparse-file bomb costs a bounded
//! amount of work, and is iterative (no recursion depth for a deep tree to exhaust). It is bounded in depth too
//! ([`MAX_DEPTH`]) and, optionally, in wall-clock time ([`Limits::deadline`]): `ext4-view` resolves every path it is
//! handed from the root, one directory lookup per component, so a crafted tree of deep chains would otherwise cost
//! `entries x depth` lookups (P2-5).
//!
//! Two consumers: `export` streams a tree as a tar ([`write_tar`]), `rebase` copies one into a staging directory
//! ([`copy_tree`]) that `mkfs.ext4 -d` turns into a new upper.

use ext4_view::{Ext4, Ext4Error, Ext4Read, Metadata};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The overlay upper directory of the guest's `/workspace` inside `upper.ext4` (the guest mounts the disk at
/// `/mnt/rw` and uses `/mnt/rw/upper` as the OverlayFS upper).
pub const WORKSPACE: &str = "/upper/workspace";

/// The most entries (of any type, skipped ones included) one traversal visits.
pub const MAX_ENTRIES: u64 = 500_000;

/// The deepest entry a traversal visits, in components below its start (a start's own children are at depth 1); the
/// most components a caller's relative path may have, too. Far deeper than any real workspace, and it keeps every
/// path `ext4-view` resolves (from the root, component by component) short.
pub const MAX_DEPTH: usize = 128;

/// What one traversal may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of regular file data (their sizes summed).
    pub max_bytes: u64,
    /// The most entries visited.
    pub max_entries: u64,
    /// When the traversal must be over ([`WalkError::TimedOut`] past it), if ever.
    pub deadline: Option<Instant>,
}

impl Limits {
    /// `max_bytes` of files, [`MAX_ENTRIES`] entries, and done by `deadline`.
    pub fn new(max_bytes: u64, deadline: Option<Instant>) -> Limits {
        Limits {
            max_bytes,
            max_entries: MAX_ENTRIES,
            deadline,
        }
    }

    fn check_deadline(&self) -> Result<(), WalkError> {
        match self.deadline {
            Some(d) if Instant::now() >= d => {
                Err(WalkError::TimedOut("the traversal ran out of time".into()))
            }
            _ => Ok(()),
        }
    }
}

/// Why a traversal stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum WalkError {
    /// Over [`Limits`] (`413` for an export).
    TooLarge(String),
    /// An entry deeper than [`MAX_DEPTH`] below the start.
    TooDeep(String),
    /// Past [`Limits::deadline`].
    TimedOut(String),
    /// The requested sub-path cannot be exported (missing, through a symlink, a special file).
    BadPath(String),
    /// The image could not be parsed (corrupt or unsupported).
    Fs(String),
    /// Writing the output failed (a client gone, a full staging disk).
    Io(String),
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkError::TooLarge(m)
            | WalkError::TooDeep(m)
            | WalkError::TimedOut(m)
            | WalkError::BadPath(m)
            | WalkError::Fs(m)
            | WalkError::Io(m) => f.write_str(m),
        }
    }
}

fn fs_err(what: &[u8], e: Ext4Error) -> WalkError {
    WalkError::Fs(format!("{}: {e}", String::from_utf8_lossy(what)))
}

fn io_err(what: &Path, e: std::io::Error) -> WalkError {
    WalkError::Io(format!("{}: {e}", what.display()))
}

/// What a traversal visited.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub dirs: u64,
    pub files: u64,
    pub symlinks: u64,
    /// Devices (whiteouts included), sockets, FIFOs and unnamed entries left out.
    pub skipped: u64,
    /// Regular file bytes.
    pub bytes: u64,
}

/// `pread(2)` over the image: no shared file offset, nothing written.
struct Pread(std::fs::File);

impl Ext4Read for Pread {
    fn read(
        &mut self,
        start: u64,
        dst: &mut [u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        use std::os::unix::fs::FileExt;
        self.0.read_exact_at(dst, start).map_err(|e| Box::new(e) as _)
    }
}

/// Open an upper image read-only, `O_NOFOLLOW` (a symlink is refused, never followed), and check through that same fd
/// that it is a regular file.
pub fn open_image(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(f)
}

/// Parse an opened image (superblock, group descriptors, journal replayed in memory). `Ext4` is `!Send`: build it on
/// the thread that walks it.
pub fn load(f: std::fs::File) -> Result<Ext4, WalkError> {
    Ext4::load(Box::new(Pread(f)))
        .map_err(|e| WalkError::Fs(format!("cannot read the upper file system: {e}")))
}

/// Where a traversal starts.
#[derive(Debug)]
pub enum Start {
    /// The tree is absent (no `/upper/workspace` yet, or the guest deleted it: a whiteout): an empty result.
    Empty,
    /// A directory: its contents, named relative to it (the directory itself is not an entry).
    Dir { abs: ext4_view::PathBuf, meta: Metadata },
    /// A single regular file, named by its own name.
    File {
        abs: ext4_view::PathBuf,
        name: PathBuf,
        meta: Metadata,
    },
}

/// Is `p` absent from the image (an error other than "not found" is returned)?
fn lookup(fs: &Ext4, p: &ext4_view::PathBuf) -> Result<Option<Metadata>, WalkError> {
    match fs.symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(Ext4Error::NotFound) => Ok(None),
        Err(e) => Err(fs_err(p.as_ref(), e)),
    }
}

/// Resolve `root` (absolute in the image, e.g. [`WORKSPACE`]) and then `sub` (validated relative components, see
/// [`rel_components`]) one component at a time with `lstat` semantics: no component may be a symlink (refused, never
/// followed). A missing or whited-out `root` is [`Start::Empty`]; a missing `sub` is [`WalkError::BadPath`].
pub fn resolve(fs: &Ext4, root: &str, sub: &[Vec<u8>]) -> Result<Start, WalkError> {
    let mut abs =
        ext4_view::PathBuf::try_from(root).map_err(|_| WalkError::BadPath(format!("bad root {root}")))?;
    let meta = match lookup(fs, &abs)? {
        None => return Ok(Start::Empty),
        Some(m) if m.file_type().is_char_dev() => return Ok(Start::Empty),
        Some(m) if m.is_dir() => m,
        Some(_) => {
            return Err(WalkError::BadPath(format!(
                "{root} is not a directory in the upper"
            )))
        }
    };
    let mut meta = meta;
    for (i, c) in sub.iter().enumerate() {
        abs.push(c);
        let shown = String::from_utf8_lossy(abs.as_ref()).into_owned();
        let m = match lookup(fs, &abs)? {
            Some(m) if !m.file_type().is_char_dev() => m,
            _ => return Err(WalkError::BadPath(format!("{shown} does not exist in the upper"))),
        };
        if m.is_symlink() {
            return Err(WalkError::BadPath(format!(
                "{shown} is a symlink (never followed)"
            )));
        }
        let last = i + 1 == sub.len();
        if m.file_type().is_regular_file() && last {
            return Ok(Start::File {
                abs,
                name: PathBuf::from(OsStr::from_bytes(c)),
                meta: m,
            });
        }
        if !m.is_dir() {
            return Err(WalkError::BadPath(format!(
                "{shown} is not a directory or a regular file"
            )));
        }
        meta = m;
    }
    Ok(Start::Dir { abs, meta })
}

/// The components of a caller's relative export path: no NUL, no `..`, not absolute, at most [`MAX_DEPTH`] of them;
/// `.` and empty components are dropped (`None` and `""` mean the whole tree).
pub fn rel_components(p: Option<&str>) -> Result<Vec<Vec<u8>>, String> {
    let p = p.unwrap_or("");
    if p.contains('\0') {
        return Err("path must not contain NUL".into());
    }
    if p.starts_with('/') {
        return Err("path must be relative to /workspace".into());
    }
    let mut v = vec![];
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err("'..' is not allowed in path".into()),
            c if c.len() > 255 => return Err("a path component is longer than 255 bytes".into()),
            c => v.push(c.as_bytes().to_vec()),
        }
        if v.len() > MAX_DEPTH {
            return Err(format!("path has more than {MAX_DEPTH} components"));
        }
    }
    Ok(v)
}

/// One entry a traversal hands to its visitor.
pub enum Node<'a> {
    Dir,
    /// A regular file of `len` bytes; read it with [`Ext4File`].
    File {
        len: u64,
    },
    /// A symlink and its target, verbatim.
    Symlink {
        target: &'a [u8],
    },
}

/// A visited entry: its path relative to the start, its path in the image and its inode metadata.
pub struct Visit<'a> {
    pub rel: &'a Path,
    pub abs: &'a ext4_view::PathBuf,
    pub meta: &'a Metadata,
    pub node: Node<'a>,
}

/// Walk `start` in pre-order (a directory before its contents, names sorted), handing every directory, regular file
/// and symlink to `visit`; everything else is skipped. Stops at the first error, or past `limits` (bytes, entries,
/// [`MAX_DEPTH`], the deadline: checked before every entry, so one slow visit is the most it can overrun).
pub fn walk(
    fs: &Ext4,
    start: &Start,
    limits: Limits,
    visit: &mut dyn FnMut(&Ext4, Visit<'_>) -> Result<(), WalkError>,
) -> Result<Tally, WalkError> {
    let mut t = Tally::default();
    let mut seen: u64 = 0;
    let add_bytes = |t: &mut Tally, n: u64| -> Result<(), WalkError> {
        t.bytes = t.bytes.saturating_add(n);
        if t.bytes > limits.max_bytes {
            return Err(WalkError::TooLarge(format!(
                "more than {} bytes of files",
                limits.max_bytes
            )));
        }
        Ok(())
    };
    // Pending entries with their depth, the next one last.
    type Pending = (ext4_view::PathBuf, PathBuf, Metadata, usize);
    let mut stack: Vec<Pending> = vec![];
    let push_children = |stack: &mut Vec<Pending>,
                         seen: &mut u64,
                         dir: &ext4_view::PathBuf,
                         rel: &Path,
                         depth: usize|
     -> Result<(), WalkError> {
        let mut kids = vec![];
        for ent in fs.read_dir(dir).map_err(|e| fs_err(dir.as_ref(), e))? {
            let ent = ent.map_err(|e| fs_err(dir.as_ref(), e))?;
            let name = ent.file_name();
            let b: &[u8] = name.as_ref();
            if b == b"." || b == b".." {
                continue;
            }
            limits.check_deadline()?;
            if depth > MAX_DEPTH {
                return Err(WalkError::TooDeep(format!(
                    "{} holds entries more than {MAX_DEPTH} levels deep",
                    rel.display()
                )));
            }
            *seen += 1;
            if *seen > limits.max_entries {
                return Err(WalkError::TooLarge(format!(
                    "more than {} entries",
                    limits.max_entries
                )));
            }
            if b.is_empty() || b.contains(&b'/') || b.contains(&0) {
                continue; // ext4-view refuses such names already; never join one into a host path
            }
            let meta = ent.metadata().map_err(|e| fs_err(b, e))?;
            kids.push((ent.path(), rel.join(OsStr::from_bytes(b)), meta, depth));
        }
        kids.sort_by(|a, b| b.1.cmp(&a.1));
        stack.extend(kids);
        Ok(())
    };
    limits.check_deadline()?;
    match start {
        Start::Empty => return Ok(t),
        Start::File { abs, name, meta } => {
            t.files = 1;
            add_bytes(&mut t, meta.len())?;
            visit(
                fs,
                Visit {
                    rel: name,
                    abs,
                    meta,
                    node: Node::File { len: meta.len() },
                },
            )?;
            return Ok(t);
        }
        Start::Dir { abs, .. } => push_children(&mut stack, &mut seen, abs, Path::new(""), 1)?,
    }
    while let Some((abs, rel, meta, depth)) = stack.pop() {
        limits.check_deadline()?;
        let ft = meta.file_type();
        if ft.is_dir() {
            t.dirs += 1;
            visit(
                fs,
                Visit {
                    rel: &rel,
                    abs: &abs,
                    meta: &meta,
                    node: Node::Dir,
                },
            )?;
            push_children(&mut stack, &mut seen, &abs, &rel, depth + 1)?;
        } else if ft.is_regular_file() {
            t.files += 1;
            add_bytes(&mut t, meta.len())?;
            visit(
                fs,
                Visit {
                    rel: &rel,
                    abs: &abs,
                    meta: &meta,
                    node: Node::File { len: meta.len() },
                },
            )?;
        } else if ft.is_symlink() {
            let target = fs.read_link(&abs).map_err(|e| fs_err(abs.as_ref(), e))?;
            let tb: &[u8] = target.as_ref();
            if tb.is_empty() || tb.contains(&0) {
                t.skipped += 1;
                continue;
            }
            t.symlinks += 1;
            visit(
                fs,
                Visit {
                    rel: &rel,
                    abs: &abs,
                    meta: &meta,
                    node: Node::Symlink { target: tb },
                },
            )?;
        } else {
            // Character devices (OverlayFS whiteouts are `c 0,0`), block devices, sockets, FIFOs.
            t.skipped += 1;
        }
    }
    Ok(t)
}

/// A regular file of the image as a [`Read`] of exactly `len` bytes: ending early is an error (a tar header already
/// promised `len`).
pub struct Ext4File {
    f: ext4_view::File,
    remaining: u64,
}

impl Ext4File {
    pub fn open(fs: &Ext4, abs: &ext4_view::PathBuf, len: u64) -> Result<Ext4File, WalkError> {
        let f = fs.open(abs).map_err(|e| fs_err(abs.as_ref(), e))?;
        Ok(Ext4File { f, remaining: len })
    }
}

impl Read for Ext4File {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let got = self
            .f
            .read_bytes(&mut buf[..n])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if got == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file shorter than its inode size",
            ));
        }
        self.remaining -= got as u64;
        Ok(got)
    }
}

fn mtime_secs(m: &Metadata) -> u64 {
    u64::try_from(m.modified().seconds()).unwrap_or(0)
}

fn header(m: &Metadata, kind: tar::EntryType, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(u32::from(m.mode()) & 0o7777);
    h.set_uid(u64::from(m.uid()));
    h.set_gid(u64::from(m.gid()));
    h.set_mtime(mtime_secs(m));
    h.set_size(size);
    h
}

/// Write `start` as an uncompressed tar into `w` (directories, regular files, symlinks as links; modes, owners and
/// mtimes kept) and finish the archive; returns `w` and what went in. An [`Start::Empty`] tree is a valid empty
/// archive.
pub fn write_tar<W: Write>(fs: &Ext4, start: &Start, limits: Limits, w: W) -> Result<(W, Tally), WalkError> {
    let mut b = tar::Builder::new(w);
    let io = |rel: &Path, e: std::io::Error| WalkError::Io(format!("{}: {e}", rel.display()));
    let t = walk(fs, start, limits, &mut |fs, v| {
        match v.node {
            Node::Dir => {
                let mut h = header(v.meta, tar::EntryType::Directory, 0);
                b.append_data(&mut h, v.rel, std::io::empty())
            }
            Node::File { len } => {
                let mut h = header(v.meta, tar::EntryType::Regular, len);
                let r = Ext4File::open(fs, v.abs, len)?;
                b.append_data(&mut h, v.rel, r)
            }
            Node::Symlink { target } => {
                let mut h = header(v.meta, tar::EntryType::Symlink, 0);
                b.append_link(&mut h, v.rel, OsStr::from_bytes(target))
            }
        }
        .map_err(|e| io(v.rel, e))
    })?;
    let w = b.into_inner().map_err(|e| WalkError::Io(format!("tar: {e}")))?;
    Ok((w, t))
}

fn system_time(secs: i64, nanos: u32) -> SystemTime {
    let base = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    base.and_then(|t| t.checked_add(Duration::from_nanos(u64::from(nanos.min(999_999_999)))))
        .unwrap_or(UNIX_EPOCH)
}

/// `utimensat(AT_SYMLINK_NOFOLLOW)`: a symlink's (or directory's) own mtime, atime left as it is.
fn set_mtime_nofollow(p: &Path, m: &Metadata) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    let ts = m.modified();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: ts.seconds() as libc::time_t,
            tv_nsec: ts.nanoseconds().min(999_999_999) as _,
        },
    ];
    // SAFETY: a NUL-terminated path and two timespecs, as utimensat requires.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Owner (only with `as_root`: an unprivileged daemon cannot give files away), permissions and mtime of a created
/// directory or symlink (permissions: directories only, a symlink has none of its own).
fn finish_attrs(p: &Path, m: &Metadata, as_root: bool, is_dir: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if as_root {
        std::os::unix::fs::lchown(p, Some(m.uid()), Some(m.gid()))?;
    }
    if is_dir {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(u32::from(m.mode()) & 0o7777))?;
    }
    set_mtime_nofollow(p, m)
}

/// Copy `start` (a [`Start::Dir`]; [`Start::Empty`] copies nothing and creates nothing) into the new directory `dst`,
/// which must not exist yet and whose parent the caller owns (root's `0700` staging dir): `dst` gets the start
/// directory's own attributes. Every name is created exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, `mkdir`,
/// `symlink`), so a name met twice (a crafted image) fails the copy and nothing is ever written through a symlink.
/// Regular files, directories and symlinks keep their permissions and mtimes, and their owners with `as_root`.
pub fn copy_tree(
    fs: &Ext4,
    start: &Start,
    dst: &Path,
    limits: Limits,
    as_root: bool,
) -> Result<Tally, WalkError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let root_meta = match start {
        Start::Empty => return Ok(Tally::default()),
        Start::File { .. } => return Err(WalkError::BadPath("a rebase copies a directory".into())),
        Start::Dir { meta, .. } => meta.clone(),
    };
    let mkdir = |p: &Path| {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(p)
            .map_err(|e| io_err(p, e))
    };
    mkdir(dst)?;
    // Directories get their final attributes last, deepest first: a read-only one must still take its contents.
    let mut dirs: Vec<(PathBuf, Metadata)> = vec![(dst.to_path_buf(), root_meta)];
    let t = walk(fs, start, limits, &mut |fs, v| {
        let p = dst.join(v.rel);
        match v.node {
            Node::Dir => {
                mkdir(&p)?;
                dirs.push((p, v.meta.clone()));
            }
            Node::File { len } => {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&p)
                    .map_err(|e| io_err(&p, e))?;
                let mut r = Ext4File::open(fs, v.abs, len)?;
                let n = std::io::copy(&mut r, &mut f).map_err(|e| io_err(&p, e))?;
                if n != len {
                    return Err(WalkError::Fs(format!(
                        "{}: read {n} of {len} bytes",
                        v.rel.display()
                    )));
                }
                if as_root {
                    std::os::unix::fs::fchown(&f, Some(v.meta.uid()), Some(v.meta.gid()))
                        .map_err(|e| io_err(&p, e))?;
                }
                f.set_permissions(std::fs::Permissions::from_mode(u32::from(v.meta.mode()) & 0o7777))
                    .map_err(|e| io_err(&p, e))?;
                let ts = v.meta.modified();
                f.set_times(
                    std::fs::FileTimes::new().set_modified(system_time(ts.seconds(), ts.nanoseconds())),
                )
                .map_err(|e| io_err(&p, e))?;
            }
            Node::Symlink { target } => {
                std::os::unix::fs::symlink(OsStr::from_bytes(target), &p).map_err(|e| io_err(&p, e))?;
                finish_attrs(&p, v.meta, as_root, false).map_err(|e| io_err(&p, e))?;
            }
        }
        Ok(())
    })?;
    for (p, m) in dirs.iter().rev() {
        finish_attrs(p, m, as_root, true).map_err(|e| io_err(p, e))?;
    }
    Ok(t)
}
