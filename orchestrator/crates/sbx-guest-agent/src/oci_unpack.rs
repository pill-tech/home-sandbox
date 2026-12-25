//! Unpacks untrusted OCI image layers into one directory (see [`crate::oci_build`]; it only ever runs inside a
//! throwaway builder VM, and still trusts nothing it reads).
//!
//! Confinement: no path from a layer is ever given to the kernel as a path. [`Tree`] holds the root directory's fd and
//! walks every path one component at a time with `openat(O_DIRECTORY | O_NOFOLLOW)`. A symlink met on the way (a
//! merged `/usr`: `sbin -> usr/sbin`) is read and resolved by hand inside the root: a leading `/` starts again at the
//! root, `..` above the root is refused (`symlink_escape`), and so are more than [`MAX_HOPS`] links (`symlink_loop`).
//! The last component is never followed.
//!
//! Tar: the headers are read raw, so what the format can make a reader allocate (GNU long names, PAX records) is bounded
//! here. Every entry counts against an entry cap and every decompressed byte against a byte cap. Sparse files and
//! unknown types are refused; device nodes and FIFOs are never made, only counted ([`Tally::skipped`]).
//!
//! Whiteouts (`.wh.<name>`, `.wh..wh..opq`) hide what earlier layers put there, never what their own layer did, in
//! whichever order the entries come: every path the current layer made is remembered by its resolved name.

use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Symlinks followed at most while resolving one path (the kernel's own limit).
pub const MAX_HOPS: usize = 40;
pub const MAX_DEPTH: usize = 64;
pub const MAX_PATH: usize = 4096;
/// Directories open at once while a path is walked (symlink targets may go deeper than [`MAX_DEPTH`]).
const MAX_OPEN: usize = 256;
/// The most read of one PAX header.
const MAX_PAX: u64 = 1 << 20;
const WH: &[u8] = b".wh.";
const WH_OPAQUE: &[u8] = b".wh..wh..opq";
const XATTR_CAPS: &str = "SCHILY.xattr.security.capability";

/// Why an image was refused: a short code, and words for a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

impl Refusal {
    pub fn new(code: &'static str, message: impl Into<String>) -> Refusal {
        Refusal {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

pub type Res<T> = Result<T, Refusal>;

fn hostile(m: impl Into<String>) -> Refusal {
    Refusal::new("hostile_layer", m)
}

pub(crate) fn io_err(what: &str, e: &io::Error) -> Refusal {
    Refusal::new("io_error", format!("{what}: {e}"))
}

/// A path as a message may carry it: printable and short.
pub(crate) fn show(p: &[u8]) -> String {
    let s: String = String::from_utf8_lossy(p)
        .chars()
        .take(120)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    format!("{s:?}")
}

fn cstr(name: &[u8]) -> Res<CString> {
    CString::new(name).map_err(|_| hostile("a NUL byte in a path"))
}

/// A path split into its names: leading `/` and `.` components dropped, `..`, NUL, too deep and too long refused.
/// Empty for the root itself.
pub fn components(path: &[u8]) -> Res<Vec<Vec<u8>>> {
    if path.len() > MAX_PATH {
        return Err(hostile(format!("a path longer than {MAX_PATH} bytes")));
    }
    if path.contains(&0) {
        return Err(hostile("a NUL byte in a path"));
    }
    let mut v = Vec::new();
    for c in path.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return Err(hostile(format!("'..' in the path {}", show(path)))),
            c if c.len() > 255 => return Err(hostile("a file name longer than 255 bytes")),
            c => v.push(c.to_vec()),
        }
    }
    if v.len() > MAX_DEPTH {
        return Err(hostile(format!("a path deeper than {MAX_DEPTH} directories")));
    }
    Ok(v)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

fn stat_at(dir: RawFd, name: &CStr) -> io::Result<Option<libc::stat>> {
    // SAFETY: a zeroed stat is a valid out-parameter; `name` is NUL-terminated.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstatat on our own directory fd.
    if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        return Ok(Some(st));
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::NotFound => Ok(None),
        _ => Err(e),
    }
}

fn kind_of(st: &libc::stat) -> Kind {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFREG => Kind::File,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    }
}

fn openat(dir: RawFd, name: &CStr, flags: libc::c_int, mode: libc::c_uint) -> io::Result<OwnedFd> {
    // SAFETY: openat with a NUL-terminated name; the fd it returns is ours alone.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: see above.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

fn readlink_at(dir: RawFd, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_PATH + 1];
    // SAFETY: readlinkat writes at most `buf.len()` bytes into it.
    let n = unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// The names in the directory `fd` (`.` and `..` left out).
fn list(fd: &OwnedFd) -> io::Result<Vec<CString>> {
    // Its own open description, so the listing always starts at the beginning.
    let own = openat(fd.as_raw_fd(), c".", DIR_FLAGS, 0)?;
    // SAFETY: fdopendir takes the fd over (`into_raw_fd`); closedir below closes it.
    let d = unsafe { libc::fdopendir(std::os::fd::IntoRawFd::into_raw_fd(own)) };
    if d.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut v = Vec::new();
    loop {
        // SAFETY: a valid DIR nobody else uses; the entry's name is copied before the next call.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated.
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if n != c"." && n != c".." {
            v.push(n.to_owned());
        }
    }
    // SAFETY: closing the DIR opened above.
    unsafe { libc::closedir(d) };
    Ok(v)
}

/// A directory inside the tree: its fd, and its real name from the root (no symlink in it), which identifies it.
pub struct Dir {
    fd: OwnedFd,
    name: Vec<u8>,
}

impl Dir {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Its real name from the root, no symlink in it; empty for the root itself.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The real name of `child` in it.
    fn child(&self, child: &[u8]) -> Vec<u8> {
        [self.name.as_slice(), b"/", child].concat()
    }
}

/// How an entry's owner and mode are set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

impl Meta {
    pub const fn root(mode: u32) -> Meta {
        Meta { uid: 0, gid: 0, mode }
    }
}

/// The tree being built.
pub struct Tree {
    root: OwnedFd,
    /// Whether owners can be set (tests run without privileges).
    chown: bool,
    /// Real names of everything the current layer made or named.
    made: HashSet<Vec<u8>>,
}

impl Tree {
    /// The tree at `root`, an existing directory only this process writes to.
    pub fn open(root: &std::path::Path) -> Res<Tree> {
        use std::os::unix::ffi::OsStrExt;
        let c = cstr(root.as_os_str().as_bytes())?;
        Ok(Tree {
            root: openat(libc::AT_FDCWD, &c, DIR_FLAGS, 0).map_err(|e| io_err("the image root", &e))?,
            // SAFETY: geteuid has no preconditions.
            chown: unsafe { libc::geteuid() } == 0,
            made: HashSet::new(),
        })
    }

    fn root_dir(&self) -> Res<Dir> {
        Ok(Dir {
            fd: self.root.try_clone().map_err(|e| io_err("the image root", &e))?,
            name: Vec::new(),
        })
    }

    /// Resolve the directory `path`, symlinks followed inside the tree. A missing one is made when `create` (`0755`,
    /// root), else `Ok(None)`.
    pub fn dir(&mut self, path: &[Vec<u8>], create: bool) -> Res<Option<Dir>> {
        let mut stack = vec![self.root_dir()?];
        let mut todo: VecDeque<Vec<u8>> = path.iter().cloned().collect();
        let mut hops = 0;
        while let Some(name) = todo.pop_front() {
            match name.as_slice() {
                b"" | b"." => continue,
                b".." => {
                    if stack.len() == 1 {
                        return Err(Refusal::new(
                            "symlink_escape",
                            "a symlink in the image leads out of its root",
                        ));
                    }
                    stack.pop();
                    continue;
                }
                _ => {}
            }
            if stack.len() >= MAX_OPEN {
                return Err(hostile("a path resolves to too many directories"));
            }
            let c = cstr(&name)?;
            let at = stack.last().expect("the root is never popped");
            let real = at.child(&name);
            let fd = match openat(at.fd(), &c, DIR_FLAGS, 0) {
                Ok(fd) => fd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(None);
                    }
                    // SAFETY: mkdirat with a NUL-terminated single name in our own directory.
                    if unsafe { libc::mkdirat(at.fd(), c.as_ptr(), 0o755) } != 0 {
                        return Err(io_err("mkdir", &io::Error::last_os_error()));
                    }
                    let fd = openat(at.fd(), &c, DIR_FLAGS, 0).map_err(|e| io_err("open", &e))?;
                    self.set_meta(fd.as_raw_fd(), Meta::root(0o755))?;
                    self.made.insert(real.clone());
                    fd
                }
                Err(e) => {
                    let st = stat_at(at.fd(), &c).map_err(|e| io_err("stat", &e))?;
                    if st.as_ref().map(kind_of) != Some(Kind::Symlink) {
                        return match st {
                            Some(_) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                                if create {
                                    Err(hostile(format!("{} is not a directory", show(&real))))
                                } else {
                                    Ok(None)
                                }
                            }
                            _ => Err(io_err("open", &e)),
                        };
                    }
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Err(Refusal::new(
                            "symlink_loop",
                            format!("more than {MAX_HOPS} symlinks at {}", show(&real)),
                        ));
                    }
                    let target = readlink_at(at.fd(), &c).map_err(|e| io_err("readlink", &e))?;
                    if target.len() > MAX_PATH {
                        return Err(hostile("a symlink target that is too long"));
                    }
                    if target.first() == Some(&b'/') {
                        stack.truncate(1);
                    }
                    for part in target.rsplit(|&b| b == b'/') {
                        todo.push_front(part.to_vec());
                    }
                    if todo.len() > MAX_PATH {
                        return Err(hostile("a path resolves to too many directories"));
                    }
                    continue;
                }
            };
            stack.push(Dir { fd, name: real });
        }
        Ok(stack.pop())
    }

    /// The directory `path`'s last component is in, and that component.
    fn parent<'a>(&mut self, path: &'a [Vec<u8>], create: bool) -> Res<Option<(Dir, &'a [u8])>> {
        let Some((last, dirs)) = path.split_last() else {
            return Err(hostile("the image root is not a directory"));
        };
        Ok(self.dir(dirs, create)?.map(|d| (d, last.as_slice())))
    }

    fn set_meta(&self, fd: RawFd, m: Meta) -> Res<()> {
        // The owner first: changing it clears setuid and setgid.
        // SAFETY: fchown and fchmod on our own fd.
        unsafe {
            if self.chown && libc::fchown(fd, m.uid, m.gid) != 0 {
                return Err(io_err("chown", &io::Error::last_os_error()));
            }
            if libc::fchmod(fd, (m.mode & 0o7777) as libc::mode_t) != 0 {
                return Err(io_err("chmod", &io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    /// Remove `name` in `at`, a whole tree if it is one; with `keep_made`, whatever the current layer made stays (and
    /// the directories holding it). Whether it is gone.
    fn remove(&mut self, at: &Dir, name: &CStr, keep_made: bool, depth: usize) -> Res<bool> {
        let fail = |e: io::Error| io_err("remove", &e);
        let real = at.child(name.to_bytes());
        let Some(st) = stat_at(at.fd(), name).map_err(fail)? else {
            return Ok(true);
        };
        let keep = keep_made && self.made.contains(&real);
        if kind_of(&st) != Kind::Dir {
            if keep {
                return Ok(false);
            }
            // SAFETY: unlinkat with a NUL-terminated single name in our own directory.
            if unsafe { libc::unlinkat(at.fd(), name.as_ptr(), 0) } != 0 {
                return Err(fail(io::Error::last_os_error()));
            }
            self.made.remove(&real);
            return Ok(true);
        }
        if depth > MAX_OPEN {
            return Err(hostile("a directory tree that is too deep"));
        }
        let dir = Dir {
            fd: openat(at.fd(), name, DIR_FLAGS, 0).map_err(fail)?,
            name: real,
        };
        let empty = self.clear(&dir, keep_made, depth + 1)?;
        if keep || !empty {
            return Ok(false);
        }
        // SAFETY: as above, for the now empty directory.
        if unsafe { libc::unlinkat(at.fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(fail(io::Error::last_os_error()));
        }
        self.made.remove(&dir.name);
        Ok(true)
    }

    /// [`Self::remove`] of everything in `dir`; whether it is empty now.
    fn clear(&mut self, dir: &Dir, keep_made: bool, depth: usize) -> Res<bool> {
        let mut empty = true;
        for n in list(&dir.fd).map_err(|e| io_err("list", &e))? {
            empty &= self.remove(dir, &n, keep_made, depth)?;
        }
        Ok(empty)
    }

    /// Make way for a new `name` in `at` that is not a directory.
    fn vacate(&mut self, at: &Dir, name: &[u8]) -> Res<CString> {
        let c = cstr(name)?;
        self.remove(at, &c, false, 0)?;
        self.made.insert(at.child(name));
        Ok(c)
    }

    /// A real directory at `path` with `meta`. One that is there keeps its content; anything else there goes, a
    /// symlink to a directory included.
    pub fn put_dir(&mut self, path: &[Vec<u8>], meta: Meta) -> Res<()> {
        if path.is_empty() {
            return self.set_meta(self.root.as_raw_fd(), meta);
        }
        let (at, name) = self.parent(path, true)?.expect("created");
        let c = cstr(name)?;
        let st = stat_at(at.fd(), &c).map_err(|e| io_err("stat", &e))?;
        if st.as_ref().map(kind_of) != Some(Kind::Dir) {
            self.vacate(&at, name)?;
            // SAFETY: mkdirat with a NUL-terminated single name in our own directory.
            if unsafe { libc::mkdirat(at.fd(), c.as_ptr(), 0o700) } != 0 {
                return Err(io_err("mkdir", &io::Error::last_os_error()));
            }
        }
        self.made.insert(at.child(name));
        let fd = openat(at.fd(), &c, DIR_FLAGS, 0).map_err(|e| io_err("open", &e))?;
        self.set_meta(fd.as_raw_fd(), meta)
    }

    /// A new regular file at `path` with everything `src` yields; how many bytes that was.
    pub fn put_file(
        &mut self,
        path: &[Vec<u8>],
        meta: Meta,
        caps: Option<&[u8]>,
        src: &mut dyn Read,
    ) -> Res<u64> {
        let (at, name) = self.parent(path, true)?.expect("created");
        let c = self.vacate(&at, name)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let fd = openat(at.fd(), &c, flags, 0o600).map_err(|e| io_err("create", &e))?;
        let mut f = File::from(fd);
        let n = io::copy(src, &mut f).map_err(|e| unwrap_refusal(e, "writing a file"))?;
        self.set_meta(f.as_raw_fd(), meta)?;
        if let Some(v) = caps.filter(|_| self.chown) {
            // After the chown, which clears it.
            // SAFETY: fsetxattr on our own fd with a valid name and buffer.
            let r = unsafe {
                libc::fsetxattr(
                    f.as_raw_fd(),
                    c"security.capability".as_ptr(),
                    v.as_ptr().cast(),
                    v.len(),
                    0,
                )
            };
            if r != 0 {
                return Err(io_err("file capabilities", &io::Error::last_os_error()));
            }
        }
        Ok(n)
    }

    /// A symlink at `path`. Its target is only text here: it is checked whenever a later path goes through it.
    pub fn put_symlink(&mut self, path: &[Vec<u8>], target: &[u8], meta: Meta) -> Res<()> {
        if target.is_empty() || target.len() > MAX_PATH {
            return Err(hostile("a symlink target that is empty or too long"));
        }
        let t = cstr(target)?;
        let (at, name) = self.parent(path, true)?.expect("created");
        let c = self.vacate(&at, name)?;
        // SAFETY: symlinkat and fchownat with NUL-terminated names in our own directory; the link is never followed.
        unsafe {
            if libc::symlinkat(t.as_ptr(), at.fd(), c.as_ptr()) != 0 {
                return Err(io_err("symlink", &io::Error::last_os_error()));
            }
            if self.chown
                && libc::fchownat(at.fd(), c.as_ptr(), meta.uid, meta.gid, libc::AT_SYMLINK_NOFOLLOW) != 0
            {
                return Err(io_err("chown", &io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    /// A hard link at `path` to the regular file `target`, both inside the tree.
    pub fn put_hardlink(&mut self, path: &[Vec<u8>], target: &[Vec<u8>]) -> Res<()> {
        let bad = |why: &str| {
            hostile(format!(
                "a hard link to {}, which {why}",
                show(&target.join(&b'/'))
            ))
        };
        if target.is_empty() {
            return Err(bad("is a directory"));
        }
        let (from, from_name) = self.parent(target, false)?.ok_or_else(|| bad("is not there"))?;
        let src = cstr(from_name)?;
        match stat_at(from.fd(), &src)
            .map_err(|e| io_err("stat", &e))?
            .as_ref()
            .map(kind_of)
        {
            Some(Kind::File) => {}
            None => return Err(bad("is not there")),
            Some(_) => return Err(bad("is not a regular file")),
        }
        let (at, name) = self.parent(path, true)?.expect("created");
        if at.child(name) == from.child(from_name) {
            self.made.insert(at.child(name));
            return Ok(());
        }
        let c = self.vacate(&at, name)?;
        // SAFETY: linkat with NUL-terminated single names in our own directories; flags 0 never follows a symlink.
        if unsafe { libc::linkat(from.fd(), src.as_ptr(), at.fd(), c.as_ptr(), 0) } != 0 {
            return Err(io_err("link", &io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Open the regular file `path` for reading, every symlink (the last one too) followed inside the tree.
    pub fn open_file(&mut self, path: &[Vec<u8>]) -> Res<Option<File>> {
        let mut path = path.to_vec();
        for _ in 0..=MAX_HOPS {
            let Some((at, name)) = self.parent(&path, false)? else {
                return Ok(None);
            };
            let c = cstr(name)?;
            match stat_at(at.fd(), &c)
                .map_err(|e| io_err("stat", &e))?
                .as_ref()
                .map(kind_of)
            {
                None => return Ok(None),
                Some(Kind::File) => {
                    let fd = openat(at.fd(), &c, libc::O_RDONLY | libc::O_NOFOLLOW, 0)
                        .map_err(|e| io_err("open", &e))?;
                    return Ok(Some(File::from(fd)));
                }
                Some(Kind::Symlink) => {
                    let target = readlink_at(at.fd(), &c).map_err(|e| io_err("readlink", &e))?;
                    // The link's directory by its real name, then the target's own names (`..` kept: `dir` checks it).
                    let mut next: Vec<Vec<u8>> = if target.first() == Some(&b'/') {
                        Vec::new()
                    } else {
                        at.name.split(|&b| b == b'/').map(<[u8]>::to_vec).collect()
                    };
                    next.extend(target.split(|&b| b == b'/').map(<[u8]>::to_vec));
                    next.retain(|c| !c.is_empty() && c != b".");
                    if next.last().map_or(true, |l| l == b"..") || next.len() > MAX_PATH {
                        return Ok(None);
                    }
                    path = next;
                }
                Some(_) => return Ok(None),
            }
        }
        Err(Refusal::new(
            "symlink_loop",
            format!("more than {MAX_HOPS} symlinks"),
        ))
    }

    /// What `path` is, its last component not followed.
    pub fn kind(&mut self, path: &[Vec<u8>]) -> Res<Option<Kind>> {
        if path.is_empty() {
            return Ok(Some(Kind::Dir));
        }
        let Some((at, name)) = self.parent(path, false)? else {
            return Ok(None);
        };
        Ok(stat_at(at.fd(), &cstr(name)?)
            .map_err(|e| io_err("stat", &e))?
            .as_ref()
            .map(kind_of))
    }

    /// Remove `path` if it is there and not a directory.
    pub fn remove_file(&mut self, path: &[Vec<u8>]) -> Res<()> {
        if !matches!(self.kind(path)?, None | Some(Kind::Dir)) {
            if let Some((at, name)) = self.parent(path, false)? {
                self.remove(&at, &cstr(name)?, false, 0)?;
            }
        }
        Ok(())
    }

    /// `.wh.<name>` in directory `dir`: `name` from an earlier layer goes.
    fn whiteout(&mut self, dir: &[Vec<u8>], name: &[u8]) -> Res<()> {
        if let Some(at) = self.dir(dir, false)? {
            self.remove(&at, &cstr(name)?, true, 0)?;
        }
        Ok(())
    }

    /// `.wh..wh..opq` in directory `dir`: everything earlier layers put in it goes.
    fn opaque(&mut self, dir: &[Vec<u8>]) -> Res<()> {
        if let Some(at) = self.dir(dir, false)? {
            self.clear(&at, true, 0)?;
        }
        Ok(())
    }
}

/// The caps of one image, shared by all its layers.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Decompressed bytes over all layers.
    pub max_bytes: u64,
    /// Tar entries over all layers.
    pub max_entries: u64,
}

/// What was unpacked so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub bytes: u64,
    pub entries: u64,
    /// Device nodes and FIFOs left out.
    pub skipped: u64,
}

fn too_large(max: u64) -> Refusal {
    Refusal::new(
        "layer_too_large",
        format!("the image unpacks to more than {max} bytes"),
    )
}

/// Carries a [`Refusal`] through an `io::Error`.
#[derive(Debug)]
struct Carried(Refusal);
impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Carried {}

fn unwrap_refusal(e: io::Error, what: &str) -> Refusal {
    match e.get_ref().and_then(|i| i.downcast_ref::<Carried>()) {
        Some(c) => c.0.clone(),
        None => io_err(what, &e),
    }
}

/// Counts what is read, and refuses to read past the image's byte cap.
struct Capped<'a, R> {
    src: R,
    bytes: &'a mut u64,
    max: u64,
}

impl<R: Read> Read for Capped<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.src.read(buf)?;
        *self.bytes = self.bytes.saturating_add(n as u64);
        if *self.bytes > self.max {
            return Err(io::Error::other(Carried(too_large(self.max))));
        }
        Ok(n)
    }
}

/// The bytes of a small header record (a long name, PAX records).
fn small(src: &mut impl Read, max: u64, what: &str) -> Res<Vec<u8>> {
    let mut b = Vec::new();
    src.take(max + 1)
        .read_to_end(&mut b)
        .map_err(|e| unwrap_refusal(e, "reading the layer"))?;
    if b.len() as u64 > max {
        return Err(hostile(format!("{what} longer than {max} bytes")));
    }
    Ok(b)
}

/// What the records before an entry said about it.
#[derive(Default)]
struct Pending {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    caps: Option<Vec<u8>>,
}

fn pax_number<T: std::str::FromStr>(v: &[u8]) -> Res<T> {
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| hostile("a PAX number that is not one"))
}

/// `<length> <key>=<value>\n` records. A value may hold any byte (file capabilities do), so they are cut by length.
fn parse_pax(mut b: &[u8], p: &mut Pending) -> Res<()> {
    let bad = || hostile("a malformed PAX header");
    while !b.is_empty() {
        let sp = b.iter().take(20).position(|&c| c == b' ').ok_or_else(bad)?;
        let len: usize = pax_number(&b[..sp])?;
        if len <= sp + 1 || len > b.len() || b[len - 1] != b'\n' {
            return Err(bad());
        }
        let rec = &b[sp + 1..len - 1];
        b = &b[len..];
        let eq = rec.iter().position(|&c| c == b'=').ok_or_else(bad)?;
        let (k, v) = (&rec[..eq], &rec[eq + 1..]);
        match k {
            b"path" => p.path = Some(v.to_vec()),
            b"linkpath" => p.link = Some(v.to_vec()),
            b"uid" => p.uid = Some(pax_number(v)?),
            b"gid" => p.gid = Some(pax_number(v)?),
            b"size" => p.size = Some(pax_number(v)?),
            k if k == XATTR_CAPS.as_bytes() => p.caps = Some(v.to_vec()),
            k if k.starts_with(b"GNU.sparse.") => return Err(hostile("a sparse file")),
            // Times, names and every other extended attribute mean nothing in a base.
            _ => {}
        }
    }
    Ok(())
}

/// A numeric header field; one left blank is 0, as other readers take it.
fn header_number(raw: &[u8], parsed: io::Result<u64>, what: &str) -> Res<u32> {
    if raw.iter().all(|b| matches!(b, 0 | b' ')) {
        return Ok(0);
    }
    parsed
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| hostile(format!("a file {what} that is not a 32-bit number")))
}

/// Unpack one decompressed layer into `tree`. `tally` runs on over the image's layers. Reads `src` to its end, so a
/// caller that hashes it has seen every byte.
pub fn unpack_layer(tree: &mut Tree, src: impl Read, limits: Limits, tally: &mut Tally) -> Res<()> {
    tree.made.clear();
    let mut bytes = tally.bytes;
    let r = unpack_entries(tree, src, limits, tally, &mut bytes);
    tally.bytes = bytes;
    r
}

fn unpack_entries(
    tree: &mut Tree,
    src: impl Read,
    limits: Limits,
    tally: &mut Tally,
    bytes: &mut u64,
) -> Res<()> {
    let broken = |e: io::Error| match unwrap_refusal(e, "reading the layer") {
        r if r.code == "io_error" => Refusal::new("bad_layer", r.message),
        r => r,
    };
    let mut ar = tar::Archive::new(Capped {
        src,
        bytes,
        max: limits.max_bytes,
    });
    let mut p = Pending::default();
    for ent in ar.entries().map_err(broken)?.raw(true) {
        let mut ent = ent.map_err(broken)?;
        tally.entries += 1;
        if tally.entries > limits.max_entries {
            return Err(Refusal::new(
                "too_many_entries",
                format!("the image has more than {} entries", limits.max_entries),
            ));
        }
        let h = ent.header().clone();
        let kind = h.entry_type();
        match kind {
            tar::EntryType::GNULongName | tar::EntryType::GNULongLink => {
                let mut b = small(&mut ent, MAX_PATH as u64 + 1, "a name")?;
                if b.last() == Some(&0) {
                    b.pop();
                }
                if kind == tar::EntryType::GNULongName {
                    p.path = Some(b);
                } else {
                    p.link = Some(b);
                }
                continue;
            }
            tar::EntryType::XHeader => {
                let b = small(&mut ent, MAX_PAX, "a PAX header")?;
                parse_pax(&b, &mut p)?;
                continue;
            }
            // Defaults for the whole archive: only ever comments in practice (`git archive`).
            tar::EntryType::XGlobalHeader => continue,
            _ => {}
        }
        let e = std::mem::take(&mut p);
        if e.size.is_some_and(|s| Some(s) != h.entry_size().ok()) {
            return Err(Refusal::new(
                "bad_layer",
                "a file whose size is only in its PAX header (8 GiB or more)",
            ));
        }
        let raw = e.path.unwrap_or_else(|| h.path_bytes().into_owned());
        let path = components(&raw)?;
        let old = h.as_old();
        let meta = Meta {
            uid: match e.uid {
                Some(n) => n,
                None => header_number(&old.uid, h.uid(), "owner")?,
            },
            gid: match e.gid {
                Some(n) => n,
                None => header_number(&old.gid, h.gid(), "group")?,
            },
            mode: header_number(&old.mode, h.mode().map(u64::from), "mode")?,
        };
        // -1 would leave the owner as it is.
        if meta.uid == u32::MAX || meta.gid == u32::MAX {
            return Err(hostile("an owner that is not a valid id"));
        }
        if let Some((last, dirs)) = path.split_last() {
            if dirs.iter().any(|c| c.starts_with(WH)) {
                return Err(hostile(format!("a path under a whiteout: {}", show(&raw))));
            }
            if last == WH_OPAQUE {
                tree.opaque(dirs)?;
                continue;
            }
            if let Some(name) = last.strip_prefix(WH) {
                if matches!(name, b"" | b"." | b"..") || name.starts_with(WH) {
                    return Err(hostile(format!("a malformed whiteout: {}", show(&raw))));
                }
                tree.whiteout(dirs, name)?;
                continue;
            }
        }
        let link = e.link.or_else(|| h.link_name_bytes().map(|l| l.into_owned()));
        match kind {
            tar::EntryType::Directory => tree.put_dir(&path, meta)?,
            // An old tar marks a directory only by its trailing slash.
            tar::EntryType::Regular if raw.last() == Some(&b'/') => tree.put_dir(&path, meta)?,
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let want = h
                    .entry_size()
                    .map_err(|_| hostile("a file size that is not a number"))?;
                let got = tree.put_file(&path, meta, e.caps.as_deref(), &mut ent)?;
                if got != want {
                    return Err(Refusal::new("bad_layer", "the layer ends inside a file"));
                }
            }
            tar::EntryType::Symlink => {
                let t = link.ok_or_else(|| hostile("a symlink without a target"))?;
                tree.put_symlink(&path, &t, meta)?;
            }
            tar::EntryType::Link => {
                let t = link.ok_or_else(|| hostile("a hard link without a target"))?;
                tree.put_hardlink(&path, &components(&t)?)?;
            }
            // Never made: `/dev` is the kernel's own in a guest, and common images still ship a `/dev/console`.
            tar::EntryType::Fifo | tar::EntryType::Char | tar::EntryType::Block => tally.skipped += 1,
            _ => return Err(hostile(format!("an unsupported kind of entry: {}", show(&raw)))),
        }
    }
    // The rest (padding) counts and is read too.
    io::copy(&mut ar.into_inner(), &mut io::sink()).map_err(broken)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use tar::EntryType as T;

    /// One raw tar entry, its name and link written byte for byte (a `tar::Builder` refuses hostile ones).
    pub(crate) fn entry(kind: T, name: &str, link: &str, mode: u32, body: &[u8]) -> Vec<u8> {
        let mut h = tar::Header::new_ustar();
        {
            let o = h.as_old_mut();
            o.name[..name.len()].copy_from_slice(name.as_bytes());
            o.linkname[..link.len()].copy_from_slice(link.as_bytes());
        }
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_size(body.len() as u64);
        h.set_cksum();
        let mut v = h.as_bytes().to_vec();
        v.extend_from_slice(body);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    pub(crate) fn file(name: &str, body: &str) -> Vec<u8> {
        entry(T::Regular, name, "", 0o644, body.as_bytes())
    }

    pub(crate) fn dir(name: &str) -> Vec<u8> {
        entry(T::Directory, name, "", 0o755, b"")
    }

    pub(crate) fn link(name: &str, to: &str) -> Vec<u8> {
        entry(T::Symlink, name, to, 0o777, b"")
    }

    pub(crate) fn layer(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut v = entries.concat();
        v.extend_from_slice(&[0u8; 1024]);
        v
    }

    const LIMITS: Limits = Limits {
        max_bytes: 1 << 20,
        max_entries: 1000,
    };

    /// Unpack `layers` in order into `<d>/rootfs`.
    fn unpack_with(d: &Path, layers: &[Vec<u8>], limits: Limits) -> Res<Tally> {
        let root = d.join("rootfs");
        let _ = std::fs::create_dir(&root);
        let mut t = Tree::open(&root)?;
        let mut tally = Tally::default();
        for l in layers {
            unpack_layer(&mut t, &l[..], limits, &mut tally)?;
        }
        Ok(tally)
    }

    fn unpack(d: &Path, layers: &[Vec<u8>]) -> Res<Tally> {
        unpack_with(d, layers, LIMITS)
    }

    fn code(layers: &[Vec<u8>]) -> &'static str {
        let d = tempfile::tempdir().unwrap();
        let r = unpack(d.path(), layers).expect_err("accepted").code;
        // Whatever it was, nothing landed beside the root.
        let beside: Vec<_> = std::fs::read_dir(d.path()).unwrap().flatten().collect();
        assert_eq!(beside.len(), 1, "{beside:?}");
        r
    }

    fn read(p: std::path::PathBuf) -> String {
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    #[test]
    fn traversal_is_refused_and_absolute_paths_land_inside() {
        for p in ["../escape", "a/../../etc/pwned", "/../x", "a/..", ".."] {
            assert_eq!(code(&[layer(&[file(p, "x")])]), "hostile_layer", "{p}");
            assert_eq!(code(&[layer(&[dir(p)])]), "hostile_layer", "{p}");
            assert_eq!(code(&[layer(&[link(p, "x")])]), "hostile_layer", "{p}");
        }
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[layer(&[dir("./"), file("/etc/foo", "in"), file("./b//c", "in")])],
        )
        .unwrap();
        assert_eq!(read(d.path().join("rootfs/etc/foo")), "in");
        assert_eq!(read(d.path().join("rootfs/b/c")), "in");
        assert!(!Path::new("/etc/foo").exists());
    }

    #[test]
    fn deep_long_and_nul_paths_are_refused() {
        // Deeper than a ustar name can say, so through a GNU long name.
        let deep = vec!["d"; MAX_DEPTH + 1].join("/");
        assert_eq!(
            code(&[layer(&[
                entry(T::GNULongName, "././@LongLink", "", 0, deep.as_bytes()),
                file("x", "x"),
            ])]),
            "hostile_layer"
        );
        let long = "a".repeat(MAX_PATH + 10);
        assert_eq!(
            code(&[layer(&[
                entry(T::GNULongName, "././@LongLink", "", 0, long.as_bytes()),
                file("x", "x"),
            ])]),
            "hostile_layer"
        );
        assert_eq!(components(b"a\0b").unwrap_err().code, "hostile_layer");
        assert_eq!(components(&[b'n'; 256]).unwrap_err().code, "hostile_layer");
        assert_eq!(components(b"/./a//b/").unwrap(), [b"a".to_vec(), b"b".to_vec()]);
    }

    /// A symlink from one layer never takes the next one's files out of the root.
    #[test]
    fn a_symlink_never_leads_out() {
        let outside = tempfile::tempdir().unwrap();
        let abs = outside.path().to_str().unwrap();
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[link("a", abs)]),
                layer(&[file("a/evil", "x"), dir("a/sub")]),
            ],
        )
        .unwrap();
        // Confined: the absolute target was taken inside the root.
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        assert_eq!(read(d.path().join("rootfs").join(&abs[1..]).join("evil")), "x");
        for target in ["../../../etc", "..", "x/../../..", "/../.."] {
            for second in [file("a/evil", "x"), file("a/b/.wh.c", ""), dir("a/d")] {
                let first = layer(&[dir("x"), link("a", target)]);
                assert_eq!(code(&[first, layer(&[second])]), "symlink_escape", "{target}");
            }
        }
        // The same within one layer, and for a hard link's target.
        assert_eq!(
            code(&[layer(&[link("a", "../.."), file("a/evil", "x")])]),
            "symlink_escape"
        );
        assert_eq!(
            code(&[layer(&[
                link("a", "../.."),
                entry(T::Link, "h", "a/etc/passwd", 0, b"")
            ])]),
            "symlink_escape"
        );
    }

    #[test]
    fn symlink_loops_are_refused() {
        assert_eq!(
            code(&[
                layer(&[link("a", "b"), link("b", "a")]),
                layer(&[file("a/x", "x")])
            ]),
            "symlink_loop"
        );
        assert_eq!(
            code(&[layer(&[link("a", "a/a")]), layer(&[file("a/x", "x")])]),
            "symlink_loop"
        );
    }

    #[test]
    fn a_final_symlink_is_replaced_never_written_through() {
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, "safe").unwrap();
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[link("f", victim.to_str().unwrap()), link("g", "/etc/passwd")]),
                layer(&[file("f", "new"), dir("g")]),
            ],
        )
        .unwrap();
        assert_eq!(read(victim), "safe");
        assert_eq!(read(d.path().join("rootfs/f")), "new");
        assert!(d.path().join("rootfs/g").symlink_metadata().unwrap().is_dir());
    }

    #[test]
    fn a_merged_usr_is_kept() {
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[
                    dir("usr"),
                    dir("usr/sbin"),
                    link("sbin", "usr/sbin"),
                    link("lib", "/usr/lib"),
                ]),
                layer(&[file("sbin/tool", "t"), file("lib/x86/libc.so", "c")]),
            ],
        )
        .unwrap();
        let r = d.path().join("rootfs");
        assert_eq!(std::fs::read_link(r.join("sbin")).unwrap(), Path::new("usr/sbin"));
        assert_eq!(std::fs::read_link(r.join("lib")).unwrap(), Path::new("/usr/lib"));
        assert_eq!(read(r.join("usr/sbin/tool")), "t");
        assert_eq!(read(r.join("usr/lib/x86/libc.so")), "c");
    }

    #[test]
    fn hard_links_stay_inside_and_name_regular_files() {
        let hl = |name: &str, to: &str| entry(T::Link, name, to, 0, b"");
        for bad in ["../../etc/passwd", "missing", "d", "s", "/", ""] {
            let l = layer(&[dir("d"), file("f", "x"), link("s", "f"), hl("h", bad)]);
            assert_eq!(code(&[l]), "hostile_layer", "{bad}");
        }
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[file("d/f", "x"), hl("h", "d/f"), hl("d/f", "d/f")]),
                layer(&[file("h", "y")]),
            ],
        )
        .unwrap();
        // Replacing one name leaves the other's content alone.
        assert_eq!(read(d.path().join("rootfs/d/f")), "x");
        assert_eq!(read(d.path().join("rootfs/h")), "y");
    }

    #[test]
    fn unknown_entries_are_refused_and_device_nodes_and_fifos_skipped() {
        for k in [T::GNUSparse, T::new(b'Z')] {
            assert_eq!(
                code(&[layer(&[entry(k, "dev/x", "", 0o600, b"")])]),
                "hostile_layer"
            );
        }
        let d = tempfile::tempdir().unwrap();
        let t = unpack(
            d.path(),
            &[layer(&[
                entry(T::Fifo, "p", "", 0o600, b""),
                dir("dev"),
                entry(T::Char, "dev/console", "", 0o600, b""),
                entry(T::Block, "dev/sda", "", 0o660, b""),
                entry(T::Char, "none/null", "", 0o666, b""),
                file("f", "x"),
            ])],
        )
        .unwrap();
        assert_eq!((t.skipped, t.entries), (4, 6));
        let root = d.path().join("rootfs");
        assert!(!root.join("p").exists() && !root.join("none").exists());
        assert_eq!(std::fs::read_dir(root.join("dev")).unwrap().count(), 0);
        assert_eq!(read(root.join("f")), "x");
    }

    #[test]
    fn whiteouts_hide_earlier_layers_only() {
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[
                    file("foo", "1"),
                    file("tree/a/b", "1"),
                    file("keep/old", "1"),
                    file("keep/sub/old", "1"),
                    link("l", "keep"),
                    file("same", "1"),
                    file("untouched", "1"),
                ]),
                layer(&[
                    file(".wh.foo", ""),
                    file(".wh.tree", ""),
                    file(".wh.l", ""),
                    file("nowhere/.wh.x", ""),
                    // The layer's own entries survive its opaque marker, before it and after it.
                    file("keep/early", "2"),
                    file("keep/sub/new", "2"),
                    file("keep/.wh..wh..opq", ""),
                    file("keep/late", "2"),
                    file("same", "2"),
                    file(".wh.same", ""),
                ]),
            ],
        )
        .unwrap();
        let r = d.path().join("rootfs");
        let mut names = Vec::new();
        let mut todo = vec![r.clone()];
        while let Some(p) = todo.pop() {
            for e in std::fs::read_dir(&p).unwrap().flatten() {
                names.push(e.path().strip_prefix(&r).unwrap().to_str().unwrap().to_string());
                if e.file_type().unwrap().is_dir() {
                    todo.push(e.path());
                }
            }
        }
        names.sort();
        assert_eq!(
            names,
            [
                "keep",
                "keep/early",
                "keep/late",
                "keep/sub",
                "keep/sub/new",
                "same",
                "untouched"
            ]
        );
        assert_eq!(read(r.join("same")), "2");
    }

    #[test]
    fn a_whiteout_through_a_symlink_stays_inside() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("victim"), "safe").unwrap();
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[
                layer(&[link("a", outside.path().to_str().unwrap())]),
                layer(&[file("a/.wh.victim", ""), file("a/.wh..wh..opq", "")]),
            ],
        )
        .unwrap();
        assert_eq!(read(outside.path().join("victim")), "safe");
        // Removing a symlink never removes what it names.
        unpack(d.path(), &[layer(&[file(".wh.a", "")])]).unwrap();
        assert_eq!(read(outside.path().join("victim")), "safe");
        assert!(d.path().join("rootfs/a").symlink_metadata().is_err());
    }

    #[test]
    fn malformed_whiteouts_are_refused() {
        for n in [
            ".wh.",
            ".wh..",
            ".wh...",
            ".wh..wh.plnk",
            "a/.wh..wh.x",
            ".wh.d/x",
        ] {
            assert_eq!(code(&[layer(&[file(n, "")])]), "hostile_layer", "{n}");
        }
    }

    #[test]
    fn the_caps_hold_over_all_layers() {
        let big = "x".repeat(600 << 10);
        assert_eq!(
            code(&[layer(&[file("a", &big)]), layer(&[file("b", &big)])]),
            "layer_too_large"
        );
        let d = tempfile::tempdir().unwrap();
        let few = Limits {
            max_entries: 3,
            ..LIMITS
        };
        let two = layer(&[file("a", ""), file("b", "")]);
        let e = unpack_with(d.path(), &[two.clone(), two], few).unwrap_err();
        assert_eq!(e.code, "too_many_entries");
        // Zeros behind the archive's end count as well.
        let mut padded = layer(&[file("a", "")]);
        padded.resize(2 << 20, 0);
        assert_eq!(code(&[padded]), "layer_too_large");
    }

    #[test]
    fn header_records_are_bounded_and_cut_layers_are_errors() {
        let pax = vec![b'x'; MAX_PAX as usize + 1];
        let d = tempfile::tempdir().unwrap();
        let wide = Limits {
            max_bytes: 1 << 30,
            ..LIMITS
        };
        let l = layer(&[entry(T::XHeader, "x", "", 0, &pax), file("a", "")]);
        assert_eq!(
            unpack_with(d.path(), &[l], wide).unwrap_err().code,
            "hostile_layer"
        );
        let whole = file("a", &"x".repeat(5000));
        assert!(unpack(d.path(), &[whole[..2000].to_vec()]).is_err());
        assert_eq!(code(&[vec![b'j'; 4096]]), "bad_layer");
    }

    #[test]
    fn pax_records_apply_to_the_next_entry_only() {
        let rec = |k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut n = body.len();
            while n != body.len() + n.to_string().len() {
                n = body.len() + n.to_string().len();
            }
            format!("{n}{body}")
        };
        let long = "n".repeat(200);
        let d = tempfile::tempdir().unwrap();
        let x = [rec("path", &format!("dir/{long}")), rec("mtime", "1.5")].concat();
        unpack(
            d.path(),
            &[layer(&[
                entry(T::XHeader, "x", "", 0, x.as_bytes()),
                file("short", "long one"),
                file("plain", "p"),
            ])],
        )
        .unwrap();
        assert_eq!(read(d.path().join("rootfs/dir").join(&long)), "long one");
        assert_eq!(read(d.path().join("rootfs/plain")), "p");
        for (k, v) in [
            ("path", "../../evil"),
            ("size", "99"),
            ("uid", "4294967295"),
            ("uid", "x"),
            ("GNU.sparse.major", "1"),
        ] {
            let x = rec(k, v);
            let c = code(&[layer(&[
                entry(T::XHeader, "x", "", 0, x.as_bytes()),
                file("f", "x"),
            ])]);
            assert!(matches!(c, "hostile_layer" | "bad_layer"), "{k}={v}: {c}");
        }
    }

    #[test]
    fn modes_are_kept_setuid_included() {
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[layer(&[
                entry(T::Regular, "su", "", 0o4755, b"x"),
                entry(T::Directory, "tmp", "", 0o1777, b""),
            ])],
        )
        .unwrap();
        let mode = |n: &str| {
            std::fs::metadata(d.path().join("rootfs").join(n))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!((mode("su"), mode("tmp")), (0o4755, 0o1777));
    }

    #[test]
    fn files_open_through_symlinks_inside_the_root_only() {
        let d = tempfile::tempdir().unwrap();
        unpack(
            d.path(),
            &[layer(&[
                file("usr/etc/passwd", "p"),
                dir("etc"),
                link("etc/passwd", "../usr/etc/passwd"),
                link("etc/abs", "/usr/etc/passwd"),
                link("etc/out", "../../../../etc/passwd"),
                link("etc/loop", "loop"),
                link("etc/gone", "nope"),
            ])],
        )
        .unwrap();
        let mut t = Tree::open(&d.path().join("rootfs")).unwrap();
        let mut open = |p: &str| {
            t.open_file(&components(p.as_bytes()).unwrap()).map(|f| {
                f.map(|mut f| {
                    let mut s = String::new();
                    f.read_to_string(&mut s).unwrap();
                    s
                })
            })
        };
        assert_eq!(open("/etc/passwd").unwrap().as_deref(), Some("p"));
        assert_eq!(open("/etc/abs").unwrap().as_deref(), Some("p"));
        assert_eq!(open("/etc/gone").unwrap(), None);
        assert_eq!(open("/etc").unwrap(), None);
        assert_eq!(open("/etc/out").unwrap_err().code, "symlink_escape");
        assert_eq!(open("/etc/loop").unwrap_err().code, "symlink_loop");
    }

    #[test]
    fn owners_are_set_when_root() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_path("f").unwrap();
        h.set_mode(0o600);
        h.set_uid(1234);
        h.set_gid(2345);
        h.set_size(0);
        h.set_cksum();
        unpack(d.path(), &[layer(&[h.as_bytes().to_vec()])]).unwrap();
        let m = std::fs::metadata(d.path().join("rootfs/f")).unwrap();
        assert_eq!((m.uid(), m.gid()), (1234, 2345));
    }
}
