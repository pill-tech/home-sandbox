//! Names and per-VM files: sandbox ids, base image names, RO EROFS lower, hard-capped sparse ext4 upper.

use crate::config::Config;
use crate::net::Runner;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const GIB: u64 = 1 << 30;

/// `sbx_` + 16 lowercase hex from the kernel CSPRNG. Never starts with `-`, no newline or NUL.
pub fn new_id() -> String {
    let mut b = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("/dev/urandom is readable");
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("sbx_{hex}")
}

pub fn valid_id(s: &str) -> bool {
    s.len() == 20
        && s.starts_with("sbx_")
        && s[4..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Base image names: `[a-z0-9][a-z0-9._-]{0,63}`, never `.`/`..`-like path tricks (no `/` is possible).
pub fn valid_image(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// Thread / project labels from the client: 1..=128 of `[A-Za-z0-9._:-]`.
pub fn valid_label(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// The EROFS file of base `image`: `<bases_dir>/<image>.erofs` when it is a regular file, or (OSS Phase 2) the
/// `.store/<sha256>.erofs` it is a safe alias of ([`resolve_alias`]). `None` for an invalid name, a missing file, or
/// any other symlink (absolute, traversal, chain, dangling: refused fail-closed and logged).
pub fn base_path(cfg: &Config, image: &str) -> Option<PathBuf> {
    if !valid_image(image) {
        return None;
    }
    let p = cfg.bases_dir.join(format!("{image}.erofs"));
    let m = std::fs::symlink_metadata(&p).ok()?;
    if m.is_file() {
        return Some(p);
    }
    if !m.file_type().is_symlink() {
        return None;
    }
    match resolve_alias(cfg, &p) {
        Ok((_, target)) => Some(target),
        Err(e) => {
            eprintln!("home-sandboxd: base {image}: refusing {}: {e}", p.display());
            None
        }
    }
}

pub fn vm_dir(cfg: &Config, id: &str) -> PathBuf {
    cfg.vms_dir.join(id)
}

pub fn run_dir(cfg: &Config, id: &str) -> PathBuf {
    cfg.run_dir.join(id)
}

/// The template of a legacy journal-less upper (see [`create_upper_with`]).
pub fn upper_template(cfg: &Config, gib: u32) -> PathBuf {
    cfg.bases_dir
        .join(".upper-templates")
        .join(format!("ext4-{gib}g.img"))
}

/// The pre-formatted template of a journaled (`-J size=16`) upper of `gib` GiB: what every new sandbox gets.
pub fn upper_template_journal(cfg: &Config, gib: u32) -> PathBuf {
    cfg.bases_dir
        .join(".upper-templates")
        .join(format!("ext4-journal-{gib}g.img"))
}

/// Create `/srv/sandbox/@vms/<id>/upper.ext4`: a sparse ext4 file system of exactly `gib` GiB (the guest's
/// hard write cap). Reflinks a pre-formatted template when one exists, else `truncate` + `mkfs.ext4`.
///
/// The VM dir is created root-owned 0700; the upper is created, chowned to the VM's own uid and set 0600
/// while root still owns the dir, and only then is the dir handed to the VM uid (M3: root never follows a
/// path inside a directory the VM uid controls).
pub fn create_upper(
    cfg: &Config,
    r: &dyn Runner,
    id: &str,
    gib: u32,
    uid: u32,
    gid: u32,
) -> Result<PathBuf, String> {
    create_upper_with(cfg, r, id, gib, uid, gid, true)
}

/// [`create_upper`], which passes `journal`: the upper gets a compact ext4 journal (`-O has_journal -J size=16`: at
/// most 16 MiB of the sparse file, full metadata journaling across power loss, `kill` and OOM), from the
/// `ext4-journal-<gib>g.img` template when one of exactly that size exists. Every sandbox has one, ephemeral ones too:
/// they are stopped and resumed for days. Without `journal`, the journal-less upper ephemeral sandboxes had up to
/// v1.0.1 (tests only).
pub fn create_upper_with(
    cfg: &Config,
    r: &dyn Runner,
    id: &str,
    gib: u32,
    uid: u32,
    gid: u32,
    journal: bool,
) -> Result<PathBuf, String> {
    let dir = vm_dir(cfg, id);
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let upper = dir.join("upper.ext4");
    let tpl = if journal {
        upper_template_journal(cfg, gib)
    } else {
        upper_template(cfg, gib)
    };
    let tpl_ok = std::fs::metadata(&tpl)
        .map(|m| m.is_file() && m.len() == u64::from(gib) * GIB)
        .unwrap_or(false);
    let (u, t) = (
        upper.to_string_lossy().into_owned(),
        tpl.to_string_lossy().into_owned(),
    );
    // GNU cp refuses --reflink with --sparse=always; a reflink copy keeps the template's holes anyway (M1).
    let made = tpl_ok
        && match r.run(&["cp", "--reflink=always", "--sparse=auto", &t, &u]) {
            Ok(_) => true,
            Err(e) => {
                eprintln!("home-sandboxd: {id}: upper template reflink failed, formatting instead: {e}");
                let _ = std::fs::remove_file(&upper);
                false
            }
        };
    if !made {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&upper)
            .map_err(|e| format!("{u}: {e}"))?;
        f.set_len(u64::from(gib) * GIB).map_err(|e| format!("{u}: {e}"))?;
        drop(f);
        if journal {
            r.run(&[
                "mkfs.ext4",
                "-q",
                "-F",
                "-m",
                "0",
                "-O",
                "has_journal",
                "-J",
                "size=16",
                "-L",
                "sbx-upper",
                &u,
            ])?;
        } else {
            r.run(&[
                "mkfs.ext4",
                "-q",
                "-F",
                "-m",
                "0",
                "-O",
                "^has_journal",
                "-L",
                "sbx-upper",
                &u,
            ])?;
        }
    }
    chown(&upper, uid, gid)?;
    std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    chown(&dir, uid, gid)?;
    Ok(upper)
}

/// Bytes a VM's upper already occupies on the pool (`st_blocks * 512`): `Some(0)` when it does not exist, `None` when
/// it could not be measured (any other `lstat` error: the caller must not guess; Phase 5e counts such a dormant upper
/// at its cap and never evicts it).
pub fn upper_allocated(cfg: &Config, id: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(vm_dir(cfg, id).join("upper.ext4")) {
        Ok(m) => Some(m.blocks() * 512),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(0),
        Err(_) => None,
    }
}

/// The parent of every per-VM run dir (`SBX_RUN_DIR`, `/run/home-sandboxd/vms`), made ready at startup before
/// reconcile: created if missing (a tmpfs `/run` after a reboot, before the tmpfiles.d drop-in or without it),
/// forced to `0711`, refused when it is not a real directory owned by the daemon's uid, and refused when any
/// ancestor is not traversable by others: each VMM runs as its own unprivileged uid and must reach
/// `<run_dir>/<id>/fc.sock`. (Phase 1's `/run/home-sandbox` is `0700`; `Config::validate` keeps us out of it.)
pub fn ensure_run_root(cfg: &Config) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let d = &cfg.run_dir;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(d)
        .map_err(|e| format!("{}: {e}", d.display()))?;
    let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
    if !m.file_type().is_dir() {
        return Err(format!(
            "{} is not a directory (a symlink?): refusing it as SBX_RUN_DIR",
            d.display()
        ));
    }
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if m.uid() != me {
        return Err(format!(
            "{} is owned by uid {}, not the daemon (uid {me}): refusing it as SBX_RUN_DIR",
            d.display(),
            m.uid()
        ));
    }
    // `d` itself is a real directory, but an ancestor may still be a symlink (into Phase 1's 0700
    // /run/home-sandbox, or onto / or /run): resolve it and re-check the real path before any chmod.
    let canon = std::fs::canonicalize(d).map_err(|e| format!("{}: {e}", d.display()))?;
    crate::config::validate_run_dir(&canon)?;
    if let Some(parent) = canon.parent() {
        check_traversable(parent)?;
    }
    std::fs::set_permissions(&canon, std::fs::Permissions::from_mode(0o711))
        .map_err(|e| format!("chmod 0711 {}: {e}", canon.display()))?;
    check_traversable(&canon)
}

/// Every component of `p` (itself and each ancestor up to `/`) must be searchable by others (`o+x`), or a
/// per-VM uid that is neither its owner nor in its group cannot reach anything below it (EACCES, os error 13).
pub fn check_traversable(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for a in p.ancestors() {
        let mode = std::fs::metadata(a)
            .map_err(|e| format!("{}: {e}", a.display()))?
            .mode();
        if mode & 0o001 == 0 {
            return Err(format!(
                "{} is mode {:04o}: per-VM Firecracker uids cannot traverse it to reach {} (needs o+x)",
                a.display(),
                mode & 0o7777,
                p.display()
            ));
        }
    }
    Ok(())
}

/// A per-VM run dir (sockets): created root-owned 0700, then handed to the VM uid.
pub fn create_run_dir(cfg: &Config, id: &str, uid: u32, gid: u32) -> Result<PathBuf, String> {
    let d = run_dir(cfg, id);
    std::fs::create_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    chown(&d, uid, gid)?;
    Ok(d)
}

pub fn chown(p: &Path, uid: u32, gid: u32) -> Result<(), String> {
    // Unprivileged runs (tests) cannot chown to another user; owning it already is what matters there.
    match std::os::unix::fs::chown(p, Some(uid), Some(gid)) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) && unsafe { libc::geteuid() } != 0 => Ok(()),
        Err(e) => Err(format!("chown {}: {e}", p.display())),
    }
}

/// Remove a VM's run dir (sockets, console log) and its disk dir (upper). Idempotent. Refuses ids that are
/// not well-formed, so nothing outside `<dir>/sbx_<hex>` is ever removed.
pub fn remove_vm_files(cfg: &Config, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(format!("refusing to remove files of malformed id {id:?}"));
    }
    for d in [run_dir(cfg, id), vm_dir(cfg, id)] {
        match std::fs::remove_dir_all(&d) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", d.display())),
        }
    }
    Ok(())
}

/// Phase 5d: where evicted disk dirs wait for their background unlink (same subvolume as `@vms`, so a rename).
pub fn trash_dir(cfg: &Config) -> PathBuf {
    cfg.vms_dir.join(".trash")
}

/// Phase 5d: move `@vms/<id>` into `@vms/.trash/<id>` with one `rename` (O(1), whatever the upper's size), so the
/// slow unlink of a multi-GiB upper can run off the request path. `@vms/.trash` is created root's `0700` and must be a
/// real directory (never a symlink). `Ok(None)` when `@vms/<id>` does not exist.
pub fn stage_vm_dir_for_removal(cfg: &Config, id: &str) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::DirBuilderExt;
    if !valid_id(id) {
        return Err(format!("refusing to stage files of malformed id {id:?}"));
    }
    let trash = trash_dir(cfg);
    match std::fs::DirBuilder::new().mode(0o700).create(&trash) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", trash.display())),
    }
    match std::fs::symlink_metadata(&trash) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(format!("{} is not a directory", trash.display())),
        Err(e) => return Err(format!("{}: {e}", trash.display())),
    }
    std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {e}", trash.display()))?;
    let dst = trash.join(id);
    match std::fs::rename(vm_dir(cfg, id), &dst) {
        Ok(()) => Ok(Some(dst)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("staging {} for removal: {e}", vm_dir(cfg, id).display())),
    }
}

/// `_IOW(0x94, 9, int)`: clone a whole file's extents (Btrfs reflink).
const FICLONE: libc::c_ulong = 0x4004_9409;

/// Make a private copy of `src` at `dst` (created `0600`, never overwritten): an instant `FICLONE` reflink on Btrfs,
/// else a sparse copy of only `src`'s data extents. Returns whether it reflinked.
pub fn clone_file(src: &Path, dst: &Path) -> Result<bool, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    let s = std::fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let d = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    // SAFETY: FICLONE takes the source fd as its argument.
    let rc = unsafe { libc::ioctl(d.as_raw_fd(), FICLONE as _, s.as_raw_fd()) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    let fallback = matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP)
            | Some(libc::EXDEV)
            | Some(libc::EINVAL)
            | Some(libc::ENOTTY)
            | Some(libc::EPERM)
    );
    if !fallback {
        drop(d);
        let _ = std::fs::remove_file(dst);
        return Err(format!("FICLONE {} -> {}: {err}", src.display(), dst.display()));
    }
    let res = (|| -> std::io::Result<()> {
        let len = s.metadata()?.len();
        d.set_len(len)?;
        let mut buf = vec![0u8; 4 << 20];
        for (start, end) in sbx_snapstore::sparse::data_extents(&s, len)? {
            let mut off = start;
            while off < end {
                let n = ((end - off) as usize).min(buf.len());
                s.read_exact_at(&mut buf[..n], off)?;
                // Zero blocks stay holes in the copy too.
                if buf[..n].iter().any(|&b| b != 0) {
                    d.write_all_at(&buf[..n], off)?;
                }
                off += n as u64;
            }
        }
        d.sync_all()
    })();
    if let Err(e) = res {
        drop(d);
        let _ = std::fs::remove_file(dst);
        return Err(format!("sparse copy {} -> {}: {e}", src.display(), dst.display()));
    }
    Ok(false)
}

/// `s_magic` of ext2/3/4.
const EXT4_MAGIC: u16 = 0xEF53;
/// `s_state` bits: cleanly unmounted; the kernel recorded an error.
const EXT4_VALID_FS: u16 = 0x0001;
const EXT4_ERROR_FS: u16 = 0x0002;
/// `s_feature_compat` bit.
const EXT4_COMPAT_HAS_JOURNAL: u32 = 0x0004;

/// What an upper's primary ext4 superblock says about its health ([`inspect_ext4_superblock`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ext4Superblock {
    Valid {
        /// `EXT4_VALID_FS`. Only a journal-less file system loses it while mounted; a journaled one that was cut keeps
        /// it and has its journal replayed by the next mount.
        clean: bool,
        /// `EXT4_ERROR_FS`.
        has_errors: bool,
        has_journal: bool,
        error_count: u32,
        /// The raw `s_state`.
        state: u16,
    },
    InvalidMagic {
        magic: u16,
    },
    /// The file ends inside the superblock.
    TooSmall {
        len: usize,
    },
}

/// Read the primary ext4 superblock (1 KiB at offset 1024) of the regular file `path`: one `pread`, nothing written, a
/// symlink never followed, a FIFO or device never waited on. Not for a mounted disk (a stopped sandbox's upper only).
pub fn inspect_ext4_superblock(path: &Path) -> Result<Ext4Superblock, String> {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(err)?;
    if !f.metadata().map_err(err)?.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut sb = [0u8; 1024];
    let mut len = 0;
    while len < sb.len() {
        match f.read_at(&mut sb[len..], (1024 + len) as u64) {
            Ok(0) => return Ok(Ext4Superblock::TooSmall { len }),
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(err(e)),
        }
    }
    let u16_at = |o: usize| u16::from_le_bytes([sb[o], sb[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([sb[o], sb[o + 1], sb[o + 2], sb[o + 3]]);
    let magic = u16_at(0x38);
    if magic != EXT4_MAGIC {
        return Ok(Ext4Superblock::InvalidMagic { magic });
    }
    let state = u16_at(0x3A);
    Ok(Ext4Superblock::Valid {
        clean: state & EXT4_VALID_FS != 0,
        has_errors: state & EXT4_ERROR_FS != 0,
        has_journal: u32_at(0x5C) & EXT4_COMPAT_HAS_JOURNAL != 0,
        error_count: u32_at(0x194),
        state,
    })
}

/// Why a stopped upper has to pass `e2fsck` before anything reads or boots it ([`upper_fsck_reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsckReason {
    /// Its row says so (`needs_fsck`: it was cut mid-write).
    Flagged,
    /// The guest's kernel recorded an ext4 error on it.
    ErrorFs,
    /// Never unmounted cleanly, and no journal to replay.
    UncleanNoJournal,
    /// No ext4 superblock where one must be.
    InvalidSuperblock,
    /// The superblock could not be read.
    ReadFailed,
}

impl FsckReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FsckReason::Flagged => "stopped uncleanly",
            FsckReason::ErrorFs => "ext4 errors recorded",
            FsckReason::UncleanNoJournal => "not clean and no journal",
            FsckReason::InvalidSuperblock => "no valid ext4 superblock",
            FsckReason::ReadFailed => "superblock unreadable",
        }
    }
}

/// Whether the stopped upper at `path` needs an `e2fsck` first, and why. `None` costs one 1 KiB read: a clean upper, or
/// a journaled one without recorded errors (the next mount replays its journal).
pub fn upper_fsck_reason(path: &Path, needs_fsck: bool) -> Option<FsckReason> {
    if needs_fsck {
        return Some(FsckReason::Flagged);
    }
    match inspect_ext4_superblock(path) {
        Ok(Ext4Superblock::Valid {
            clean,
            has_errors,
            has_journal,
            error_count,
            ..
        }) => {
            if has_errors || error_count > 0 {
                Some(FsckReason::ErrorFs)
            } else if !clean && !has_journal {
                Some(FsckReason::UncleanNoJournal)
            } else {
                None
            }
        }
        Ok(Ext4Superblock::InvalidMagic { .. } | Ext4Superblock::TooSmall { .. }) => {
            Some(FsckReason::InvalidSuperblock)
        }
        Err(e) => {
            eprintln!("home-sandboxd: reading an upper's superblock: {e}");
            Some(FsckReason::ReadFailed)
        }
    }
}

/// `e2fsck` runs on stopped uppers (before a resume, a rebase or an export), for `/v1/health`.
#[derive(Debug, Default)]
pub struct FsckCounters {
    pub runs_total: AtomicU64,
    /// Runs that fixed something (exit 1-3).
    pub repairs_total: AtomicU64,
    /// Runs that ended in an [`FsckError`] (uncorrected errors, a timeout, no usable run).
    pub failures_total: AtomicU64,
}

impl FsckCounters {
    pub fn record(&self, run: &Result<FsckRun, FsckError>) {
        self.runs_total.fetch_add(1, Ordering::SeqCst);
        match run {
            Ok(r) if r.code > 0 => self.repairs_total.fetch_add(1, Ordering::SeqCst),
            Ok(_) => 0,
            Err(_) => self.failures_total.fetch_add(1, Ordering::SeqCst),
        };
    }
}

/// Who `e2fsck` runs as (P1-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserPolicy {
    /// As the daemon itself, which is not root (unprivileged `cargo test`).
    Fixed,
    /// The live root daemon: a dedicated uid = gid (`SBX_VM_UID_BASE - 1`, disjoint from every VM uid), no
    /// supplementary groups, so no capabilities; the clone is chowned to it for the run and passed as fd 3.
    PerVm { fsck_uid: u32 },
}

impl UserPolicy {
    /// `PerVm` when the daemon runs as root, `Fixed` otherwise.
    pub fn for_daemon(fsck_uid: u32) -> UserPolicy {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            UserPolicy::PerVm { fsck_uid }
        } else {
            UserPolicy::Fixed
        }
    }
}

/// What one `e2fsck` run did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsckRun {
    pub code: i32,
    /// The uid it ran as.
    pub uid: u32,
    /// The tail of its stdout + stderr (at most 4 KiB).
    pub output: String,
}

/// Why an `e2fsck` did not pass. Only [`FsckError::Uncorrected`] says something about the file system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsckError {
    /// It ran to its end and left errors it could not correct (exit 4-7), or it exited 8 or higher on an image that has
    /// no ext4 superblock ([`no_ext4_superblock`]): `e2fsck` finds nothing to check there, however often it runs.
    Uncorrected(String),
    /// Killed at its deadline.
    TimedOut(String),
    /// The host's fault, or at least no verdict: it never started (open, chown, spawn), died of a signal (the OOM
    /// killer), or exited 8 or higher (operational, usage, cancelled or library error) with the superblock in place.
    Host(String),
}

impl std::fmt::Display for FsckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (FsckError::Uncorrected(m) | FsckError::TimedOut(m) | FsckError::Host(m)) = self;
        f.write_str(m)
    }
}

/// `img` was read and has no ext4 superblock: a wrong magic, or it ends inside it. An image that cannot be read is no
/// evidence (`false`).
fn no_ext4_superblock(img: &Path) -> bool {
    matches!(
        inspect_ext4_superblock(img),
        Ok(Ext4Superblock::InvalidMagic { .. } | Ext4Superblock::TooSmall { .. })
    )
}

fn tail(s: &str, n: usize) -> String {
    let t = s.trim();
    let start = t
        .char_indices()
        .rev()
        .nth(n.saturating_sub(1))
        .map_or(0, |(i, _)| i);
    t[start..].to_string()
}

/// `e2fsck -p -f` on a private upper clone (never on a mounted disk): the guest built that file system, so the
/// parser runs de-privileged and bounded (P1-2). The clone is opened here (`O_NOFOLLOW`) and handed to the child
/// as fd 3 (`/dev/fd/3`), so it never needs a path into `@tmp`; the child gets an empty environment, its own
/// process group and `PR_SET_NO_NEW_PRIVS`, and under [`UserPolicy::PerVm`] it runs as the fsck uid with no
/// groups (the clone is that uid's `0600` for the run, root's `0600` again right after). Once e2fsck exits, or
/// past `timeout`, the whole group is SIGKILLed before e2fsck is reaped (m-B); a timeout fails the check, and so does
/// a pipe still held open 5 s later (a process that left the group). Exit 0 (clean) and 1-3 (errors fixed) pass; everything else is an
/// [`FsckError`] that says whether the file system or the host is to blame. An empty `bin` skips the check.
pub fn fsck_clone(
    bin: &Path,
    img: &Path,
    policy: UserPolicy,
    timeout: std::time::Duration,
) -> Result<FsckRun, FsckError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if bin.as_os_str().is_empty() {
        return Ok(FsckRun {
            code: 0,
            uid: me,
            output: String::new(),
        });
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(img)
        .map_err(|e| FsckError::Host(format!("{}: {e}", img.display())))?;
    let fd = file.as_raw_fd();
    let fchown = |uid: u32| -> Result<(), FsckError> {
        // SAFETY: fchown/fchmod on an fd we own.
        if unsafe { libc::fchown(fd, uid, uid) } != 0 || unsafe { libc::fchmod(fd, 0o600) } != 0 {
            return Err(FsckError::Host(format!(
                "chown {uid} {}: {}",
                img.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    };
    let run_uid = match policy {
        UserPolicy::Fixed => me,
        UserPolicy::PerVm { fsck_uid } => {
            if fsck_uid == 0 {
                return Err(FsckError::Host("refusing to run e2fsck as root".into()));
            }
            fchown(fsck_uid)?;
            fsck_uid
        }
    };
    let mut cmd = std::process::Command::new(bin);
    cmd.args(["-p", "-f", "/dev/fd/3"])
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    let drop_to = match policy {
        UserPolicy::PerVm { fsck_uid } => Some(fsck_uid),
        UserPolicy::Fixed => None,
    };
    // SAFETY: only async-signal-safe calls (open/write/close of /proc/self/oom_score_adj, setgroups/setgid/setuid,
    // dup2/fcntl/prctl) between fork and exec. The OOM bias goes first, while still root: e2fsck parses a file system
    // the guest built, so it is raised to +500 like a VMM (backend::raise_child_oom_score_adj) and is OOM-killed
    // before any host process; after setuid the write would fail with EACCES. A failed raise fails the fsck.
    unsafe {
        cmd.pre_exec(move || {
            crate::backend::raise_child_oom_score_adj()?;
            if let Some(u) = drop_to {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(u) != 0
                    || libc::setuid(u) != 0
                    || libc::getuid() != u
                    || libc::geteuid() != u
                    || libc::getegid() != u
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // fd 3 is the clone, inheritable (dup2 clears FD_CLOEXEC; when it already is 3, clear it here).
            if fd == 3 {
                if libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(fd, 3) != 3 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let res = (|| {
        let mut child = cmd
            .spawn()
            .map_err(|e| FsckError::Host(format!("{}: {e}", bin.display())))?;
        let pid = child.id() as libc::pid_t;
        // m-B: each pipe is drained on its own thread, which sends what it kept when the pipe closes; the waits for
        // those are bounded below, so a process that escaped the group (setsid) and holds a pipe open cannot hang
        // the save slot.
        let drain = |r: Option<Box<dyn std::io::Read + Send>>| {
            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
            std::thread::spawn(move || {
                let mut keep = Vec::new();
                if let Some(mut r) = r {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = r.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        keep.extend_from_slice(&buf[..n]);
                        if keep.len() > 64 << 10 {
                            keep.drain(..keep.len() - (32 << 10));
                        }
                    }
                }
                let _ = tx.send(keep);
            });
            rx
        };
        let out = drain(
            child
                .stdout
                .take()
                .map(|r| Box::new(r) as Box<dyn std::io::Read + Send>),
        );
        let err = drain(
            child
                .stderr
                .take()
                .map(|r| Box::new(r) as Box<dyn std::io::Read + Send>),
        );
        // m-B: wait for e2fsck to exit WITHOUT reaping it (WNOWAIT). Until it is reaped its pid, and so its process
        // group id, cannot be reused, so the group kill below can only reach what e2fsck itself started.
        let t0 = std::time::Instant::now();
        let mut timed_out = false;
        let mut wait_err = None;
        loop {
            // SAFETY: waitid on our own child into a zeroed siginfo_t; WNOWAIT leaves it waitable.
            let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let r = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut si,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            };
            if r != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                wait_err = Some(e);
                break;
            }
            // With WNOHANG, si_pid stays 0 while the child is still running.
            // SAFETY: the kernel filled `si` for a WEXITED child (or left it zeroed).
            if unsafe { si.si_pid() } != 0 {
                break;
            }
            if t0.elapsed() >= timeout {
                timed_out = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // ALWAYS, on a normal exit as on a timeout: SIGKILL whatever is left in the group (e2fsck itself, or any
        // child it left behind running as the fsck uid) while `pid` is still unreaped, then reap it.
        // SAFETY: kill(2) on our own child's process group, whose id cannot have been reused (see above).
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        let status = child.wait();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut held = false;
        let mut collect = |rx: &std::sync::mpsc::Receiver<Vec<u8>>| match rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        {
            Ok(v) => v,
            Err(_) => {
                held = true;
                Vec::new()
            }
        };
        let (o, e) = (collect(&out), collect(&err));
        if let Some(e) = wait_err {
            return Err(FsckError::Host(format!("wait for e2fsck: {e}")));
        }
        if timed_out {
            return Err(FsckError::TimedOut(format!(
                "e2fsck -p -f on the upper took longer than {} s: killed",
                timeout.as_secs()
            )));
        }
        let status = status.map_err(|e| FsckError::Host(format!("wait for e2fsck: {e}")))?;
        if held {
            // Only a process outside the group (it called setsid) can still hold the pipes: e2fsck never forks.
            return Err(FsckError::Host(
                "e2fsck left a process outside its group holding its output open".into(),
            ));
        }
        let mut msg = String::from_utf8_lossy(&o).into_owned();
        msg.push_str(&String::from_utf8_lossy(&e));
        status.code().map(|c| (c, msg)).ok_or_else(|| {
            FsckError::Host(format!(
                "e2fsck was killed by signal {}",
                status.signal().unwrap_or(0)
            ))
        })
    })();
    // The clone is root's again before anything else reads it.
    let reclaimed = match policy {
        UserPolicy::PerVm { .. } => fchown(0),
        UserPolicy::Fixed => Ok(()),
    };
    let (code, msg) = res?;
    reclaimed?;
    if code >= 4 {
        let m = format!("e2fsck -p -f on the upper exited {code}: {}", tail(&msg, 400));
        // The exit code is a bit mask: with 8 or more in it e2fsck did not finish its job, whatever else it says. That is
        // also how it answers a destroyed superblock, so look once.
        return Err(if code < 8 || no_ext4_superblock(img) {
            FsckError::Uncorrected(m)
        } else {
            FsckError::Host(m)
        });
    }
    Ok(FsckRun {
        code,
        uid: run_uid,
        output: tail(&msg, 4096),
    })
}

/// SHA-256 (hex) of a file.
pub fn sha256_file(p: &Path) -> Result<String, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    sha256_reader(f).map_err(|e| format!("{}: {e}", p.display()))
}

/// SHA-256 (hex) of everything `r` yields.
pub fn sha256_reader(mut r: impl Read) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Installed EROFS bases: `(name, path, bytes)` of every regular `<name>.erofs` in the bases dir, by name. OSS
/// Phase 2: a safe `.store` alias ([`base_path`]'s rules) is listed under its name with the store file's path and
/// size; any other symlink is left out.
pub fn list_bases(cfg: &Config) -> Vec<(String, PathBuf, u64)> {
    let mut v: Vec<(String, PathBuf, u64)> = std::fs::read_dir(&cfg.bases_dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    let name = n.strip_suffix(".erofs")?.to_string();
                    if !valid_image(&name) {
                        return None;
                    }
                    let path = base_path(cfg, &name)?;
                    let m = std::fs::symlink_metadata(&path).ok()?;
                    m.is_file().then_some((name, path, m.len()))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Bytes of everything in the bases dir (EROFS images, the kernel, upper templates): tier 2 counts them.
/// OSS Phase 2: each inode once, so a base hard-linked into `.store/` (its pin) is not counted twice.
pub fn bases_bytes(cfg: &Config) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fn walk(p: &Path, depth: u32, seen: &mut std::collections::HashSet<(u64, u64)>) -> u64 {
        let Ok(rd) = std::fs::read_dir(p) else { return 0 };
        rd.flatten()
            .map(|e| match std::fs::symlink_metadata(e.path()) {
                Ok(m) if m.is_dir() && depth < 3 => walk(&e.path(), depth + 1, seen),
                Ok(m) if m.is_file() && seen.insert((m.dev(), m.ino())) => m.blocks() * 512,
                _ => 0,
            })
            .sum()
    }
    walk(&cfg.bases_dir, 0, &mut std::collections::HashSet::new())
}

/// The live `max_referenced` limit (bytes) of `<pool>/@oci-cache`'s level-0 qgroup, read like
/// `install-zot.sh --check` does: the kernel's sysfs view, then `btrfs qgroup show`. `None` when it cannot be read
/// (not Btrfs, quotas off, no btrfs-progs, not root) or there is no limit.
pub fn oci_cache_limit_bytes(pool: &Path) -> Option<u64> {
    let run = |args: &[&str]| -> Option<String> {
        let o = std::process::Command::new("btrfs")
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let cache = pool.join("@oci-cache");
    let (c, p) = (cache.to_str()?, pool.to_str()?);
    let sid = run(&["subvolume", "show", c])?.lines().find_map(|l| {
        l.trim()
            .strip_prefix("Subvolume ID:")
            .map(|v| v.trim().to_string())
    })?;
    let uuid = run(&["filesystem", "show", p]).and_then(|o| {
        o.lines()
            .find_map(|l| {
                l.contains("uuid:")
                    .then(|| l.split_whitespace().last().map(str::to_string))
            })
            .flatten()
    });
    let from_sysfs = uuid.and_then(|u| {
        std::fs::read_to_string(format!("/sys/fs/btrfs/{u}/qgroups/0_{sid}/max_referenced"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    let lim = from_sysfs.or_else(|| {
        run(&["qgroup", "show", "-re", "--raw", p])?
            .lines()
            .find_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.first() == Some(&format!("0/{sid}").as_str()))
                    .then(|| f.get(3).and_then(|v| v.parse::<u64>().ok()))
                    .flatten()
            })
    })?;
    // u64::MAX (sysfs "none" does not parse) and 0 mean no limit.
    (lim != 0 && lim != u64::MAX).then_some(lim)
}

/// #36 m6 / m1: once a VM has stopped, its dir and then its upper go back to root (`0700` / `0600`), so a later VM
/// that reuses the CID, and with it the uid, can never open the previous VM's disk. The dir is opened
/// `O_NOFOLLOW | O_DIRECTORY` and reclaimed first (the VM uid can no longer change anything inside it), then the
/// upper is reached only through that dir fd, never following a symlink.
pub fn reclaim_upper(cfg: &Config, id: &str) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if !valid_id(id) {
        return Err(format!("refusing malformed id {id:?}"));
    }
    let dir = vm_dir(cfg, id);
    let cdir = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(dir.as_os_str()))
        .map_err(|e| e.to_string())?;
    let last = |what: &str| format!("{what} {}: {}", dir.display(), std::io::Error::last_os_error());
    // SAFETY: open/openat/fchown/fchownat/fchmod on C strings and fds we own (wrapped in OwnedFd at once).
    unsafe {
        let dfd = libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if dfd < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOENT) => Ok(()),
                _ => Err(format!("open {}: {e}", dir.display())),
            };
        }
        let dfd = OwnedFd::from_raw_fd(dfd);
        let d = dfd.as_raw_fd();
        // Unprivileged runs (tests) cannot chown to root; owning it already is what matters there.
        let tolerable = |e: &std::io::Error| e.raw_os_error() == Some(libc::EPERM) && libc::geteuid() != 0;
        if libc::fchown(d, 0, 0) != 0 && !tolerable(&std::io::Error::last_os_error()) {
            return Err(last("chown"));
        }
        if libc::fchmod(d, 0o700) != 0 {
            return Err(last("chmod"));
        }
        let name = c"upper.ext4";
        if libc::fchownat(d, name.as_ptr(), 0, 0, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            if !tolerable(&e) {
                return Err(format!("chown {}/upper.ext4: {e}", dir.display()));
            }
        }
        let ufd = libc::openat(
            d,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        );
        if ufd < 0 {
            return Err(format!(
                "open {}/upper.ext4: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        let ufd = OwnedFd::from_raw_fd(ufd);
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(ufd.as_raw_fd(), &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(format!("{}/upper.ext4 is not a regular file", dir.display()));
        }
        if libc::fchmod(ufd.as_raw_fd(), 0o600) != 0 {
            return Err(format!(
                "chmod {}/upper.ext4: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// A fresh, root-owned `0700` VM dir for a restored upper (filled by the snapshot store, then handed over with
/// [`hand_over_upper`]).
pub fn create_vm_dir(cfg: &Config, id: &str) -> Result<PathBuf, String> {
    let dir = vm_dir(cfg, id);
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// The upper (`0600`) and then its dir go to the VM's uid, in that order (M3).
pub fn hand_over_upper(cfg: &Config, id: &str, uid: u32, gid: u32) -> Result<PathBuf, String> {
    let dir = vm_dir(cfg, id);
    let upper = dir.join("upper.ext4");
    chown(&upper, uid, gid)?;
    std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    chown(&dir, uid, gid)?;
    Ok(upper)
}

/// Most entries `isolate_scrub_extra` and `isolate_preserve` may each hold.
pub const ISOLATE_LIST_MAX: usize = 32;

/// Longest home-relative path either list may name, in bytes.
pub const ISOLATE_PATH_MAX: usize = 128;

/// A home-relative path an `isolated` create may name in `isolate_scrub_extra` / `isolate_preserve`: `1..=128` bytes
/// matching `^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`, with no `.` or `..` segment. The charset alone rules out absolute
/// paths, `\`, NUL, control bytes, whitespace and every shell metacharacter, so a path that passes is inert as data
/// (the isolation script still receives it as argv, never as code, and checks it again).
pub fn valid_isolate_rel_path(s: &str) -> bool {
    (1..=ISOLATE_PATH_MAX).contains(&s.len())
        && s.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        })
}

/// Both isolation lists of a create, checked together: at most [`ISOLATE_LIST_MAX`] entries each, every entry a
/// [`valid_isolate_rel_path`], and every `preserve` entry a strict descendant of some `extra` entry. A preserve path
/// outside every scrubbed dir would protect nothing (nothing removes it), so it is a caller error and refused rather
/// than ignored: the caller learns its allowlist is not what it meant. The error names list and index only (the
/// rejected value may hold control bytes).
pub fn validate_isolate_lists(extra: &[String], preserve: &[String]) -> Result<(), String> {
    for (name, list) in [("isolate_scrub_extra", extra), ("isolate_preserve", preserve)] {
        if list.len() > ISOLATE_LIST_MAX {
            return Err(format!(
                "{name} holds {} entries, at most {ISOLATE_LIST_MAX} are allowed",
                list.len()
            ));
        }
        if let Some(i) = list.iter().position(|p| !valid_isolate_rel_path(p)) {
            return Err(format!(
                "{name}[{i}] must be a home-relative path of 1..={ISOLATE_PATH_MAX} bytes matching \
                 [A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*, with no . or .. segment"
            ));
        }
    }
    if let Some(i) = preserve.iter().position(|p| {
        !extra
            .iter()
            .any(|x| p.len() > x.len() + 1 && p.starts_with(x.as_str()) && p.as_bytes()[x.len()] == b'/')
    }) {
        return Err(format!(
            "isolate_preserve[{i}] must lie strictly inside one of isolate_scrub_extra"
        ));
    }
    Ok(())
}

/// The filesystem a pool path lives on, from `statfs(2)`'s `f_type` (OSS Phase 2: Btrfs is no longer required).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FsType {
    Btrfs,
    Ext4,
    Xfs,
    Tmpfs,
    /// Anything else, a path that cannot be `statfs`ed, or a non-Linux build.
    Other,
}

/// `statfs` magic numbers (`linux/magic.h`). ext2/ext3/ext4 share `EXT4_SUPER_MAGIC`.
const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
const EXT4_SUPER_MAGIC: u64 = 0xef53;
const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
const TMPFS_MAGIC: u64 = 0x0102_1994;

impl FsType {
    /// Map a `statfs` `f_type`. Only its low 32 bits are meaningful: on 32-bit targets `f_type` is a signed `int`, so
    /// Btrfs' magic would otherwise sign-extend into a different 64-bit value.
    pub fn from_magic(magic: u64) -> FsType {
        match magic & 0xffff_ffff {
            BTRFS_SUPER_MAGIC => FsType::Btrfs,
            EXT4_SUPER_MAGIC => FsType::Ext4,
            XFS_SUPER_MAGIC => FsType::Xfs,
            TMPFS_MAGIC => FsType::Tmpfs,
            _ => FsType::Other,
        }
    }

    /// The `/v1/health` `fs_type` string.
    pub fn as_str(self) -> &'static str {
        match self {
            FsType::Btrfs => "btrfs",
            FsType::Ext4 => "ext4",
            FsType::Xfs => "xfs",
            FsType::Tmpfs => "tmpfs",
            FsType::Other => "unknown",
        }
    }

    /// Whether this filesystem can `FICLONE` at all. XFS only can when it was made with `reflink=1`, so this is a
    /// hint: the save path decides on [`pool_can_reflink`]'s real probe.
    pub fn supports_reflink(self) -> bool {
        matches!(self, FsType::Btrfs | FsType::Xfs)
    }
}

/// The filesystem `path` is on (`statfs`); [`FsType::Other`] when it cannot be read.
#[cfg(target_os = "linux")]
pub fn detect_fs_type(path: &Path) -> FsType {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return FsType::Other;
    };
    // SAFETY: statfs fills the zeroed struct; c is a valid NUL-terminated path.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return FsType::Other;
    }
    #[allow(clippy::unnecessary_cast)] // `f_type` is `i64`, `u32` or `i32` depending on the target.
    let magic = st.f_type as u64;
    FsType::from_magic(magic)
}

/// Non-Linux dev builds (unit tests on macOS): no `f_type` to read.
#[cfg(not(target_os = "linux"))]
pub fn detect_fs_type(_path: &Path) -> FsType {
    FsType::Other
}

/// The pool's filesystem as `/v1/health` reports it (`"btrfs"`, `"ext4"`, `"xfs"`, `"tmpfs"`, `"unknown"`).
pub fn pool_fs_type_str(cfg: &Config) -> &'static str {
    detect_fs_type(&cfg.pool_root).as_str()
}

/// Whether `a` and `b` are on the same device (`st_dev`). Every Btrfs subvolume has its own `st_dev`, so `false` alone
/// does not mean a reflink between them is impossible: see [`pool_can_reflink`].
pub fn check_same_fs(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(a)?.dev() == std::fs::metadata(b)?.dev())
}

/// Largest upper (allocated bytes) a `running` sandbox may be warm-saved from on a pool that cannot reflink without
/// `allow_slow_freeze`: the guest stays frozen for the whole sparse copy, which at disk speed is seconds per GiB.
pub const SLOW_FREEZE_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

const REFLINK_PROBE_PREFIX: &str = ".reflink-probe-";

type ReflinkCache = std::sync::Mutex<std::collections::HashMap<(PathBuf, PathBuf), bool>>;

/// `(vms_dir, spool_dir)` -> whether a `FICLONE` between them worked. Probed once per pool and process.
fn reflink_cache() -> &'static ReflinkCache {
    static CACHE: std::sync::OnceLock<ReflinkCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// M5: what a failed probe `FICLONE`'s errno says. `Some(false)` only for the errnos that mean this pair of dirs
/// can never reflink (no support in the file system, not one file system, not a file system with the ioctl);
/// anything else (`ENOSPC`, `EIO`, `EINTR`, ...) is a passing condition and no verdict (`None`): a full pool at the
/// first save must not pin a Btrfs pool to slow copies for the life of the process.
fn reflink_errno_verdict(errno: Option<i32>) -> Option<bool> {
    match errno {
        Some(libc::EOPNOTSUPP | libc::EINVAL | libc::EXDEV | libc::ENOTTY) => Some(false),
        _ => None,
    }
}

/// Tests: the errno the next probes from a `src_dir` "fail" their `FICLONE` with, instead of calling it.
#[cfg(test)]
pub(crate) static PROBE_ERRNO: std::sync::Mutex<Vec<(PathBuf, i32)>> = std::sync::Mutex::new(Vec::new());

/// Clone one block from a probe file in `src_dir` to one in `dst_dir`: `Some(true)` when `FICLONE` worked,
/// `Some(false)` when the kernel refused it for good (no reflink here, [`reflink_errno_verdict`]), `None` when the
/// probe files could not even be made or the clone failed for a passing reason (not a verdict on reflink: never
/// cached). One real block rather than an empty file, so the clone exercises the extent-sharing path a save takes
/// instead of a zero-length shortcut.
fn probe_reflink(src_dir: &Path, dst_dir: &Path) -> Option<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let tag = &new_id()[4..];
    let (src, dst) = (
        src_dir.join(format!("{REFLINK_PROBE_PREFIX}{tag}")),
        dst_dir.join(format!("{REFLINK_PROBE_PREFIX}{tag}")),
    );
    let open = |p: &Path| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
    };
    let res = (|| {
        let s = open(&src).ok()?;
        std::io::Write::write_all(&mut &s, &[0x5a; 4096]).ok()?;
        s.sync_all().ok()?;
        let d = open(&dst).ok()?;
        #[cfg(test)]
        if let Some(&(_, errno)) = PROBE_ERRNO
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(p, _)| p == src_dir)
        {
            return reflink_errno_verdict(Some(errno));
        }
        // SAFETY: FICLONE takes the source fd as its argument; both fds are open for the call.
        let rc = unsafe { libc::ioctl(d.as_raw_fd(), FICLONE as _, s.as_raw_fd()) };
        if rc == 0 {
            return Some(true);
        }
        let err = std::io::Error::last_os_error();
        let verdict = reflink_errno_verdict(err.raw_os_error());
        if verdict.is_none() {
            eprintln!(
                "home-sandboxd: reflink probe {} -> {}: {err}: not a verdict, probed again next time",
                src_dir.display(),
                dst_dir.display()
            );
        }
        verdict
    })();
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    res
}

/// Whether warm-save clones from `vms_dir` into `spool_dir` are instant reflinks (a real `FICLONE` probe, cached per
/// pool). Never decided from `st_dev`: `@vms` and `@tmp` are distinct Btrfs subvolumes with distinct `st_dev`s that
/// still reflink into each other. A probe that could not run (a missing dir) or failed for a passing reason (M5:
/// `ENOSPC`, `EIO`, `EINTR`, ...) answers `false` and is retried next time; only a definite answer is cached.
pub fn pool_can_reflink(cfg: &Config) -> bool {
    let key = (cfg.vms_dir.clone(), cfg.spool_dir.clone());
    if let Some(&v) = reflink_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
    {
        return v;
    }
    match probe_reflink(&cfg.vms_dir, &cfg.spool_dir) {
        Some(v) => {
            reflink_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, v);
            v
        }
        None => false,
    }
}

/// Tests: pin [`pool_can_reflink`]'s answer for `cfg`'s pool (each test env has its own dirs, so this never leaks).
#[cfg(test)]
pub(crate) fn force_pool_reflink(cfg: &Config, can: bool) {
    reflink_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((cfg.vms_dir.clone(), cfg.spool_dir.clone()), can);
}

/// `fallocate(2)` `len` bytes of real blocks at the start of `f` (tests: an upper that allocates without writing).
#[cfg(test)]
pub(crate) fn fallocate_for_test(f: &std::fs::File, len: u64) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: plain fallocate on an fd we own.
    if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, len as libc::off_t) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// ---- OSS Phase 2: sandbox names and labels ----

/// Names a sandbox's `name` may never take: they collide with a static route under `/v1/sandboxes/` (`GET
/// /v1/sandboxes/count`, `POST /v1/sandboxes/bulk-kill`), where a name is accepted in place of an id.
pub const RESERVED_SANDBOX_NAMES: &[&str] = &["count", "bulk-kill"];

/// A sandbox name: `^[a-z0-9][a-z0-9._-]{0,63}$`, never starting with `sbx_` (no name can look like an id), and not
/// one of [`RESERVED_SANDBOX_NAMES`].
pub fn valid_sandbox_name(s: &str) -> bool {
    valid_image(s) && !s.starts_with("sbx_") && !RESERVED_SANDBOX_NAMES.contains(&s)
}

/// At most this many labels per sandbox.
pub const MAX_LABELS: usize = 32;

/// Labels: at most [`MAX_LABELS`] keys of `^[A-Za-z0-9._/-]{1,64}$`, each value at most 256 bytes with no control
/// characters (`< 0x20`, `0x7f`). `Err` says which one is wrong.
pub fn valid_labels(l: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    if l.len() > MAX_LABELS {
        return Err(format!("at most {MAX_LABELS} labels ({} given)", l.len()));
    }
    for (k, v) in l {
        let key_ok = (1..=64).contains(&k.len())
            && k.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'));
        if !key_ok {
            return Err(format!("label key {k:?} must be 1..=64 of [A-Za-z0-9._/-]"));
        }
        if v.len() > 256 || v.bytes().any(|c| c < 0x20 || c == 0x7f) {
            return Err(format!(
                "label {k}: the value must be at most 256 bytes without control characters"
            ));
        }
    }
    Ok(())
}

/// Label keys that start like this are the daemon's own (`home-sandbox/role`: [`crate::base_build::is_builder`]).
pub const RESERVED_LABEL_PREFIX: &str = "home-sandbox/";

/// What a client may set besides [`valid_labels`]: `Err` names a key that is reserved.
pub fn unreserved_labels(l: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    match l.keys().find(|k| k.starts_with(RESERVED_LABEL_PREFIX)) {
        Some(k) => Err(format!(
            "label key {k:?} is reserved: keys starting with {RESERVED_LABEL_PREFIX} are set by home-sandboxd only"
        )),
        None => Ok(()),
    }
}

// ---- OSS Phase 2: the content-addressed `.store/<sha256>.erofs` base store ----

/// The store's directory name inside the bases dir.
pub const STORE_DIR: &str = ".store";

/// A SHA-256 as the store names it: exactly 64 lowercase hex digits.
pub fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `<bases_dir>/.store`.
pub fn store_dir(cfg: &Config) -> PathBuf {
    cfg.bases_dir.join(STORE_DIR)
}

/// `<bases_dir>/.store/<sha256>.erofs` when `sha256` is valid, `.store` a real directory and that entry a regular file
/// (`lstat` both: neither may be a symlink); else `None`.
pub fn store_base_path(cfg: &Config, sha256: &str) -> Option<PathBuf> {
    if !valid_sha256(sha256) {
        return None;
    }
    let dir = store_dir(cfg);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let p = dir.join(format!("{sha256}.erofs"));
    std::fs::symlink_metadata(&p)
        .is_ok_and(|m| m.is_file())
        .then_some(p)
}

/// The SHA-256 a base alias symlink's target names, when that target is exactly `.store/<sha256>.erofs` (relative,
/// one directory deep, no `.`/`..`/empty component, no leading `/`); else `None`.
pub fn alias_target_sha(target: &Path) -> Option<String> {
    let t = target.to_str()?;
    let sha = t.strip_prefix(".store/")?.strip_suffix(".erofs")?;
    (valid_sha256(sha) && t == format!("{STORE_DIR}/{sha}.erofs")).then(|| sha.to_string())
}

/// Resolve a base alias symlink `link` (`<bases_dir>/<name>.erofs`): its target must be exactly
/// `.store/<sha256>.erofs` ([`alias_target_sha`]) and that store entry a regular file ([`store_base_path`]), so an
/// absolute path, a traversal, a symlink chain or a dangling alias is refused. Returns `(sha256, store path)`.
pub fn resolve_alias(cfg: &Config, link: &Path) -> Result<(String, PathBuf), String> {
    let target = std::fs::read_link(link).map_err(|e| format!("readlink: {e}"))?;
    let sha = alias_target_sha(&target).ok_or_else(|| {
        format!(
            "symlink target {:?} is not .store/<64 lowercase hex>.erofs",
            target.display().to_string()
        )
    })?;
    let p = store_base_path(cfg, &sha)
        .ok_or_else(|| format!("{STORE_DIR}/{sha}.erofs is missing or not a regular file"))?;
    Ok((sha, p))
}

/// How [`pin_base`] made a store entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pinned {
    /// It was there already.
    Existing,
    /// A hard link of the source (same inode: zero extra bytes).
    Linked,
    /// A verified copy (another file system, or links refused).
    Copied,
}

/// Removes a temporary store copy unless it was renamed into place.
struct TmpOnDrop(Option<PathBuf>);
impl Drop for TmpOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(crate) fn fsync_dir(d: &Path) -> Result<(), String> {
    std::fs::File::open(d)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("fsync {}: {e}", d.display()))
}

/// `.store`, made (`0755`) when it is missing; an error unless it is a real directory.
pub fn ensure_store_dir(cfg: &Config) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = store_dir(cfg);
    match std::fs::DirBuilder::new().mode(0o755).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{} is not a directory", dir.display()));
    }
    Ok(dir)
}

/// Pin base file `src` (whose SHA-256 the caller computed as `sha256`) as `<bases_dir>/.store/<sha256>.erofs`, so
/// alias updates and removals can never strand a sandbox that needs exactly that base. The caller holds the
/// manager's `base_lock` (pins, alias updates and the store GC never race). `.store` is created `0755` and must be a
/// real directory. An existing entry is kept as it is; else `src` is hard-linked (O(1), no extra bytes); when that is
/// impossible (`EXDEV`, `EPERM`, `EMLINK`, unsupported) it is copied to `.store/.tmp-<sha256>-<rand>` while hashing,
/// refused unless the copy's SHA-256 is `sha256`, `fsync`ed and renamed into place. A linked entry is the very inode
/// `src` was: the caller checks that inode is still the one it hashed.
pub fn pin_base(cfg: &Config, src: &Path, sha256: &str) -> Result<(PathBuf, Pinned), String> {
    use std::os::unix::fs::OpenOptionsExt;
    if !valid_sha256(sha256) {
        return Err(format!("refusing to pin a base under {sha256:?}: not a SHA-256"));
    }
    let dir = ensure_store_dir(cfg)?;
    let dst = dir.join(format!("{sha256}.erofs"));
    let existing = |dst: &Path| match std::fs::symlink_metadata(dst) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(format!("{} is not a regular file", dst.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", dst.display())),
    };
    if existing(&dst)? {
        return Ok((dst, Pinned::Existing));
    }
    match std::fs::hard_link(src, &dst) {
        Ok(()) => {
            fsync_dir(&dir)?;
            return Ok((dst, Pinned::Linked));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && existing(&dst)? => {
            return Ok((dst, Pinned::Existing));
        }
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EXDEV) | Some(libc::EPERM) | Some(libc::EMLINK) | Some(libc::EOPNOTSUPP)
            ) => {}
        Err(e) => return Err(format!("link {} -> {}: {e}", src.display(), dst.display())),
    }
    let tmp = dir.join(format!(".tmp-{sha256}-{}", &new_id()[4..]));
    let mut guard = TmpOnDrop(Some(tmp.clone()));
    let mut from = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)
        .map_err(|e| format!("{}: {e}", src.display()))?;
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let got = {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = from
                .read(&mut buf)
                .map_err(|e| format!("{}: {e}", src.display()))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            to.write_all(&buf[..n])
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    if got != sha256 {
        return Err(format!(
            "{} changed while it was pinned (sha256 {got}, expected {sha256})",
            src.display()
        ));
    }
    to.sync_all()
        .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    drop(to);
    std::fs::rename(&tmp, &dst).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dst.display()))?;
    guard.0 = None;
    fsync_dir(&dir)?;
    Ok((dst, Pinned::Copied))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_stages_a_vm_dir_into_trash_with_one_rename() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            vms_dir: d.path().join("vms"),
            ..Config::default()
        };
        std::fs::create_dir_all(&cfg.vms_dir).unwrap();
        let id = "sbx_00000000000000b1";
        assert_eq!(
            stage_vm_dir_for_removal(&cfg, id).unwrap(),
            None,
            "nothing to stage"
        );
        std::fs::create_dir_all(vm_dir(&cfg, id)).unwrap();
        std::fs::write(vm_dir(&cfg, id).join("upper.ext4"), b"bytes").unwrap();
        let staged = stage_vm_dir_for_removal(&cfg, id).unwrap().unwrap();
        assert_eq!(staged, trash_dir(&cfg).join(id));
        assert!(!vm_dir(&cfg, id).exists());
        assert_eq!(std::fs::read(staged.join("upper.ext4")).unwrap(), b"bytes");
        let m = std::fs::symlink_metadata(trash_dir(&cfg)).unwrap();
        assert!(m.is_dir() && m.mode() & 0o777 == 0o700);
        assert!(stage_vm_dir_for_removal(&cfg, "../etc").is_err());
        // A symlinked trash is never used.
        let d2 = tempfile::tempdir().unwrap();
        let cfg2 = Config {
            vms_dir: d2.path().join("vms"),
            ..Config::default()
        };
        std::fs::create_dir_all(vm_dir(&cfg2, id)).unwrap();
        let elsewhere = d2.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        symlink(&elsewhere, trash_dir(&cfg2)).unwrap();
        let e = stage_vm_dir_for_removal(&cfg2, id).unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
        assert!(vm_dir(&cfg2, id).is_dir(), "left in place");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn ids_and_names() {
        let id = new_id();
        assert!(valid_id(&id), "{id}");
        assert_ne!(id, new_id());
        for bad in [
            "-sbx_0123456789abcdef",
            "sbx_0123456789abcdeF",
            "sbx_0123",
            "sbx_0123456789abcde\n",
            "../x",
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        for good in ["smoke-docker", "generic", "rust-dev.v2", "a"] {
            assert!(valid_image(good), "{good}");
        }
        for bad in [
            "",
            ".hidden",
            "-x",
            "a/b",
            "../etc",
            "UPPER",
            &"a".repeat(65),
            "a b",
        ] {
            assert!(!valid_image(bad), "{bad:?}");
        }
        assert!(valid_label("caller_0123456789ABCDEFGHJKMN"));
        assert!(!valid_label("a\nb"));
        assert!(!valid_label(""));
    }

    #[test]
    fn template_reflink_uses_sparse_auto() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            vms_dir: d.path().join("vms"),
            bases_dir: d.path().join("bases"),
            ..Config::default()
        };
        std::fs::create_dir_all(&cfg.vms_dir).unwrap();
        let tpl = upper_template_journal(&cfg, 4);
        std::fs::create_dir_all(tpl.parent().unwrap()).unwrap();
        std::fs::File::create(&tpl).unwrap().set_len(4 * GIB).unwrap();
        let r = crate::net::tests::Recorder::new();
        let id = new_id();
        // The recorder "succeeds" without copying: what matters is the argv GNU cp accepts.
        let _ = create_upper(&cfg, &r, &id, 4, unsafe { libc::geteuid() }, unsafe {
            libc::getegid()
        });
        let cp = r.calls().into_iter().find(|c| c.starts_with("cp ")).unwrap();
        assert!(cp.starts_with("cp --reflink=always --sparse=auto "), "{cp}");
        assert!(!cp.contains("--sparse=always"));
    }

    /// A real ext4 image of 64 MiB, with the `mkfs.ext4` feature arguments given (`None`: no e2fsprogs here).
    fn ext4_image(dir: &Path, name: &str, features: &[&str]) -> Option<PathBuf> {
        let img = dir.join(name);
        std::fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
        let st = tool("mkfs.ext4")
            .args(["-q", "-F", "-m", "0"])
            .args(features)
            .arg(&img)
            .status()
            .ok()?;
        assert!(st.success());
        Some(img)
    }

    /// An e2fsprogs program, also where the sbin dirs are not on `PATH`.
    fn tool(name: &str) -> std::process::Command {
        let p = ["/usr/sbin", "/sbin"]
            .map(|d| Path::new(d).join(name))
            .into_iter()
            .find(|p| p.is_file());
        std::process::Command::new(p.unwrap_or_else(|| name.into()))
    }

    /// Set superblock fields with `debugfs`, which keeps the superblock's checksum right (as the kernel does).
    fn set_super(img: &Path, fields: &[(&str, &str)]) {
        for (k, v) in fields {
            let st = tool("debugfs")
                .args(["-w", "-R", &format!("set_super_value {k} {v}")])
                .arg(img)
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(st.success());
        }
    }

    const JOURNAL: [&str; 4] = ["-O", "has_journal", "-J", "size=4"];
    const NO_JOURNAL: [&str; 2] = ["-O", "^has_journal"];

    #[test]
    fn superblocks_of_real_images_decide_whether_an_upper_is_checked() {
        use std::os::unix::fs::FileExt;
        let d = tempfile::tempdir().unwrap();
        let Some(img) = ext4_image(d.path(), "journal.ext4", &JOURNAL) else {
            eprintln!("skipping: no mkfs.ext4 here");
            return;
        };
        let plain = ext4_image(d.path(), "plain.ext4", &NO_JOURNAL).unwrap();
        let valid = |clean, has_errors, has_journal, error_count, state| Ext4Superblock::Valid {
            clean,
            has_errors,
            has_journal,
            error_count,
            state,
        };
        let check = |p: &Path, sb: Ext4Superblock, why: Option<FsckReason>| {
            assert_eq!(inspect_ext4_superblock(p).unwrap(), sb);
            assert_eq!(upper_fsck_reason(p, false), why, "{sb:?}");
            assert_eq!(upper_fsck_reason(p, true), Some(FsckReason::Flagged));
        };
        check(&img, valid(true, false, true, 0, 1), None);
        check(&plain, valid(true, false, false, 0, 1), None);
        // Cut: a journal is replayed by the mount, without one it takes an e2fsck.
        set_super(&img, &[("state", "0")]);
        set_super(&plain, &[("state", "0")]);
        check(&img, valid(false, false, true, 0, 0), None);
        check(
            &plain,
            valid(false, false, false, 0, 0),
            Some(FsckReason::UncleanNoJournal),
        );
        // Errors the kernel recorded, journal or not, in either field.
        set_super(&img, &[("state", "3")]);
        check(&img, valid(true, true, true, 0, 3), Some(FsckReason::ErrorFs));
        set_super(&img, &[("state", "1"), ("error_count", "7")]);
        check(&img, valid(true, false, true, 7, 1), Some(FsckReason::ErrorFs));
        set_super(&plain, &[("state", "2")]);
        check(&plain, valid(false, true, false, 0, 2), Some(FsckReason::ErrorFs));
        // e2fsck repairs both, and what it leaves needs no second run.
        let e2fsck = Path::new("/usr/sbin/e2fsck");
        if e2fsck.exists() {
            for p in [&img, &plain] {
                let t = std::time::Duration::from_secs(60);
                let run = fsck_clone(e2fsck, p, UserPolicy::Fixed, t).unwrap();
                assert!(run.code < 4, "{run:?}");
                assert_eq!(upper_fsck_reason(p, false), None, "{run:?}");
            }
        }
        // No magic, a truncated file, an empty one.
        let f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.write_all_at(&[0, 0], 1080).unwrap();
        check(
            &img,
            Ext4Superblock::InvalidMagic { magic: 0 },
            Some(FsckReason::InvalidSuperblock),
        );
        for (len, got) in [(1500, 476), (1024, 0), (0, 0)] {
            f.set_len(len).unwrap();
            check(
                &img,
                Ext4Superblock::TooSmall { len: got },
                Some(FsckReason::InvalidSuperblock),
            );
        }
    }

    #[test]
    fn superblock_inspection_follows_no_symlink_and_waits_on_nothing() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::write(&real, vec![0u8; 4096]).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        for p in [&link, &fifo, &d.path().to_path_buf(), &d.path().join("absent")] {
            assert!(inspect_ext4_superblock(p).is_err(), "{}", p.display());
            assert_eq!(upper_fsck_reason(p, false), Some(FsckReason::ReadFailed));
        }
    }

    #[test]
    fn upper_is_sparse_and_exactly_capped() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            vms_dir: d.path().join("vms"),
            run_dir: d.path().join("run"),
            bases_dir: d.path().join("bases"),
            ..Config::default()
        };
        std::fs::create_dir_all(&cfg.vms_dir).unwrap();
        std::fs::create_dir_all(&cfg.run_dir).unwrap();
        let r = crate::net::tests::Recorder::new();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let id = new_id();
        let p = create_upper(&cfg, &r, &id, 4, uid, gid).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.len(), 4 * GIB);
        use std::os::unix::fs::MetadataExt;
        assert!(m.blocks() * 512 < GIB, "upper must be sparse");
        assert_eq!(m.mode() & 0o777, 0o600);
        assert!(r
            .calls()
            .iter()
            .any(|c| c.starts_with("mkfs.ext4 -q -F -m 0 -O has_journal -J size=16 -L sbx-upper ")));
        assert_eq!(
            std::fs::metadata(vm_dir(&cfg, &id)).unwrap().mode() & 0o777,
            0o700
        );
        assert!(upper_allocated(&cfg, &id).unwrap() < GIB);
        assert_eq!(upper_allocated(&cfg, "sbx_ffffffffffffffff"), Some(0));
        // Phase 5e Minor 1: any other lstat error is "unmeasured" (None), never 0.
        std::fs::write(vm_dir(&cfg, "sbx_eeeeeeeeeeeeeeee"), b"not a dir").unwrap();
        assert_eq!(upper_allocated(&cfg, "sbx_eeeeeeeeeeeeeeee"), None);
        std::fs::remove_file(vm_dir(&cfg, "sbx_eeeeeeeeeeeeeeee")).unwrap();
        // A second create for the same id refuses to reuse an existing dir.
        assert!(create_upper(&cfg, &r, &id, 4, uid, gid).is_err());
        create_run_dir(&cfg, &id, uid, gid).unwrap();
        assert_eq!(
            std::fs::metadata(run_dir(&cfg, &id)).unwrap().mode() & 0o777,
            0o700
        );
        remove_vm_files(&cfg, &id).unwrap();
        remove_vm_files(&cfg, &id).unwrap();
        assert!(!vm_dir(&cfg, &id).exists() && !run_dir(&cfg, &id).exists());
        assert!(remove_vm_files(&cfg, "../../etc").is_err());
    }

    #[test]
    fn run_root_is_0711_and_traversable() {
        use std::os::unix::fs::MetadataExt;
        // In /tmp, not $TMPDIR: that may sit under a 0700 dir (macOS /var/folders/.../T) no other uid can
        // traverse. Canonical, so error messages (which name real paths) match it.
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        if let Err(e) = check_traversable(root.parent().unwrap()) {
            eprintln!("skipping run_root_is_0711_and_traversable: {e}");
            return;
        }
        // tempdir() is 0700; the test stands in for /run (0755).
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = Config {
            run_dir: root.join("home-sandboxd").join("vms"),
            ..Config::default()
        };
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o7777;
        // Missing (tmpfs /run after a reboot): created, parent 0755, run dir 0711.
        ensure_run_root(&cfg).unwrap();
        assert_eq!(mode(&cfg.run_dir), 0o711);
        assert_eq!(mode(cfg.run_dir.parent().unwrap()), 0o755);
        // Existing but too tight: forced back to 0711. Idempotent.
        std::fs::set_permissions(&cfg.run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        ensure_run_root(&cfg).unwrap();
        ensure_run_root(&cfg).unwrap();
        assert_eq!(mode(&cfg.run_dir), 0o711);
        // A 0700 ancestor (what Phase 1's /run/home-sandbox is) is refused, naming that ancestor.
        let parent = cfg.run_dir.parent().unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let e = ensure_run_root(&cfg).unwrap_err();
        assert!(
            e.contains(&parent.display().to_string()) && e.contains("0700"),
            "{e}"
        );
        assert!(check_traversable(&cfg.run_dir).is_err());
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_traversable(&cfg.run_dir).unwrap();
        // A symlink in place of the run dir is refused.
        let real = root.join("elsewhere");
        std::fs::create_dir(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let cfg = Config {
            run_dir: link,
            ..Config::default()
        };
        assert!(ensure_run_root(&cfg).unwrap_err().contains("not a directory"));
        // A symlinked parent into a 0700 dir (what Phase 1's /run/home-sandbox is): the real path is checked,
        // and refused, before any chmod.
        let secret = root.join("secret");
        std::fs::create_dir(&secret).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lnk = root.join("lnk");
        std::os::unix::fs::symlink(&secret, &lnk).unwrap();
        let cfg = Config {
            run_dir: lnk.join("vms"),
            ..Config::default()
        };
        let e = ensure_run_root(&cfg).unwrap_err();
        assert!(
            e.contains(&secret.display().to_string()) && e.contains("0700"),
            "{e}"
        );
        assert_ne!(mode(&secret.join("vms")), 0o711, "chmodded before refusing");
        assert_eq!(mode(&secret), 0o700);
    }

    #[test]
    fn clone_file_keeps_bytes_and_holes() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("upper.ext4");
        let f = std::fs::File::create(&src).unwrap();
        f.set_len(256 << 20).unwrap();
        f.write_all_at(b"hello", 1 << 20).unwrap();
        f.write_all_at(&[7u8; 8192], 100 << 20).unwrap();
        drop(f);
        let dst = d.path().join("snap.ext4");
        let reflinked = clone_file(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&dst).unwrap());
        let m = std::fs::metadata(&dst).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        assert!(
            m.blocks() * 512 < 8 << 20,
            "copy must stay sparse (reflinked: {reflinked})"
        );
        assert!(clone_file(&src, &dst).is_err(), "never overwrites");
    }

    #[test]
    fn fsck_passes_a_clean_fs_and_fails_a_broken_one() {
        let have = |b: &str| std::process::Command::new(b).arg("-V").output().is_ok();
        let e2fsck = PathBuf::from("/usr/sbin/e2fsck");
        if !have("mkfs.ext4") || !e2fsck.exists() {
            eprintln!("skipping: no mkfs.ext4/e2fsck here");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("u.ext4");
        std::fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
        let ok = std::process::Command::new("mkfs.ext4")
            .args(["-q", "-F", "-m", "0", "-O", "^has_journal"])
            .arg(&img)
            .status()
            .unwrap();
        assert!(ok.success());
        let t = std::time::Duration::from_secs(60);
        assert!(fsck_clone(&e2fsck, &img, UserPolicy::Fixed, t).unwrap().code < 4);
        assert_eq!(
            fsck_clone(Path::new(""), &img, UserPolicy::Fixed, t)
                .unwrap()
                .code,
            0
        );
        // Smash the primary superblock and every group descriptor: not fixable by -p.
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.write_all_at(&vec![0xffu8; 1 << 20], 1024).unwrap();
        drop(f);
        let broken = || fsck_clone(&e2fsck, &img, UserPolicy::Fixed, t).unwrap_err();
        // The real one exits 8 on a file system it cannot find, wiped or cut off: damage all the same.
        assert!(matches!(broken(), FsckError::Uncorrected(_)), "{:?}", broken());
        let f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.set_len(1500).unwrap();
        assert!(matches!(broken(), FsckError::Uncorrected(_)), "{:?}", broken());
    }

    /// A stand-in `e2fsck` (shell script) that reports how it was run.
    fn probe(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("probe-e2fsck");
        crate::tests::write_script(&p, body);
        p
    }

    const REPORT: &str = "/bin/grep -E '^(Uid|Gid|Groups|CapEff|CapPrm|NoNewPrivs):' /proc/self/status\n\
        echo args=\"$*\"\n\
        /usr/bin/env | /bin/grep -q '^HOME=' && echo env-leaked || echo env-clear\n\
        echo pgid=$(/usr/bin/cut -d' ' -f5 /proc/$$/stat) pid=$$\n\
        read _o </proc/self/oom_score_adj; echo oom_score_adj=$_o\n\
        /usr/bin/od -An -tx1 -j1080 -N2 /dev/fd/3 | /usr/bin/tr -d ' \\n'; echo\n";

    #[test]
    fn fsck_runs_sandboxed_on_fd3_without_the_environment() {
        if !Path::new("/proc/self/status").exists() || !Path::new("/bin/grep").exists() {
            eprintln!("skipping: needs Linux /proc");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("snap.ext4");
        // ext4 magic 0xEF53 (little endian 53 ef) at byte 1080 of the image.
        let mut b = vec![0u8; 4096];
        b[1080] = 0x53;
        b[1081] = 0xef;
        std::fs::write(&img, &b).unwrap();
        let bin = probe(d.path(), REPORT);
        let r = fsck_clone(&bin, &img, UserPolicy::Fixed, std::time::Duration::from_secs(30)).unwrap();
        let o = &r.output;
        assert_eq!(r.code, 0, "{o}");
        assert!(o.contains("args=-p -f /dev/fd/3"), "{o}");
        assert!(o.contains("env-clear"), "env_clear: {o}");
        assert!(o.contains("NoNewPrivs:\t1"), "{o}");
        assert!(o.contains("53ef"), "the clone is fd 3: {o}");
        assert!(o.contains("oom_score_adj=500"), "raised like a VMM (P2-2): {o}");
        // Its own process group (process_group(0)): pgid == pid.
        let pg = o.lines().find(|l| l.starts_with("pgid=")).unwrap();
        let (a, b) = pg.trim_start_matches("pgid=").split_once(" pid=").unwrap();
        assert_eq!(a, b, "{pg}");
    }

    #[test]
    fn fsck_is_killed_with_its_whole_group_after_the_timeout() {
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("snap.ext4");
        std::fs::write(&img, b"x").unwrap();
        let pidf = d.path().join("grandchild.pid");
        let bin = probe(
            d.path(),
            &format!("sleep 300 &\necho $! > {}\nsleep 300\n", pidf.display()),
        );
        let t = std::time::Instant::now();
        let e = fsck_clone(&bin, &img, UserPolicy::Fixed, std::time::Duration::from_secs(1)).unwrap_err();
        assert!(
            matches!(&e, FsckError::TimedOut(m) if m.contains("killed")),
            "{e:?}"
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        let gc: i32 = std::fs::read_to_string(&pidf).unwrap().trim().parse().unwrap();
        // The background child was in the group: dead (gone, or a zombie waiting for init) within moments.
        let dead = (0..100).any(|_| {
            let st = std::fs::read_to_string(format!("/proc/{gc}/stat")).unwrap_or_default();
            let gone = st.is_empty() || st.split(") ").nth(1).is_some_and(|r| r.starts_with('Z'));
            if !gone {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            gone
        });
        assert!(
            dead || !Path::new("/proc").exists(),
            "grandchild {gc} survived the group kill"
        );
    }

    /// Only exit 4-7, or 8 and up without a superblock, is a verdict on the file system: whatever else goes wrong is the
    /// host's.
    #[test]
    fn fsck_errors_say_who_is_to_blame() {
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("snap.ext4");
        let mut sb = vec![0u8; 4096];
        sb[1024 + 0x38..1024 + 0x3A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        std::fs::write(&img, &sb).unwrap();
        let t = std::time::Duration::from_secs(30);
        let run = |body: &str| fsck_clone(&probe(d.path(), body), &img, UserPolicy::Fixed, t);
        for code in 0..=3 {
            assert_eq!(run(&format!("exit {code}\n")).unwrap().code, code);
        }
        for code in 4..=7 {
            let e = run(&format!("echo left; exit {code}\n")).unwrap_err();
            assert!(
                matches!(&e, FsckError::Uncorrected(m) if m.contains(&format!("exited {code}: left"))),
                "{e:?}"
            );
        }
        // Operational, with uncorrected errors too, usage, cancelled (SIGTERM), library.
        for code in [8, 12, 16, 32, 36, 128] {
            let e = run(&format!("exit {code}\n")).unwrap_err();
            assert!(matches!(e, FsckError::Host(_)), "{code}: {e:?}");
        }
        for sig in [libc::SIGKILL, libc::SIGTERM, libc::SIGSEGV] {
            let e = run(&format!("kill -{sig} $$\n")).unwrap_err();
            assert!(
                matches!(&e, FsckError::Host(m) if m.contains(&format!("signal {sig}"))),
                "{e:?}"
            );
        }
        // No superblock (wiped, cut off): 8 and up is damage, but what never gave an exit code still is not.
        for bad in [vec![0u8; 4096], sb[..1500].to_vec()] {
            std::fs::write(&img, &bad).unwrap();
            for code in [8, 12, 128] {
                let e = run(&format!("exit {code}\n")).unwrap_err();
                assert!(matches!(e, FsckError::Uncorrected(_)), "{code}: {e:?}");
            }
            let e = run("kill -9 $$\n").unwrap_err();
            assert!(matches!(e, FsckError::Host(_)), "{e:?}");
        }
        // One that cannot be read is no evidence.
        assert!(!no_ext4_superblock(&d.path().join("none")) && !no_ext4_superblock(d.path()));
        std::fs::write(&img, &sb).unwrap();
        let gone = fsck_clone(&d.path().join("no-such-e2fsck"), &img, UserPolicy::Fixed, t);
        assert!(matches!(gone, Err(FsckError::Host(_))), "{gone:?}");
        let no_img = fsck_clone(
            &probe(d.path(), "exit 0\n"),
            &d.path().join("none"),
            UserPolicy::Fixed,
            t,
        );
        assert!(matches!(no_img, Err(FsckError::Host(_))), "{no_img:?}");
    }

    /// The process is dead: gone, or a zombie waiting for its reaper, within a few seconds.
    fn dies(pid: i32) -> bool {
        (0..100).any(|_| {
            let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let gone = st.is_empty() || st.split(") ").nth(1).is_some_and(|r| r.starts_with('Z'));
            if !gone {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            gone
        })
    }

    /// m-B: after a NORMAL exit the group is killed too: a child e2fsck left behind (holding its pipes) neither
    /// survives nor stalls the check until it ends.
    #[test]
    fn fsck_kills_a_leftover_group_child_after_a_normal_exit() {
        if !Path::new("/proc/self/stat").exists() {
            eprintln!("skipping: needs Linux /proc");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("snap.ext4");
        std::fs::write(&img, b"x").unwrap();
        let pidf = d.path().join("leftover.pid");
        let bin = probe(
            d.path(),
            &format!(
                "sleep 300 &\necho $! > {}\necho checked\nexit 0\n",
                pidf.display()
            ),
        );
        let t = std::time::Instant::now();
        let r = fsck_clone(&bin, &img, UserPolicy::Fixed, std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(r.code, 0, "{r:?}");
        assert!(r.output.contains("checked"), "{r:?}");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        let left: i32 = std::fs::read_to_string(&pidf).unwrap().trim().parse().unwrap();
        assert!(dies(left), "leftover {left} survived the group kill");
    }

    /// m-B: a child that left the group (setsid) and holds the pipes open cannot hang the save slot: the drain
    /// waits are bounded and the check fails.
    #[test]
    fn fsck_drain_is_bounded_when_an_escaped_child_holds_the_pipes() {
        let setsid = ["/usr/bin/setsid", "/bin/setsid"]
            .into_iter()
            .find(|p| Path::new(p).exists());
        let Some(setsid) = setsid else {
            eprintln!("skipping: no setsid here");
            return;
        };
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("snap.ext4");
        std::fs::write(&img, b"x").unwrap();
        let pidf = d.path().join("escaped.pid");
        let bin = probe(
            d.path(),
            // Exit only once the helper is its own session leader (field 6 of its stat is its own pid).
            &format!(
                "{setsid} sleep 60 &\necho $! > {}\ni=0\n\
                 while [ \"$(cut -d' ' -f6 /proc/$!/stat 2>/dev/null)\" != \"$!\" ] && [ $i -lt 100 ]; do \
                 sleep 0.05; i=$((i+1)); done\nexit 0\n",
                pidf.display()
            ),
        );
        let t = std::time::Instant::now();
        let e = fsck_clone(&bin, &img, UserPolicy::Fixed, std::time::Duration::from_secs(30)).unwrap_err();
        let took = t.elapsed();
        if let Ok(p) = std::fs::read_to_string(&pidf) {
            if let Ok(p) = p.trim().parse::<i32>() {
                // SAFETY: kill(2) on the test's own escaped helper.
                unsafe { libc::kill(p, libc::SIGKILL) };
            }
        }
        assert!(
            matches!(&e, FsckError::Host(m) if m.contains("holding its output open")),
            "{e:?}"
        );
        assert!(took < std::time::Duration::from_secs(15), "{took:?}");
    }

    /// P1-2 under root (run it with sudo on a build host): the probe runs as the fsck uid with no
    /// groups and no capabilities, reads the clone through fd 3, and cannot reach it by path through the 0700 dir.
    #[test]
    #[ignore = "needs root: run it with sudo and --ignored"]
    fn fsck_drops_to_the_fsck_uid_as_root() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(unsafe { libc::geteuid() }, 0, "run me as root");
        let fsck_uid = 1_999_999;
        let tmp = tempfile::tempdir_in("/tmp").unwrap(); // stands in for @tmp: root 0700
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let img = tmp.path().join("snap-x.ext4");
        let mut b = vec![0u8; 4096];
        b[1080] = 0x53;
        b[1081] = 0xef;
        std::fs::write(&img, &b).unwrap();
        std::fs::set_permissions(&img, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bins = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(bins.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = probe(
            bins.path(),
            &format!(
                "{REPORT}/bin/cat {} >/dev/null 2>&1 && echo path-readable || echo path-denied\n",
                img.display()
            ),
        );
        let r = fsck_clone(
            &bin,
            &img,
            UserPolicy::PerVm { fsck_uid },
            std::time::Duration::from_secs(30),
        )
        .unwrap();
        let o = &r.output;
        eprintln!("{o}");
        assert_eq!((r.code, r.uid), (0, fsck_uid), "{o}");
        for want in [
            "Uid:\t1999999\t1999999\t1999999\t1999999",
            "Gid:\t1999999\t1999999\t1999999\t1999999",
            "CapEff:\t0000000000000000", // secret-scan: allow (an empty capability mask)
            "CapPrm:\t0000000000000000", // secret-scan: allow
            "NoNewPrivs:\t1",
            "env-clear",
            "53ef",
            "path-denied",
            "oom_score_adj=500", // P2-2: raised before the uid drop
        ] {
            assert!(o.contains(want), "missing {want:?} in:\n{o}");
        }
        let groups = o.lines().find(|l| l.starts_with("Groups:")).unwrap();
        assert_eq!(groups.trim(), "Groups:", "no supplementary groups: {groups}");
        // Reclaimed: root's 0600 again.
        let m = std::fs::metadata(&img).unwrap();
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o777), (0, 0, 0o600));
        // Refuses uid 0.
        assert!(fsck_clone(
            &bin,
            &img,
            UserPolicy::PerVm { fsck_uid: 0 },
            std::time::Duration::from_secs(5)
        )
        .is_err());
        // A real e2fsck works on fd 3 as the fsck uid too.
        let e2fsck = Path::new("/usr/sbin/e2fsck");
        if e2fsck.exists() {
            std::fs::remove_file(&img).unwrap();
            std::fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
            let ok = std::process::Command::new("mkfs.ext4")
                .args(["-q", "-F", "-m", "0", "-O", "^has_journal"])
                .arg(&img)
                .status()
                .unwrap();
            assert!(ok.success());
            std::fs::set_permissions(&img, std::fs::Permissions::from_mode(0o600)).unwrap();
            let r = fsck_clone(
                e2fsck,
                &img,
                UserPolicy::PerVm { fsck_uid },
                std::time::Duration::from_secs(60),
            )
            .unwrap();
            assert!(r.code < 4, "{r:?}");
            eprintln!("real e2fsck as uid {}: exit {} ({})", r.uid, r.code, r.output);
            assert_eq!(std::fs::metadata(&img).unwrap().uid(), 0);
        }
    }

    /// P2-2: the e2fsck of a guest-built file system runs at +500 like a VMM, under both policies. Not ignored: as
    /// uid 0 (Home Sandbox jobs) `cargo test` also covers the real root -> fsck uid drop, which only passes if the
    /// raise runs before setuid (after it, /proc/self is root-owned and the spawn fails with EACCES). A re-exec of
    /// this test staged at 501 proves fsck_clone itself writes the 500, on any runner with floor <= 500 (GitHub-hosted
    /// runners start at 500, where an inherited 500 would otherwise pass).
    #[test]
    fn fsck_raises_the_oom_bias_before_the_uid_drop() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        const STAGE_501: &str = "HSBX_TEST_FSCK_OOM_STAGE_501";
        if !Path::new("/proc/self/oom_score_adj").exists() || !Path::new("/bin/grep").exists() {
            eprintln!("skipping: needs Linux /proc");
            return;
        }
        let own = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
        eprintln!("runner oom_score_adj={}", own.trim());
        let staged = std::env::var_os(STAGE_501).is_some();
        if staged {
            assert_eq!(own.trim(), "501", "the re-exec was not staged at 501");
        }
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let img = tmp.path().join("snap-oom.ext4");
        let mut b = vec![0u8; 4096];
        b[1080] = 0x53;
        b[1081] = 0xef;
        std::fs::write(&img, &b).unwrap();
        std::fs::set_permissions(&img, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bins = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(bins.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = probe(bins.path(), REPORT);
        let t = std::time::Duration::from_secs(30);
        let r = fsck_clone(&bin, &img, UserPolicy::Fixed, t).unwrap();
        assert_eq!(r.code, 0, "{}", r.output);
        assert!(r.output.contains("oom_score_adj=500"), "{}", r.output);
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            let fsck_uid = 1_999_999;
            let r = fsck_clone(&bin, &img, UserPolicy::PerVm { fsck_uid }, t).unwrap();
            let o = &r.output;
            assert_eq!((r.code, r.uid), (0, fsck_uid), "{o}");
            assert!(o.contains("Uid:\t1999999\t1999999\t1999999\t1999999"), "{o}");
            assert!(o.contains("oom_score_adj=500"), "{o}");
        } else {
            eprintln!("not root: the PerVm uid-drop half runs only as uid 0");
        }
        if staged {
            return;
        }
        // From a 501 stage an e2fsck at 500 can only be fsck_clone's own write, never inheritance. Raising needs no
        // capability, and lowering 501 -> 500 is allowed for any floor <= 500 (as root it is CAP_SYS_RESOURCE).
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.env(STAGE_501, "1").args([
            "--exact",
            "storage::tests::fsck_raises_the_oom_bias_before_the_uid_drop",
            "--nocapture",
        ]);
        // SAFETY: write_own_oom_score_adj only issues async-signal-safe syscalls (open/write/close).
        unsafe {
            cmd.pre_exec(|| crate::backend::write_own_oom_score_adj(b"501\n"));
        }
        let out = cmd.output().expect("re-exec the test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "501-staged run failed:\n{stdout}\n{stderr}");
        // Not "0 passed" (a renamed test would filter to nothing and still exit 0).
        assert!(
            stdout.contains("1 passed"),
            "501-staged run ran no test:\n{stdout}\n{stderr}"
        );
        let seen = |l: &&str| l.contains("runner oom_score_adj=") || l.contains("test result:");
        for l in stderr.lines().chain(stdout.lines()).filter(seen) {
            eprintln!("501-staged re-exec: {l}");
        }
    }

    /// Call-site pin, on every platform and uid (the PerVm uid drop above runs only as root): in the shipped source,
    /// fsck_clone's pre_exec raises the OOM bias before it changes uid.
    #[test]
    fn fsck_clone_raises_the_oom_bias_before_setuid_in_source() {
        const SRC: &str = include_str!("storage.rs");
        let start = SRC
            .find("\npub fn fsck_clone(")
            .expect("pub fn fsck_clone( in storage.rs");
        let body = &SRC[start..];
        let body = &body[..body.find("\n}\n").expect("end of fsck_clone")];
        let raise = body
            .find("crate::backend::raise_child_oom_score_adj()?")
            .expect("fsck_clone raises the OOM bias");
        let setuid = body.find("libc::setuid(").expect("fsck_clone calls setuid");
        assert!(raise < setuid, "fsck_clone must raise the OOM bias before setuid");
    }

    #[test]
    fn bases_listing_hashing_and_reclaim() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            bases_dir: d.path().join("bases"),
            vms_dir: d.path().join("vms"),
            ..Config::default()
        };
        std::fs::create_dir_all(cfg.bases_dir.join("kernel")).unwrap();
        std::fs::create_dir_all(&cfg.vms_dir).unwrap();
        std::fs::write(cfg.bases_dir.join("generic.erofs"), b"abc").unwrap();
        std::fs::write(cfg.bases_dir.join("Bad Name.erofs"), b"x").unwrap();
        std::fs::write(cfg.bases_dir.join("kernel/vmlinux"), vec![1u8; 10_000]).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", cfg.bases_dir.join("evil.erofs")).unwrap();
        let b = list_bases(&cfg);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].0.as_str(), b[0].2), ("generic", 3));
        assert_eq!(
            sha256_file(&b[0].1).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(bases_bytes(&cfg) >= 10_000);
        let id = new_id();
        create_vm_dir(&cfg, &id).unwrap();
        std::fs::write(vm_dir(&cfg, &id).join("upper.ext4"), b"u").unwrap();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(
            vm_dir(&cfg, &id).join("upper.ext4"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        reclaim_upper(&cfg, &id).unwrap();
        let m = std::fs::metadata(vm_dir(&cfg, &id).join("upper.ext4")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!((m.uid(), m.gid()), (0, 0));
        }
        assert_eq!(
            std::fs::metadata(vm_dir(&cfg, &id)).unwrap().mode() & 0o777,
            0o700
        );
        reclaim_upper(&cfg, &new_id()).unwrap(); // nothing there: fine
        assert!(reclaim_upper(&cfg, "../x").is_err());
        // m1: symlinks are never followed, neither for the upper nor for the dir.
        let target = d.path().join("target");
        std::fs::write(&target, b"t").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let id2 = new_id();
        create_vm_dir(&cfg, &id2).unwrap();
        std::os::unix::fs::symlink(&target, vm_dir(&cfg, &id2).join("upper.ext4")).unwrap();
        assert!(reclaim_upper(&cfg, &id2).is_err());
        assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o777, 0o644);
        let id3 = new_id();
        let real = d.path().join("realdir");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&real, vm_dir(&cfg, &id3)).unwrap();
        assert!(reclaim_upper(&cfg, &id3).is_err());
        assert_eq!(std::fs::metadata(&real).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn fs_type_maps_statfs_magics() {
        assert_eq!(FsType::from_magic(0x9123_683e), FsType::Btrfs);
        // A 32-bit target's signed `f_type`, sign-extended.
        assert_eq!(
            FsType::from_magic(0x9123_683e_u32 as i32 as i64 as u64),
            FsType::Btrfs
        );
        assert_eq!(FsType::from_magic(0xef53), FsType::Ext4);
        assert_eq!(FsType::from_magic(0x5846_5342), FsType::Xfs);
        assert_eq!(FsType::from_magic(0x0102_1994), FsType::Tmpfs);
        assert_eq!(FsType::from_magic(0x6969), FsType::Other); // NFS
        assert_eq!(FsType::from_magic(0), FsType::Other);
        let names: Vec<_> = [
            FsType::Btrfs,
            FsType::Ext4,
            FsType::Xfs,
            FsType::Tmpfs,
            FsType::Other,
        ]
        .iter()
        .map(|f| (f.as_str(), f.supports_reflink()))
        .collect();
        assert_eq!(
            names,
            [
                ("btrfs", true),
                ("ext4", false),
                ("xfs", true),
                ("tmpfs", false),
                ("unknown", false)
            ]
        );
        assert_eq!(detect_fs_type(Path::new("/nonexistent/pool/root")), FsType::Other);
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            pool_root: d.path().to_path_buf(),
            ..Config::default()
        };
        assert_eq!(pool_fs_type_str(&cfg), detect_fs_type(d.path()).as_str());
        #[cfg(target_os = "linux")]
        assert_eq!(detect_fs_type(Path::new("/proc")), FsType::Other);
    }

    #[test]
    fn same_fs_and_reflink_probe() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("vms"), d.path().join("tmp"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        assert!(check_same_fs(&a, &b).unwrap());
        assert!(check_same_fs(&a, &d.path().join("missing")).is_err());
        let cfg = Config {
            vms_dir: a.clone(),
            spool_dir: b.clone(),
            ..Config::default()
        };
        let can = pool_can_reflink(&cfg);
        if !detect_fs_type(d.path()).supports_reflink() {
            assert!(!can, "{:?} cannot FICLONE", detect_fs_type(d.path()));
        }
        // The probe pair is gone, and the verdict is cached.
        assert_eq!(std::fs::read_dir(&a).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&b).unwrap().count(), 0);
        assert_eq!(pool_can_reflink(&cfg), can);
        force_pool_reflink(&cfg, !can);
        assert_eq!(pool_can_reflink(&cfg), !can);
        // A pool whose dirs do not exist yet: no verdict, nothing cached, nothing created.
        let missing = Config {
            vms_dir: d.path().join("no/vms"),
            spool_dir: d.path().join("no/tmp"),
            ..Config::default()
        };
        assert!(!pool_can_reflink(&missing));
        assert!(!reflink_cache()
            .lock()
            .unwrap()
            .contains_key(&(missing.vms_dir.clone(), missing.spool_dir.clone())));
        assert!(!d.path().join("no").exists());
    }

    /// M5: only an errno that means "never here" is cached as `false`; a passing one (a full pool, an I/O error, a
    /// signal) answers `false` this time and the next call probes again.
    #[test]
    fn reflink_probe_caches_only_permanent_refusals() {
        for errno in [libc::EOPNOTSUPP, libc::EINVAL, libc::EXDEV, libc::ENOTTY] {
            assert_eq!(reflink_errno_verdict(Some(errno)), Some(false), "{errno}");
        }
        for errno in [libc::ENOSPC, libc::EIO, libc::EINTR, libc::ENOMEM, libc::EPERM] {
            assert_eq!(reflink_errno_verdict(Some(errno)), None, "{errno}");
        }
        assert_eq!(reflink_errno_verdict(None), None);

        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("vms"), d.path().join("tmp"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let cfg = Config {
            vms_dir: a.clone(),
            spool_dir: b.clone(),
            ..Config::default()
        };
        let key = (a.clone(), b.clone());
        let cached = || reflink_cache().lock().unwrap().get(&key).copied();
        let inject = |errno: Option<i32>| {
            let mut v = PROBE_ERRNO.lock().unwrap();
            v.retain(|(p, _)| p != &a);
            if let Some(e) = errno {
                v.push((a.clone(), e));
            }
        };
        for transient in [libc::ENOSPC, libc::EIO, libc::EINTR] {
            inject(Some(transient));
            assert!(!pool_can_reflink(&cfg), "{transient}");
            assert_eq!(cached(), None, "{transient}: never cached");
        }
        inject(Some(libc::EOPNOTSUPP));
        assert!(!pool_can_reflink(&cfg));
        assert_eq!(cached(), Some(false), "a permanent refusal is cached");
        // Cached: the probe does not run again (even a real one that might work).
        inject(None);
        assert!(!pool_can_reflink(&cfg));
        // The probe files never stay behind.
        assert_eq!(std::fs::read_dir(&a).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&b).unwrap().count(), 0);
    }
}
