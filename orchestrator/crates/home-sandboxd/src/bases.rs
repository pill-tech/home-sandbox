//! OSS Phase 2 (spec §2.4 B-D): the base listing with its `.store` pins, the store's GC, and the two operations on a
//! sandbox's workspace: `export` (a `tar.zst` stream) and `rebase` (move a stopped persistent sandbox onto another
//! base).
//!
//! GC (under [`Manager::base_lock`], so it never races a pin) keeps every `.store/<sha256>.erofs` that a valid alias
//! symlink names, that any non-destroyed sandbox row booted on (`base_sha256`), that any warm base's manifest was
//! saved on, or that an operation still in flight pinned ([`PendingPin`]: a rebase, between its pin and its row's
//! commit); it unlinks only the other regular `<64 hex>.erofs` entries (temporary copies, symlinks and anything else
//! in `.store` are left alone), and then every `<64 hex>.meta.json` (what an image was built from, see
//! [`crate::base_build`]) whose image is gone.
//!
//! `export` shares the sync slots (`SBX_MAX_CONCURRENT_SYNCS`), the pool floor and the sync cap
//! (`min(disk_gib GiB, SBX_SYNC_MAX_BYTES)` of uncompressed tar). A running sandbox's tar comes from its guest agent
//! (the `/sync` stream) and is recompressed on a blocking thread; a stopped one's is built on the host from its upper
//! through [`crate::upperfs`] (never mounted). Where the pool can reflink, it is read from a private reflink clone
//! and the sandbox lock is let go at once (P2-4); otherwise it is read in place under its sandbox lock for the whole
//! stream (nothing resumes it underneath). A stopped upper that needs `e2fsck` is read from a private clone repaired
//! by the unprivileged `e2fsck` (`409 upper_corrupt` when it cannot be; the upper itself is never touched). Either
//! way an export is over within `SBX_SYNC_TIMEOUT_S` of its start, however slowly its client reads (on top of the
//! per-frame `SBX_CLIENT_SEND_TIMEOUT_S`), so no client paces how long it holds a sandbox. Note that a stopped export
//! holds what the sandbox wrote under `/workspace` (its overlay upper), not the base's own files there.
//!
//! `rebase` (persistent, stopped; under the sandbox lock, run in its own task so a client that hangs up cannot cut it
//! short) pins the target base first. `base_lock` is held only for that pin (registered as a [`PendingPin`] the GC
//! keeps) and for the row's final commit, never across the repair, copy or format in between (P2-5), so creates,
//! PATCHes and GCs elsewhere on the host go on meanwhile. `in_place` only repoints the row (its upper repaired first
//! when it needs it). `workspace_only` copies `/workspace` out of the old upper (within [`upperfs::MAX_DEPTH`] and
//! `SBX_SYNC_TIMEOUT_S`) into a root-only staging dir, formats a fresh journaled upper from it (`mkfs.ext4 -d`),
//! checks it with the unprivileged `e2fsck`, and swaps it in with `upper.ext4.bak` kept until the row is committed:
//! any failure before that puts the old upper back, byte for byte. The swap is bracketed by a [`REBASE_MARKER`] file
//! (M1), so the startup reconcile tells a swap a crash cut before the commit (the old upper is put back) from one
//! after it.

use crate::auth::{Principal, Selector};
use crate::config::GIB;
use crate::db::Row;
use crate::manager::{
    Fail, FsckFor, Manager, ERR_BASE_NOT_FOUND, ERR_INVALID_INPUT, ERR_MUST_BE_STOPPED, ERR_NOT_EXPORTABLE,
    ERR_NOT_PERSISTENT, ERR_UPPER_CORRUPT,
};
use crate::storage;
use crate::upperfs::{self, Limits, WalkError};
use crate::vsock;
use bytes::Bytes;
use sbx_proto::asyncio::{read_msg, write_msg};
use sbx_proto::Message;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit};

/// The only export format (Phase 2).
pub const EXPORT_FORMAT: &str = "tar.zst";
const EXPORT_ZSTD_LEVEL: i32 = 3;
/// Compressed bytes per response body frame.
const FRAME: usize = 256 * 1024;
/// `413`: an export over the sync cap or the entry cap (the code `/sync` uses for the same cap).
const ERR_TOO_LARGE: &str = "sync_too_large";
/// Room a fresh upper needs beyond its files: the 16 MiB journal, inode tables, directories.
const REBASE_HEADROOM: u64 = 128 << 20;
/// M1: in a sandbox's dir from just before a `workspace_only` rebase moves its upper aside until the row is committed
/// (JSON: the previous and the target base, names and SHA-256s). The startup reconcile reads it: a swap cut before
/// the commit gets its old upper back.
pub const REBASE_MARKER: &str = "rebase.pending";

/// An export's response body.
pub type ExportBody = mpsc::Receiver<Result<Bytes, std::io::Error>>;

fn coded(status: u16, code: &'static str, m: impl Into<String>) -> Fail {
    Fail::Coded(status, code, m.into())
}

/// `rebase`'s `mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebaseMode {
    /// A fresh upper on the new base holding only `/workspace` (the default: nothing of the old base's system
    /// changes is carried over).
    WorkspaceOnly,
    /// Keep the upper as it is, booted on the new base from now on.
    InPlace,
}

impl RebaseMode {
    /// `None` is the default (`workspace_only`); anything else unknown is `400 invalid_input`.
    pub fn parse(s: Option<&str>) -> Result<RebaseMode, Fail> {
        match s {
            None | Some("workspace_only") => Ok(RebaseMode::WorkspaceOnly),
            Some("in_place") => Ok(RebaseMode::InPlace),
            Some(m) => Err(coded(
                400,
                ERR_INVALID_INPUT,
                format!("mode must be workspace_only or in_place, not {m:?}"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RebaseMode::WorkspaceOnly => "workspace_only",
            RebaseMode::InPlace => "in_place",
        }
    }
}

/// What a `rebase` did.
#[derive(Debug)]
pub struct Rebased {
    pub row: Row,
    pub mode: RebaseMode,
    pub previous_base: String,
    pub previous_base_sha256: Option<String>,
}

/// `.store/<sha256>.erofs` regular files (never a symlink, never a temporary copy): `(sha256, bytes)` by SHA-256.
/// Nothing when `.store` is missing or not a real directory.
pub fn store_entries(cfg: &crate::config::Config) -> Result<Vec<(String, u64)>, String> {
    let dir = storage::store_dir(cfg);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Ok(vec![]);
    }
    let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut v = vec![];
    for ent in rd {
        let ent = ent.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = ent.file_name();
        let Some(sha) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".erofs"))
            .filter(|s| storage::valid_sha256(s))
        else {
            continue;
        };
        if let Ok(m) = std::fs::symlink_metadata(ent.path()) {
            if m.is_file() {
                v.push((sha.to_string(), m.len()));
            }
        }
    }
    v.sort();
    Ok(v)
}

/// P2-5: a `.store` pin an operation still in flight holds until its row records it, counted in
/// [`Manager::pending_base_pins`] (made under [`Manager::base_lock`], together with the pin) and honoured by the GC;
/// released when dropped, however the operation ends.
pub(crate) struct PendingPin {
    pins: Arc<Mutex<HashMap<String, usize>>>,
    sha: String,
}

impl Drop for PendingPin {
    fn drop(&mut self) {
        let mut m = self.pins.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.sha) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.sha);
            }
        }
    }
}

/// Removes a file however the operation ends, unless disarmed.
struct RemoveFile(Option<PathBuf>);
impl RemoveFile {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for RemoveFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A root-only (`0700`) staging directory in the spool dir, removed with everything in it however the rebase ends.
struct StagingDir(PathBuf);
impl StagingDir {
    fn create(spool: &Path, id: &str) -> Result<StagingDir, String> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::create_dir_all(spool).map_err(|e| format!("{}: {e}", spool.display()))?;
        let p = spool.join(format!(".rebase-{id}-{}", &storage::new_id()[4..]));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(StagingDir(p))
    }
}
impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fsync_dir(d: &Path) -> Result<(), String> {
    std::fs::File::open(d)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("fsync {}: {e}", d.display()))
}

/// M1: what a rebase's [`REBASE_MARKER`] says.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RebaseMarker {
    pub previous_base: String,
    pub previous_base_sha256: Option<String>,
    pub target_base: String,
    pub target_base_sha256: String,
}

impl RebaseMarker {
    /// The most bytes a marker is read from (it is a few hundred).
    const MAX_LEN: u64 = 4096;

    /// The marker in `dir` (never through a symlink): `None` when there is none, `Some(None)` when one is there but
    /// unreadable or not a marker.
    pub fn read(dir: &Path) -> Option<Option<RebaseMarker>> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let p = dir.join(REBASE_MARKER);
        std::fs::symlink_metadata(&p).ok()?;
        let parsed = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&p)
            .ok()
            .and_then(|f| {
                let mut b = vec![];
                f.take(Self::MAX_LEN).read_to_end(&mut b).ok()?;
                serde_json::from_slice(&b).ok()
            });
        Some(parsed)
    }

    /// Write it durably into `dir` (`0600`, replacing a stale one, never through a symlink): the file and the dir
    /// are synced before this returns, so it is on disk before the upper moves.
    fn write(&self, dir: &Path) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        let p = dir.join(REBASE_MARKER);
        remove_if_present(&p)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        let body = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        f.write_all(&body)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{}: {e}", p.display()))?;
        fsync_dir(dir)
    }

    /// Remove `dir`'s marker durably (nothing to do when there is none).
    pub fn remove(dir: &Path) -> Result<(), String> {
        if remove_if_present(&dir.join(REBASE_MARKER))? {
            fsync_dir(dir)?;
        }
        Ok(())
    }

    /// The rebase was onto the very base it was on: a row on it cannot tell a commit from none.
    fn same_base(&self) -> bool {
        self.previous_base == self.target_base
            && self.previous_base_sha256.as_deref() == Some(self.target_base_sha256.as_str())
    }

    /// Whether `row` surely carries this rebase's commit: it is on the target base and SHA-256, which differ from the
    /// previous ones.
    pub fn committed_on(&self, row: &Row) -> bool {
        !self.same_base()
            && row.base_image() == self.target_base
            && row.base_sha256.as_deref() == Some(self.target_base_sha256.as_str())
    }

    /// Whether `row` surely does not carry it: it is still on the previous base and SHA-256, which differ from the
    /// target ones.
    pub fn uncommitted_on(&self, row: &Row) -> bool {
        !self.same_base()
            && row.base_image() == self.previous_base
            && row.base_sha256 == self.previous_base_sha256
    }
}

/// `unlink(2)` `p` if it is there (a symlink itself, never its target): whether something was removed.
fn remove_if_present(p: &Path) -> Result<bool, String> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn euid_is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A traversal's failure as the API reports it.
fn walk_fail(e: WalkError) -> Fail {
    match e {
        WalkError::TooLarge(m) | WalkError::TooDeep(m) => coded(
            413,
            ERR_TOO_LARGE,
            format!("the workspace is too large to export: {m}; export a smaller path"),
        ),
        WalkError::TimedOut(_) => coded(
            413,
            ERR_TOO_LARGE,
            "the workspace could not be read within SBX_SYNC_TIMEOUT_S; export a smaller path",
        ),
        WalkError::BadPath(m) => coded(400, ERR_INVALID_INPUT, m),
        WalkError::Fs(m) => coded(409, ERR_UPPER_CORRUPT, m),
        WalkError::Io(m) => Fail::Internal(m),
    }
}

/// Tests: sandboxes whose `workspace_only` rebase fails right after the new upper was swapped in, before the row is
/// committed (the old upper must come back).
#[cfg(test)]
pub(crate) static FAIL_AFTER_SWAP: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Tests: sandboxes whose `workspace_only` rebase stops dead right after the swap, as if the daemon died there
/// (nothing restored: the startup reconcile must settle it).
#[cfg(test)]
pub(crate) static CRASH_AFTER_SWAP: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Tests: sandboxes whose `workspace_only` rebase stops dead right after its marker is on disk, before the upper is
/// moved aside (Step 4 round 2 M1: the startup reconcile must keep the current upper and the row as they are).
#[cfg(test)]
pub(crate) static CRASH_BEFORE_SWAP: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Compressed output handed to an HTTP response body from a blocking thread, in [`FRAME`]s; each frame waits at most
/// the client send timeout, and no frame goes out past the export's deadline (P2-4): a client that stops reading, or
/// reads too slowly for the whole export to fit `SBX_SYNC_TIMEOUT_S`, ends the export, and frees its slot and lock.
struct BodyWriter {
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    rt: tokio::runtime::Handle,
    buf: Vec<u8>,
    timeout: Duration,
    deadline: Instant,
}

impl BodyWriter {
    fn new(
        tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
        timeout: Duration,
        deadline: Instant,
    ) -> BodyWriter {
        BodyWriter {
            tx,
            rt: tokio::runtime::Handle::current(),
            buf: Vec::with_capacity(FRAME),
            timeout,
            deadline,
        }
    }

    fn send_buf(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        let b = Bytes::from(std::mem::replace(&mut self.buf, Vec::with_capacity(FRAME)));
        if !left.is_zero()
            && self
                .rt
                .block_on(crate::api::send_bounded(&self.tx, Ok(b), self.timeout.min(left)))
        {
            Ok(())
        } else if Instant::now() >= self.deadline {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the export did not finish within SBX_SYNC_TIMEOUT_S",
            ))
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the client stopped reading the export",
            ))
        }
    }
}

impl Write for BodyWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= FRAME {
            self.send_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.send_buf()
    }
}

/// Ends a response body with an error (the client sees a cut transfer, never a valid-looking archive).
struct BodyFail {
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    rt: tokio::runtime::Handle,
    timeout: Duration,
}

impl BodyFail {
    fn fail(&self, msg: String) {
        let _ = self.rt.block_on(crate::api::send_bounded(
            &self.tx,
            Err(std::io::Error::other(msg)),
            self.timeout,
        ));
    }
}

/// What the guest agent's sync stream sent next.
pub(crate) enum SyncFrame {
    Chunk(Vec<u8>),
    Done(u64),
}

/// What the agent reader hands the compressing thread.
enum Raw {
    Data(Vec<u8>),
    Done,
    Fail(String),
}

impl Manager {
    /// `507 insufficient_storage` unless the pool is above its floor (the watchdog agrees and a fresh `statvfs` says
    /// so).
    pub(crate) async fn check_pool_floor(&self) -> Result<(), Fail> {
        let floor = self.cfg.disk_floor_pct;
        let (probe, root) = (self.probe.clone(), self.cfg.pool_root.clone());
        match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || probe.disk_free_pct(&root)),
        )
        .await
        {
            Ok(Ok(Ok(p))) if p >= floor && self.pool_ok() => Ok(()),
            Ok(Ok(Ok(p))) => Err(Fail::Storage(format!(
                "{} has {p:.1}% free, below the {floor}% floor",
                self.cfg.pool_root.display()
            ))),
            Ok(Ok(Err(e))) => Err(Fail::Storage(format!("cannot check the pool floor: {e}"))),
            _ => Err(Fail::Storage(
                "cannot check the pool floor: statvfs timed out".into(),
            )),
        }
    }

    /// Non-destroyed persistent sandboxes `who` sees, by the SHA-256 of the base they are pinned to.
    fn pins_by_sha(&self, who: &Principal) -> Result<BTreeMap<String, Vec<String>>, Fail> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in self.db().not_destroyed().map_err(Fail::Internal)? {
            let shown = r.persistent && who.sees(&r.id, &r.labels);
            if let Some(sha) = r.base_sha256.filter(|_| shown) {
                m.entry(sha).or_default().push(r.id);
            }
        }
        Ok(m)
    }

    /// `GET /v1/bases`: every installed base as before (`name`, `bytes`, `sha256`) plus the persistent sandboxes
    /// pinned to it (`pinned_by`) and, for one built from an OCI image, what it was built from (`source`); and
    /// `pinned_store`: every `.store` entry with its size, the bases that are it (`aliases`, by SHA-256) and its pins.
    /// The pins name only the sandboxes `who` sees.
    pub async fn bases_json(&self, who: &Principal) -> Result<Value, Fail> {
        let pins = self.pins_by_sha(who)?;
        let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut bases = vec![];
        for (name, path, bytes) in storage::list_bases(&self.cfg) {
            let sha = self.base_sha256(&path).await?;
            aliases.entry(sha.clone()).or_default().push(name.clone());
            let entry = json!({
                "name": name,
                "bytes": bytes,
                "sha256": sha,
                "pinned_by": pins.get(&sha).cloned().unwrap_or_default(),
            });
            bases.push(with_source(&self.cfg, &sha, entry));
        }
        let cfg = self.cfg.clone();
        let store = tokio::task::spawn_blocking(move || store_entries(&cfg))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
            .map_err(Fail::Internal)?;
        let pinned_store: Vec<Value> = store
            .into_iter()
            .map(|(sha, size)| {
                let entry = json!({
                    "sha256": sha,
                    "size_bytes": size,
                    "aliases": aliases.get(&sha).cloned().unwrap_or_default(),
                    "pinned_by": pins.get(&sha).cloned().unwrap_or_default(),
                });
                with_source(&self.cfg, &sha, entry)
            })
            .collect();
        Ok(json!({"bases": bases, "pinned_store": pinned_store}))
    }

    /// `DELETE /v1/bases/gc` (see the module docs): `{"removed": [sha256...], "freed_bytes", "kept"}`. Any doubt about
    /// what is live (an unreadable bases dir, state DB or warm store) refuses the whole GC.
    pub async fn gc_bases(&self) -> Result<Value, Fail> {
        let _held = self.base_lock.clone().lock_owned().await;
        let mut live: BTreeSet<String> = BTreeSet::new();
        // 1. Alias symlinks (whatever else they fail, a link naming `.store/<sha>.erofs` keeps it).
        match std::fs::read_dir(&self.cfg.bases_dir) {
            Ok(rd) => {
                for ent in rd {
                    let ent = ent.map_err(|e| Fail::Internal(format!("bases dir: {e}")))?;
                    let p = ent.path();
                    if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                        continue;
                    }
                    if let Some(sha) = std::fs::read_link(&p)
                        .ok()
                        .and_then(|t| storage::alias_target_sha(&t))
                    {
                        live.insert(sha);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Fail::Internal(format!("bases dir: {e}"))),
        }
        // 2. Every non-destroyed row, persistent or not.
        for r in self.db().not_destroyed().map_err(Fail::Internal)? {
            if let Some(sha) = r.base_sha256 {
                live.insert(sha);
            }
        }
        // 3. Every pin an operation still in flight holds (registered under `base_lock`, which is held here).
        live.extend(
            self.pending_base_pins
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .cloned(),
        );
        // 4. Every warm base's manifest.
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .list(cursor.as_deref(), 1000)
                .map_err(|e| Fail::Internal(format!("warm bases: {e}")))?;
            let Some(last) = page.last().map(|w| w.name.clone()) else {
                break;
            };
            live.extend(page.into_iter().map(|w| w.base_sha256));
            cursor = Some(last);
        }
        let cfg = self.cfg.clone();
        let (removed, freed, kept) = tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::MetadataExt;
            let dir = storage::store_dir(&cfg);
            let (mut removed, mut freed, mut kept) = (vec![], 0u64, 0usize);
            for (sha, _) in store_entries(&cfg)? {
                if live.contains(&sha) {
                    kept += 1;
                    continue;
                }
                let p = dir.join(format!("{sha}.erofs"));
                // Still the regular file it was listed as (never follow, never remove anything else).
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !m.is_file() {
                    continue;
                }
                match std::fs::remove_file(&p) {
                    Ok(()) => {
                        // Only a last link frees anything (a pin hard-linked to an installed base frees nothing).
                        if m.nlink() == 1 {
                            freed += m.len();
                        }
                        removed.push(sha);
                    }
                    Err(e) => return Err(format!("{}: {e}", p.display())),
                }
            }
            let swept = crate::base_build::sweep_meta(&cfg)?;
            if swept || !removed.is_empty() {
                fsync_dir(&dir)?;
            }
            Ok::<_, String>((removed, freed, kept))
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))?
        .map_err(Fail::Internal)?;
        if !removed.is_empty() {
            eprintln!(
                "home-sandboxd: base store GC removed {} entries ({freed} bytes freed), kept {kept}",
                removed.len()
            );
        }
        Ok(json!({"removed": removed, "freed_bytes": freed, "kept": kept}))
    }

    /// `POST /v1/sandboxes/{id}/export`: the body of a `tar.zst` of `/workspace` (or `path` inside it) of a running
    /// or stopped sandbox (see the module docs). Errors found before the first byte are statuses; later ones cut the
    /// body. `sel`: the caller's label selector ([`Self::within`]), asked again after every wait before the first read.
    pub async fn export(
        self: &Arc<Self>,
        id: &str,
        path: Option<&str>,
        sel: Option<&Selector>,
    ) -> Result<ExportBody, Fail> {
        let rel = upperfs::rel_components(path).map_err(|m| coded(400, ERR_INVALID_INPUT, m))?;
        let row = self.get(id)?;
        if !matches!(row.state.as_str(), "running" | "stopped") {
            return Err(not_exportable(&row));
        }
        let permit = self.syncs.clone().try_acquire_owned().map_err(|_| {
            Fail::Capacity(format!(
                "{} syncs or exports are already running; retry later",
                self.cfg.max_concurrent_syncs
            ))
        })?;
        self.check_pool_floor().await?;
        let cap = (u64::from(row.disk_gib) * GIB).min(self.cfg.sync_max_bytes);
        if row.state == "running" {
            let joined = rel
                .iter()
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect::<Vec<_>>()
                .join("/");
            Self::within(sel, &self.get(id)?)?;
            self.export_running(id, (!joined.is_empty()).then_some(joined), cap, permit)
                .await
        } else {
            self.export_stopped(id, rel, cap, permit, sel).await
        }
    }

    async fn export_running(
        self: &Arc<Self>,
        id: &str,
        path: Option<String>,
        cap: u64,
        permit: OwnedSemaphorePermit,
    ) -> Result<ExportBody, Fail> {
        let uds = self.agent_uds(id)?;
        let idle = Duration::from_secs(self.cfg.sync_idle_timeout_s);
        let total = Instant::now() + Duration::from_secs(self.cfg.sync_timeout_s);
        let mut conn = vsock::connect(&uds).await.map_err(Fail::Agent)?;
        match tokio::time::timeout(idle, write_msg(&mut conn, &Message::SyncStart { path })).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(Fail::Agent(e.to_string())),
            Err(_) => return Err(agent_timeout("the agent did not accept the export request")),
        }
        let too_large = move || {
            coded(
                413,
                ERR_TOO_LARGE,
                format!(
                    "the workspace tar exceeds {cap} bytes (min of the VM's disk and SBX_SYNC_MAX_BYTES); export a \
                     smaller path"
                ),
            )
        };
        // The first frame still decides the status (a bad path is a 400, not a cut body).
        let first = next_sync_frame(&mut conn, idle, total, &self.cfg).await?;
        if let SyncFrame::Chunk(c) = &first {
            if c.len() as u64 > cap {
                return Err(too_large());
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let (raw_tx, mut raw_rx) = mpsc::channel::<Raw>(4);
        let send_timeout = Duration::from_secs(self.cfg.client_send_timeout_s);
        let out = BodyWriter::new(tx.clone(), send_timeout, total);
        let fail = BodyFail {
            tx,
            rt: tokio::runtime::Handle::current(),
            timeout: send_timeout,
        };
        let me = self.clone();
        let sid = id.to_string();
        // The agent reader: the cap, the pool floor, the idle and total timeouts.
        tokio::spawn(async move {
            let mut frame: Result<SyncFrame, Fail> = Ok(first);
            let mut got: u64 = 0;
            let mut next_check = me.cfg.sync_check_every_bytes;
            loop {
                let raw = match frame {
                    Ok(SyncFrame::Chunk(c)) => {
                        got += c.len() as u64;
                        if got > cap {
                            Raw::Fail(too_large().to_string_lossy())
                        } else if got >= next_check {
                            next_check = got + me.cfg.sync_check_every_bytes;
                            match me.check_pool_floor().await {
                                Ok(()) => Raw::Data(c),
                                Err(f) => Raw::Fail(f.to_string_lossy()),
                            }
                        } else {
                            Raw::Data(c)
                        }
                    }
                    Ok(SyncFrame::Done(bytes)) if bytes == got => Raw::Done,
                    Ok(SyncFrame::Done(bytes)) => {
                        Raw::Fail(format!("export size mismatch: agent {bytes}, received {got}"))
                    }
                    Err(f) => Raw::Fail(f.to_string_lossy()),
                };
                let end = !matches!(raw, Raw::Data(_));
                if raw_tx.send(raw).await.is_err() || end {
                    break;
                }
                frame = next_sync_frame(&mut conn, idle, total, &me.cfg).await;
            }
        });
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let res = (|| -> Result<(), String> {
                let mut enc = zstd::stream::write::Encoder::new(out, EXPORT_ZSTD_LEVEL)
                    .map_err(|e| format!("zstd: {e}"))?;
                loop {
                    match raw_rx.blocking_recv() {
                        Some(Raw::Data(c)) => enc.write_all(&c).map_err(|e| e.to_string())?,
                        Some(Raw::Done) => break,
                        Some(Raw::Fail(m)) => return Err(m),
                        None => return Err("the export stream ended early".into()),
                    }
                }
                let mut w = enc.finish().map_err(|e| e.to_string())?;
                w.flush().map_err(|e| e.to_string())
            })();
            if let Err(m) = res {
                eprintln!("home-sandboxd: {sid}: export cut: {m}");
                fail.fail(m);
            }
        });
        Ok(rx)
    }

    async fn export_stopped(
        self: &Arc<Self>,
        id: &str,
        rel: Vec<Vec<u8>>,
        cap: u64,
        permit: OwnedSemaphorePermit,
        sel: Option<&Selector>,
    ) -> Result<ExportBody, Fail> {
        // The whole export, from the lock on, is over by `deadline` (P2-4).
        let deadline = Instant::now() + Duration::from_secs(self.cfg.sync_timeout_s);
        let guard = self.lock_sandbox(id).await;
        let row = self.get(id)?;
        Self::within(sel, &row)?;
        if row.state != "stopped" {
            return Err(not_exportable(&row));
        }
        let upper = storage::vm_dir(&self.cfg, id).join("upper.ext4");
        let file = upperfs::open_image(&upper).map_err(|e| {
            coded(
                409,
                ERR_NOT_EXPORTABLE,
                format!("sandbox {id} has no readable upper: {e}"),
            )
        })?;
        // A cut upper is read from a private, repaired clone, and an intact one from a private reflink clone where the
        // pool can make one (instant): either way the sandbox may go on (resume, stop, reap) without waiting for the
        // export. Otherwise the upper itself is read, under the lock, for at most the deadline.
        let (cfg, sid, up, flagged, counters) = (
            self.cfg.clone(),
            id.to_string(),
            upper.clone(),
            row.needs_fsck,
            self.fsck.clone(),
        );
        let cloned = tokio::task::spawn_blocking(move || {
            if let Some(why) = storage::upper_fsck_reason(&up, flagged) {
                repaired_clone(&cfg, &counters, &sid, &up, "export", why).map(Some)
            } else if storage::pool_can_reflink(&cfg) {
                private_clone(&cfg, &sid, &up, "export").map(Some)
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))??;
        let (file, guard) = match cloned {
            Some(f) => {
                drop(file);
                drop(guard);
                (f, None)
            }
            None => (file, Some(guard)),
        };
        let limits = Limits::new(cap, Some(deadline));
        let (tx, rx) = mpsc::channel(8);
        let send_timeout = Duration::from_secs(self.cfg.client_send_timeout_s);
        let out = BodyWriter::new(tx.clone(), send_timeout, deadline);
        let fail = BodyFail {
            tx,
            rt: tokio::runtime::Handle::current(),
            timeout: send_timeout,
        };
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), Fail>>();
        let sid = id.to_string();
        tokio::task::spawn_blocking(move || {
            let (permit, guard) = (permit, guard);
            // `Ext4` is `!Send`: it lives and dies on this thread. A first pass over the metadata only finds a bad path
            // or a tree over the caps while the status can still say so.
            let prep = (|| {
                let fs = upperfs::load(file)?;
                let start = upperfs::resolve(&fs, upperfs::WORKSPACE, &rel)?;
                upperfs::walk(&fs, &start, limits, &mut |_, _| Ok(()))?;
                Ok::<_, WalkError>((fs, start))
            })();
            let (fs, start) = match prep {
                Ok(v) => v,
                Err(e) => {
                    let _ = ready_tx.send(Err(walk_fail(e)));
                    return;
                }
            };
            if ready_tx.send(Ok(())).is_err() {
                return;
            }
            let res = (|| -> Result<upperfs::Tally, String> {
                let enc = zstd::stream::write::Encoder::new(out, EXPORT_ZSTD_LEVEL)
                    .map_err(|e| format!("zstd: {e}"))?;
                let (enc, t) = upperfs::write_tar(&fs, &start, limits, enc).map_err(|e| e.to_string())?;
                let mut w = enc.finish().map_err(|e| e.to_string())?;
                w.flush().map_err(|e| e.to_string())?;
                Ok(t)
            })();
            // The sandbox and the sync slot are free before the error frame waits on a client that may not read it.
            drop(guard);
            drop(permit);
            match res {
                Ok(t) => eprintln!(
                    "home-sandboxd: {sid}: exported {} files ({} bytes), {} dirs, {} symlinks from the stopped upper \
                     ({} special entries skipped)",
                    t.files, t.bytes, t.dirs, t.symlinks, t.skipped
                ),
                Err(m) => {
                    eprintln!("home-sandboxd: {sid}: export cut: {m}");
                    fail.fail(m);
                }
            }
        });
        match ready_rx.await {
            Ok(Ok(())) => Ok(rx),
            Ok(Err(f)) => Err(f),
            Err(_) => Err(Fail::Internal("the export ended before it started".into())),
        }
    }

    /// `POST /v1/sandboxes/{id}/rebase` (see the module docs). Runs in its own task: the locks it holds and a swap
    /// in progress never depend on the client staying. `sel`: the caller's label selector ([`Self::within`]).
    pub async fn rebase(
        self: &Arc<Self>,
        id: &str,
        target: &str,
        mode: RebaseMode,
        sel: Option<&Selector>,
    ) -> Result<Rebased, Fail> {
        if !storage::valid_image(target) {
            return Err(coded(
                400,
                ERR_INVALID_INPUT,
                format!("target_base {target:?} is not a valid base name"),
            ));
        }
        self.get(id)?; // unknown ids never get a lock entry
        let (me, id, target, sel) = (self.clone(), id.to_string(), target.to_string(), sel.cloned());
        tokio::spawn(async move { me.rebase_locked(&id, &target, mode, sel.as_ref()).await })
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
    }

    /// P2-5: register `sha` (just pinned) as a pending pin; the caller holds [`Self::base_lock`].
    pub(crate) fn hold_pending_pin(&self, sha: &str) -> PendingPin {
        *self
            .pending_base_pins
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(sha.to_string())
            .or_insert(0) += 1;
        PendingPin {
            pins: self.pending_base_pins.clone(),
            sha: sha.to_string(),
        }
    }

    async fn rebase_locked(
        self: &Arc<Self>,
        id: &str,
        target: &str,
        mode: RebaseMode,
        sel: Option<&Selector>,
    ) -> Result<Rebased, Fail> {
        // The copy is over by the deadline, however large or crafted the tree (P2-5).
        let deadline = Instant::now() + Duration::from_secs(self.cfg.sync_timeout_s);
        let _sandbox = self.lock_sandbox(id).await;
        let row = self.get(id)?;
        Self::within(sel, &row)?;
        if !row.persistent {
            return Err(coded(
                409,
                ERR_NOT_PERSISTENT,
                format!("sandbox {id} is not persistent: only a persistent sandbox can be rebased"),
            ));
        }
        if row.state != "stopped" {
            return Err(coded(
                409,
                ERR_MUST_BE_STOPPED,
                format!("sandbox {id} is {}: stop it before a rebase", row.state),
            ));
        }
        if storage::base_path(&self.cfg, target).is_none() {
            return Err(coded(
                404,
                ERR_BASE_NOT_FOUND,
                format!("base {target} is not installed"),
            ));
        }
        // The kept files may hold sign-ins where the base left behind has them, and the target's record knows nothing of
        // those: they stay on the sandbox's row. Not known, nothing is changed.
        let carried = self.carried_past(&row).await?;
        // `base_lock` only for the pin and its registration: the GC keeps a pending pin, so nothing else on the host
        // waits for the repair, copy or format below.
        let (sha, _pending) = {
            let _bases = self.base_lock.clone().lock_owned().await;
            let (sha, _) = self.pin_base_held(target).await?;
            let pending = self.hold_pending_pin(&sha);
            (sha, pending)
        };
        let previous_base = row.base_image().to_string();
        let previous_base_sha256 = row.base_sha256.clone();
        match mode {
            RebaseMode::InPlace => {
                self.check_upper(&row, FsckFor::Rebase).await?;
                let _bases = self.base_lock.clone().lock_owned().await;
                if !self
                    .db()
                    .rebase(id, target, &sha, &carried, false, None)
                    .map_err(Fail::Internal)?
                {
                    return Err(Fail::Conflict(format!("sandbox {id} changed during the rebase")));
                }
            }
            RebaseMode::WorkspaceOnly => {
                self.check_pool_floor().await?;
                let (me, sid, tgt, s) = (self.clone(), id.to_string(), target.to_string(), sha.clone());
                let to = (tgt, s, carried);
                tokio::task::spawn_blocking(move || {
                    me.rebase_workspace(
                        &sid,
                        &row,
                        (to.0.as_str(), to.1.as_str(), to.2.as_str()),
                        deadline,
                    )
                })
                .await
                .map_err(|e| Fail::Internal(e.to_string()))??;
            }
        }
        eprintln!(
            "home-sandboxd: {id}: rebased ({}) from {previous_base} ({}) onto {target} ({sha})",
            mode.as_str(),
            previous_base_sha256.as_deref().unwrap_or("unknown sha256"),
        );
        Ok(Rebased {
            row: self.get(id)?,
            mode,
            previous_base,
            previous_base_sha256,
        })
    }

    /// The file of the very base `sha`, never just the one that has its `name` now: the store's, which is named by its
    /// hash, else the installed one while it is the very same image.
    pub(crate) async fn base_file_of(&self, sha: &str, name: &str) -> Result<Option<PathBuf>, Fail> {
        if let Some(p) = storage::store_base_path(&self.cfg, sha) {
            return Ok(Some(p));
        }
        match storage::base_path(&self.cfg, name) {
            Some(p) if self.base_sha256(&p).await? == sha => Ok(Some(p)),
            _ => Ok(None),
        }
    }

    /// What `row`'s files carry once it leaves its base, as its row keeps it: what they carried already, and what that
    /// base has on record; `409` when that is not known.
    async fn carried_past(&self, row: &Row) -> Result<String, Fail> {
        use crate::base_build::{carried_from_row, carried_to_row, scrub_targets_of, union};
        let refused = |e: String| Fail::Conflict(format!("sandbox {} cannot be rebased: {e}", row.id));
        let sha = row
            .base_sha256
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| refused("the base it is on was never recorded".into()))?;
        let file = self.base_file_of(sha, row.base_image()).await?;
        let old = carried_from_row(&row.scrub_targets).map_err(refused)?;
        let left = scrub_targets_of(&self.cfg, sha, file.as_deref()).map_err(refused)?;
        union(old, left).and_then(|t| carried_to_row(&t)).map_err(refused)
    }

    /// The blocking part of a `workspace_only` rebase, under the caller's sandbox lock and with `sha` a pending pin:
    /// copy, format, check (by `deadline`), swap, commit (under [`Self::base_lock`]). `to`: the target base, its `sha`,
    /// and the row's new `scrub_targets`.
    fn rebase_workspace(
        &self,
        id: &str,
        row: &Row,
        (target, sha, carried): (&str, &str, &str),
        deadline: Instant,
    ) -> Result<(), Fail> {
        let cfg = &self.cfg;
        let dir = storage::vm_dir(cfg, id);
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err(Fail::Internal(format!("{} is not a directory", dir.display())));
        }
        let (upper, new, bak) = (
            dir.join("upper.ext4"),
            dir.join("upper.ext4.new"),
            dir.join("upper.ext4.bak"),
        );
        let src = if let Some(why) = storage::upper_fsck_reason(&upper, row.needs_fsck) {
            repaired_clone(cfg, &self.fsck, id, &upper, "rebase", why)?
        } else {
            upperfs::open_image(&upper)
                .map_err(|e| Fail::Conflict(format!("sandbox {id} has no readable upper: {e}")))?
        };
        let cap = u64::from(row.disk_gib) * GIB;
        let limits = Limits::new(cap, Some(deadline));
        let timed_out = || {
            Fail::Conflict(format!(
                "copying the workspace into a fresh upper took longer than {} s (SBX_SYNC_TIMEOUT_S): nothing was \
                 changed; rebase in_place instead",
                cfg.sync_timeout_s
            ))
        };
        let rebase_walk_fail = |e: WalkError| {
            match e {
            WalkError::TooLarge(m) => Fail::Storage(format!(
                "the workspace does not fit a fresh {cap}-byte upper: {m}"
            )),
            WalkError::TooDeep(m) => Fail::Conflict(format!(
                "the workspace cannot be copied into a fresh upper: {m}: nothing was changed; rebase in_place instead"
            )),
            WalkError::TimedOut(_) => timed_out(),
            e => walk_fail(e),
        }
        };
        let fs = upperfs::load(src).map_err(rebase_walk_fail)?;
        let start = upperfs::resolve(&fs, upperfs::WORKSPACE, &[]).map_err(rebase_walk_fail)?;
        let tally = upperfs::walk(&fs, &start, limits, &mut |_, _| Ok(())).map_err(rebase_walk_fail)?;
        // Room for the copy and the new upper (the staging copy goes before the old upper's backup does), with the
        // floor still kept.
        let d = self
            .probe
            .disk(&cfg.pool_root)
            .map_err(|e| Fail::Storage(format!("cannot check the pool: {e}")))?;
        let floor = (d.total_bytes as f64 * cfg.disk_floor_pct / 100.0) as u64;
        let need = tally
            .bytes
            .saturating_mul(2)
            .saturating_add(REBASE_HEADROOM)
            .saturating_add(floor);
        if d.free_bytes < need {
            return Err(Fail::Storage(format!(
                "a rebase of {} workspace bytes needs {need} free bytes (the pool floor included); {} are free",
                tally.bytes, d.free_bytes
            )));
        }
        let staging = StagingDir::create(&cfg.spool_dir, id).map_err(Fail::Internal)?;
        let root = staging.0.join("root");
        {
            use std::os::unix::fs::DirBuilderExt;
            // The guest's upper layout (`sbx-init` makes the same with `mkdir -p` when they are missing).
            for d in ["", "upper", "work", "docker", "containerd"] {
                let p = root.join(d);
                std::fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&p)
                    .map_err(|e| Fail::Internal(format!("{}: {e}", p.display())))?;
            }
        }
        // `/upper/workspace` keeps its own owner, mode and mtime; when the old upper has none, the new one has none
        // either (the base's `/workspace` shows through, as before).
        let copied = upperfs::copy_tree(&fs, &start, &root.join("upper/workspace"), limits, euid_is_root())
            .map_err(rebase_walk_fail)?;
        drop(fs);
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        match std::fs::symlink_metadata(&new) {
            Ok(_) => {
                std::fs::remove_file(&new).map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Fail::Internal(format!("{}: {e}", new.display()))),
        }
        let mut new_guard = RemoveFile(Some(new.clone()));
        {
            use std::os::unix::fs::OpenOptionsExt;
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&new)
                .map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?;
            f.set_len(cap)
                .map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?;
        }
        let (r, n) = (
            root.to_string_lossy().into_owned(),
            new.to_string_lossy().into_owned(),
        );
        self.runner
            .run(&[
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
                "-d",
                &r,
                &n,
            ])
            .map_err(Fail::Internal)?;
        drop(staging);
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&new)
                .map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?;
            if euid_is_root() {
                std::os::unix::fs::fchown(&f, Some(0), Some(0))
                    .map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?;
            }
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .and_then(|()| f.sync_all())
                .map_err(|e| Fail::Internal(format!("{}: {e}", new.display())))?;
        }
        let run = storage::fsck_clone(
            &cfg.e2fsck_bin,
            &new,
            storage::UserPolicy::for_daemon(cfg.fsck_uid()),
            Duration::from_secs(cfg.fsck_timeout_s),
        )
        .map_err(|e| Fail::Internal(format!("the new upper failed its e2fsck: {e}")))?;
        // Step 4 round 2 M1: with the marker there, a restart takes any `.bak` for this rebase's old upper and puts it
        // back over `upper.ext4`. One left by an older rebase (its post-commit unlink failed) is an older upper, so it
        // goes, durably, before the marker exists; a rebase that cannot remove it (a directory, an I/O error) is
        // refused with nothing changed.
        let stale = remove_if_present(&bak).and_then(|gone| if gone { fsync_dir(&dir) } else { Ok(()) });
        if let Err(e) = stale {
            return Err(Fail::Internal(format!(
                "the stale upper backup of an earlier rebase cannot be removed ({e}): nothing was changed"
            )));
        }
        // The swap: the old upper stays as `.bak` until the row is committed, and the marker (on disk first) tells a
        // restart that it is not yet (M1).
        RebaseMarker {
            previous_base: row.base_image().to_string(),
            previous_base_sha256: row.base_sha256.clone(),
            target_base: target.to_string(),
            target_base_sha256: sha.to_string(),
        }
        .write(&dir)
        .map_err(Fail::Internal)?;
        #[cfg(test)]
        if CRASH_BEFORE_SWAP.lock().unwrap().iter().any(|x| x == id) {
            return Err(Fail::Internal(
                "test: died between the marker and the swap".into(),
            ));
        }
        if let Err(e) = std::fs::rename(&upper, &bak) {
            if let Err(m) = RebaseMarker::remove(&dir) {
                eprintln!("home-sandboxd: {id}: {m} (the startup reconcile removes it)");
            }
            return Err(Fail::Internal(format!("rename {}: {e}", upper.display())));
        }
        let restore = |why: String| -> Fail {
            match std::fs::rename(&bak, &upper)
                .map_err(|e| e.to_string())
                .and_then(|()| fsync_dir(&dir))
                .and_then(|()| RebaseMarker::remove(&dir))
            {
                Ok(()) => eprintln!("home-sandboxd: {id}: rebase failed ({why}): the old upper is back"),
                Err(e) => eprintln!(
                    "home-sandboxd: {id}: rebase failed ({why}) and restoring {} failed: {e} (the startup reconcile \
                     restores it)",
                    bak.display()
                ),
            }
            Fail::Internal(why)
        };
        if let Err(e) = std::fs::rename(&new, &upper) {
            return Err(restore(format!("rename {}: {e}", new.display())));
        }
        new_guard.disarm();
        if let Err(e) = fsync_dir(&dir) {
            return Err(restore(e));
        }
        #[cfg(test)]
        if FAIL_AFTER_SWAP.lock().unwrap().iter().any(|x| x == id) {
            return Err(restore("test: forced failure after the swap".into()));
        }
        #[cfg(test)]
        if CRASH_AFTER_SWAP.lock().unwrap().iter().any(|x| x == id) {
            return Err(Fail::Internal("test: died after the swap".into()));
        }
        let alloc = {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&upper)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.blocks().saturating_mul(512))
        };
        let committed = {
            // The row's commit under `base_lock` (P2-5: only this, not the I/O above; a blocking thread may wait).
            let _bases = self.base_lock.blocking_lock();
            self.db().rebase(id, target, sha, carried, true, alloc)
        };
        match committed {
            Ok(true) => {}
            Ok(false) => return Err(restore(format!("sandbox {id} changed during the rebase"))),
            Err(e) => return Err(restore(e)),
        }
        if let Err(e) = RebaseMarker::remove(&dir) {
            // Committed: the startup reconcile sees the row on the target and keeps the new upper.
            eprintln!("home-sandboxd: {id}: {e}");
        }
        if let Err(e) = std::fs::remove_file(&bak)
            .map_err(|e| e.to_string())
            .and_then(|()| fsync_dir(&dir))
        {
            // Committed: a `.bak` left over is removed by the startup reconcile.
            eprintln!("home-sandboxd: {id}: removing {}: {e}", bak.display());
        }
        eprintln!(
            "home-sandboxd: {id}: new upper from {} files ({} bytes), {} dirs, {} symlinks of /workspace ({} special \
             entries skipped); e2fsck exited {}",
            copied.files, copied.bytes, copied.dirs, copied.symlinks, copied.skipped, run.code
        );
        Ok(())
    }
}

/// `entry` with what image `sha` was built from (`source`), when that is on record.
fn with_source(cfg: &crate::config::Config, sha: &str, mut entry: Value) -> Value {
    if let Some(s) = crate::base_build::source_of(cfg, sha) {
        entry["source"] = json!(s);
    }
    entry
}

fn not_exportable(row: &Row) -> Fail {
    coded(
        409,
        ERR_NOT_EXPORTABLE,
        format!(
            "sandbox {} is {}: only a running or stopped sandbox can be exported",
            row.id, row.state
        ),
    )
}

fn agent_timeout(m: impl Into<String>) -> Fail {
    coded(504, "agent_timeout", m)
}

/// P2-4: a private clone of `upper` in the spool dir (an instant reflink where the pool can make one), opened
/// `O_NOFOLLOW` and already unlinked (nothing is left behind however the reader ends). The upper itself is never
/// written.
fn private_clone(
    cfg: &crate::config::Config,
    id: &str,
    upper: &Path,
    what: &str,
) -> Result<std::fs::File, Fail> {
    std::fs::create_dir_all(&cfg.spool_dir).map_err(|e| Fail::Internal(format!("spool dir: {e}")))?;
    let clone = cfg
        .spool_dir
        .join(format!(".{what}-{id}-{}.ext4", &storage::new_id()[4..]));
    let _rm = RemoveFile(Some(clone.clone()));
    storage::clone_file(upper, &clone).map_err(Fail::Internal)?;
    upperfs::open_image(&clone).map_err(Fail::Internal)
}

/// A private clone of `upper` in the spool dir, repaired by the unprivileged `e2fsck` ([`storage::fsck_clone`]), opened
/// `O_NOFOLLOW` and already unlinked (nothing is left behind however the reader ends). `409 upper_corrupt` when the
/// clone cannot be repaired; the upper itself is never written.
fn repaired_clone(
    cfg: &crate::config::Config,
    counters: &storage::FsckCounters,
    id: &str,
    upper: &Path,
    what: &str,
    why: storage::FsckReason,
) -> Result<std::fs::File, Fail> {
    std::fs::create_dir_all(&cfg.spool_dir).map_err(|e| Fail::Internal(format!("spool dir: {e}")))?;
    let clone = cfg
        .spool_dir
        .join(format!(".{what}-{id}-{}.ext4", &storage::new_id()[4..]));
    let _rm = RemoveFile(Some(clone.clone()));
    storage::clone_file(upper, &clone).map_err(Fail::Internal)?;
    let run = storage::fsck_clone(
        &cfg.e2fsck_bin,
        &clone,
        storage::UserPolicy::for_daemon(cfg.fsck_uid()),
        Duration::from_secs(cfg.fsck_timeout_s),
    );
    counters.record(&run);
    let why = why.as_str();
    let run = run.map_err(|e| {
        eprintln!(
            "home-sandboxd: {id}: e2fsck ({why}) of a private upper clone for {what} failed: {e}: upper kept as it is"
        );
        coded(409, ERR_UPPER_CORRUPT, e.to_string())
    })?;
    eprintln!(
        "home-sandboxd: {id}: e2fsck ({why}) of a private upper clone for {what} exited {}",
        run.code
    );
    upperfs::open_image(&clone).map_err(Fail::Internal)
}

/// The next frame of a guest sync stream, within the idle and total timeouts.
pub(crate) async fn next_sync_frame(
    conn: &mut tokio::net::UnixStream,
    idle: Duration,
    total: Instant,
    cfg: &crate::config::Config,
) -> Result<SyncFrame, Fail> {
    let until = tokio::time::Instant::from_std((Instant::now() + idle).min(total));
    let msg = match tokio::time::timeout_at(until, read_msg(conn)).await {
        Ok(r) => r.map_err(|e| Fail::Agent(e.to_string()))?,
        Err(_) if Instant::now() >= total => {
            return Err(agent_timeout(format!(
                "export took longer than {} s",
                cfg.sync_timeout_s
            )))
        }
        Err(_) => {
            return Err(agent_timeout(format!(
                "the agent sent nothing for {} s",
                cfg.sync_idle_timeout_s
            )))
        }
    };
    match msg {
        Message::SyncChunk(c) => Ok(SyncFrame::Chunk(c)),
        Message::SyncDone { bytes } => Ok(SyncFrame::Done(bytes)),
        Message::Error { code, message } if code == "bad_path" => Err(coded(400, ERR_INVALID_INPUT, message)),
        Message::Error { message, .. } => Err(Fail::Agent(message)),
        other => Err(Fail::Agent(format!("unexpected frame {other:?}"))),
    }
}

trait FailText {
    fn to_string_lossy(&self) -> String;
}

impl FailText for Fail {
    /// The message a cut export body carries.
    fn to_string_lossy(&self) -> String {
        match self {
            Fail::BadRequest(m)
            | Fail::NotFound(m)
            | Fail::Conflict(m)
            | Fail::Capacity(m)
            | Fail::Storage(m)
            | Fail::Agent(m)
            | Fail::Internal(m)
            | Fail::Coded(_, _, m)
            | Fail::Detailed(_, _, m, _) => m.clone(),
            Fail::Quota { message, .. } => message.clone(),
        }
    }
}
