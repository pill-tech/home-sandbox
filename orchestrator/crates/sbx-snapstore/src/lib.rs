//! sbx-snapstore: the content-addressed cold store behind warm bases (Phase 3, layer 5 of the snapshot pipeline).
//!
//! A sparse `upper.ext4` is read extent by extent ([`sparse`]); holes and all-zero 4 KiB blocks become `Hole`
//! extents, the rest is cut by a deterministic FastCDC ([`cdc`], 16/64/256 KiB), and every chunk is stored once,
//! addressed by its SHA-256 and compressed with zstd (`level` 1..=19, default 15; libzstd is compiled in, no shared
//! library). Layout under the root (`/srv/sandbox/@snapshots-cold`, forced to `0700`):
//!
//! ```text
//! .lock                         exclusive flock held for the store's lifetime (one daemon per store)
//! chunks/<2 hex>/<64 hex>.zst   one compressed chunk (temp file + fsync + no-clobber link, never rewritten)
//! manifests/<name>.json         the warm base: extents in order (temp + fsync + rename)
//! index.db                      SQLite: `warm_bases` (sizes, saved_at, last_used_at) and `chunks` (refcounts)
//! ```
//!
//! Manifests are the truth: [`Store::open`] drops index rows without a manifest, re-indexes manifests without a
//! row, and rebuilds `chunks` (how many manifests reference each chunk, each counted once per manifest) from the
//! manifests. Every commit, replace and delete updates the refcounts in the same SQLite transaction as its row, so
//! a delete, a replace, an eviction or a failed save collects only the chunks *it* released whose refcount reached
//! zero (`O(chunks of that manifest)`), never the whole store; the full sweep ([`Store::gc`]) runs at startup.
//!
//! A save pins every chunk it references *before* it checks whether the chunk exists, and keeps the pins until its
//! manifest is committed; a chunk is unlinked only while holding the pin lock, only when it is unpinned and its
//! refcount (re-read under that lock) is zero. A restore pins its warm base's name and, under the commit lock, reads
//! its manifest once and pins its chunks ([`Store::pin_manifest`]): a replace or delete of a pinned name is `Busy`,
//! and the restore writes exactly the manifest it checked. Restore verifies every chunk's `raw_len` and SHA-256.

pub mod cdc;
pub mod sparse;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Instant;

pub const SCHEMA: u32 = 1;
pub const DEFAULT_LEVEL: i32 = 15;

/// Clamp a configured zstd level to `1..=19`.
pub fn clamp_level(l: i32) -> i32 {
    l.clamp(1, 19)
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Warm base names share the base image grammar: `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// What a file occupies on the pool: its allocated blocks (Btrfs rounds to 4 KiB), or its length when that is
/// larger (small files stored inline in metadata report no blocks).
pub fn disk_size(m: &fs::Metadata) -> u64 {
    (m.blocks() * 512).max(m.len())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Extent {
    Hole(u64),
    Chunk { sha256: String, raw_len: u32 },
}

/// What an isolation pass must scrub on a disk besides what every home holds, kept with that disk: it says what earlier
/// bases of the disk's sandbox had, which its present base knows nothing about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubTargets {
    /// Directories commands had for their home.
    #[serde(default)]
    pub homes: Vec<String>,
    /// Sign-ins outside a home.
    #[serde(default)]
    pub cred_paths: Vec<String>,
    /// The table of such places that all of those bases were looked through with, the oldest of theirs; 0: not known.
    /// A daemon with a newer table knows places that are not in these lists.
    #[serde(default)]
    pub cred_table_version: u32,
}

impl ScrubTargets {
    /// Whether it names no place, whatever the version: no base the disk was on had one.
    pub fn is_empty(&self) -> bool {
        self.homes.is_empty() && self.cred_paths.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub name: String,
    pub base_image: String,
    pub base_sha256: String,
    /// Apparent size of the upper disk (its `disk_gib` cap).
    pub logical_bytes: u64,
    /// Bytes the upper occupied on the pool when it was saved (`st_blocks * 512`).
    pub allocated_bytes: u64,
    /// Bytes of non-zero data in it (what the chunks hold, before compression and dedup).
    #[serde(default)]
    pub data_bytes: u64,
    /// Compressed bytes of the distinct chunks this manifest references (shared ones included).
    pub compressed_bytes: u64,
    pub unique_chunks: u64,
    pub total_chunks: u64,
    #[serde(default)]
    pub zstd_level: i32,
    #[serde(default)]
    pub saved_at: i64,
    /// Absent in a manifest from before it was kept: nothing.
    #[serde(default, skip_serializing_if = "ScrubTargets::is_empty")]
    pub scrub_targets: ScrubTargets,
    pub extents: Vec<Extent>,
}

impl Manifest {
    pub fn chunk_hashes(&self) -> impl Iterator<Item = &str> {
        self.extents.iter().filter_map(|e| match e {
            Extent::Chunk { sha256, .. } => Some(sha256.as_str()),
            Extent::Hole(_) => None,
        })
    }

    /// Every chunk it references, once.
    fn distinct(&self) -> Result<Vec<Hash>, SnapError> {
        let mut seen = HashSet::new();
        let mut v = vec![];
        for h in self.chunk_hashes() {
            let h = unhex(h).ok_or_else(|| SnapError::Corrupt(format!("{}: bad chunk id {h}", self.name)))?;
            if seen.insert(h) {
                v.push(h);
            }
        }
        Ok(v)
    }
}

/// One `warm_bases` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WarmBase {
    pub name: String,
    pub base_image: String,
    pub base_sha256: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub compressed_bytes: u64,
    pub saved_at: i64,
    pub last_used_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SnapError {
    BadName(String),
    Exists(String),
    NotFound(String),
    /// This snapshot alone would exceed the budget (`need`, `budget` in compressed bytes).
    TooLarge {
        need: u64,
        budget: u64,
    },
    /// A caller's check (the pool floor) stopped the save.
    Aborted(String),
    /// The warm base is being restored (replace and delete wait for it), or the store is held by another process.
    Busy(String),
    Corrupt(String),
    Io(String),
}

impl fmt::Display for SnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapError::BadName(n) => write!(f, "bad warm base name {n:?}: must match [a-z0-9][a-z0-9._-]{{0,63}}"),
            SnapError::Exists(n) => write!(f, "warm base {n} already exists"),
            SnapError::NotFound(n) => write!(f, "no warm base {n}"),
            SnapError::TooLarge { need, budget } => write!(
                f,
                "the snapshot needs more than {need} compressed bytes, over the whole snapshot budget of {budget} bytes"
            ),
            SnapError::Aborted(m) => write!(f, "snapshot aborted: {m}"),
            SnapError::Busy(m) => write!(f, "busy: {m}"),
            SnapError::Corrupt(m) => write!(f, "corrupt snapshot store: {m}"),
            SnapError::Io(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SnapError {}

fn ioe(ctx: impl fmt::Display) -> impl FnOnce(io::Error) -> SnapError {
    move |e| SnapError::Io(format!("{ctx}: {e}"))
}

fn dbe(e: rusqlite::Error) -> SnapError {
    SnapError::Io(format!("snapshot index: {e}"))
}

type Hash = [u8; 32];

fn hex(h: &Hash) -> String {
    let mut s = String::with_capacity(64);
    for b in h {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn unhex(s: &str) -> Option<Hash> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut h = [0u8; 32];
    for (i, b) in h.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(h)
}

#[derive(Default)]
struct Pins {
    chunks: HashMap<Hash, usize>,
    names: HashMap<String, usize>,
}

/// Chunk pins held by one save; released on drop.
pub struct ChunkPins<'a> {
    store: &'a Store,
    hashes: Vec<Hash>,
}

impl ChunkPins<'_> {
    fn add(&mut self, h: Hash) {
        *self.store.pins().chunks.entry(h).or_default() += 1;
        self.hashes.push(h);
    }
}

impl Drop for ChunkPins<'_> {
    fn drop(&mut self) {
        self.store.unpin_chunks(&self.hashes);
    }
}

/// A warm base pinned against eviction, replace and delete (an in-flight restore); released on drop.
pub struct NamePin {
    store: Arc<Store>,
    name: String,
}

impl Drop for NamePin {
    fn drop(&mut self) {
        let mut p = self.store.pins();
        if let Some(c) = p.names.get_mut(&self.name) {
            *c -= 1;
            if *c == 0 {
                p.names.remove(&self.name);
            }
        }
    }
}

/// A warm base's manifest, read once, with its name and every chunk it references pinned until drop: what a restore
/// checks is exactly what it writes, and nothing it needs can be collected meanwhile.
pub struct PinnedManifest {
    pub manifest: Manifest,
    _name: NamePin,
    store: Arc<Store>,
    hashes: Vec<Hash>,
}

impl Drop for PinnedManifest {
    fn drop(&mut self) {
        self.store.unpin_chunks(&self.hashes);
    }
}

pub struct SaveOpts<'a> {
    pub name: &'a str,
    pub base_image: &'a str,
    pub base_sha256: &'a str,
    /// Kept in the manifest as it is.
    pub scrub_targets: ScrubTargets,
    pub level: i32,
    /// Refuse (`TooLarge`) once this snapshot's compressed bytes would exceed it.
    pub max_compressed: Option<u64>,
    /// Called about every 256 MiB of input; an `Err` aborts the save (the pool floor).
    pub check: Option<&'a (dyn Fn() -> Result<(), String> + Sync)>,
    /// Compression threads (0: one per CPU, at most 8).
    pub threads: usize,
    /// Replace an existing warm base of the same name (its manifest is swapped atomically at commit and the chunks
    /// only it used are collected right after). `Busy` while the name is pinned by a restore. Without it an existing
    /// name is `Exists`.
    pub replace: bool,
    /// Called once, right before the commit (every chunk is written by then): an `Err` fails the save, and what an `Ok`
    /// holds (a lock of the caller's, say) is kept until the manifest is in place.
    pub commit_guard: Option<&'a (dyn Fn() -> Result<Box<dyn std::any::Any>, SnapError> + Sync)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SaveStats {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub data_bytes: u64,
    /// Compressed bytes of every distinct chunk the manifest references.
    pub compressed_bytes: u64,
    /// Compressed bytes this save actually wrote (chunks that were not in the store yet).
    pub new_bytes: u64,
    pub new_chunks: u64,
    pub unique_chunks: u64,
    pub total_chunks: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RestoreStats {
    pub logical_bytes: u64,
    pub data_bytes: u64,
    pub chunks: u64,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GcStats {
    pub removed_chunks: u64,
    pub freed_bytes: u64,
    pub removed_temp: u64,
}

pub struct Store {
    root: PathBuf,
    db: Mutex<Connection>,
    pins: Mutex<Pins>,
    /// Serialises commits, deletes, eviction, restore pinning and the startup sweep (saves and restores do their
    /// heavy work outside it; collecting released chunks needs only the pin lock).
    commit: Mutex<()>,
    /// Bytes the chunk files occupy on the pool ([`disk_size`]; temp files excluded).
    used: AtomicU64,
    /// A refcount update failed after its manifest was published: no chunk is collected until the next open
    /// rebuilds the refcounts from the manifests (a leak, never a lost chunk).
    poisoned: AtomicBool,
    /// Exclusive `flock` on `<root>/.lock` (m5): released when the store is dropped.
    _lock: File,
}

fn fsync_dir(p: &Path) -> Result<(), SnapError> {
    File::open(p).and_then(|f| f.sync_all()).map_err(ioe(p.display()))
}

/// A per-candidate hook of `collect` (tests only).
#[cfg(test)]
type CollectHook = Option<Box<dyn FnMut(usize)>>;

#[cfg(test)]
thread_local! {
    /// Test hook: the next commit's post-rename fsync of `manifests/` fails (P2-A).
    static FAIL_MANIFEST_DIR_FSYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test hook: runs once on the saving thread after chunking, right before the commit lock is taken (m-D).
    static BEFORE_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Test hook: runs on the collecting thread before each candidate of `collect` (#71 m-G), with its index.
    static DURING_COLLECT: std::cell::RefCell<CollectHook> = const { std::cell::RefCell::new(None) };
}

/// The fsync of `manifests/` after a commit's rename (a test can make it fail).
fn fsync_manifest_dir(p: &Path) -> Result<(), SnapError> {
    #[cfg(test)]
    if FAIL_MANIFEST_DIR_FSYNC.with(|f| f.replace(false)) {
        return Err(SnapError::Io(format!("{}: injected fsync failure", p.display())));
    }
    fsync_dir(p)
}

fn tmp_suffix() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}.{}.{}",
        std::process::id(),
        t,
        N.fetch_add(1, Ordering::Relaxed)
    )
}

const INC_CHUNK: &str = "INSERT INTO chunks (sha256, bytes, refcount) VALUES (?1, ?2, 1)
     ON CONFLICT(sha256) DO UPDATE SET refcount = refcount + 1, bytes = MAX(bytes, ?2)";
const DEC_CHUNK: &str = "UPDATE chunks SET refcount = refcount - 1 WHERE sha256 = ?1";

fn upsert_row(c: &Connection, m: &Manifest) -> Result<(), SnapError> {
    c.execute(
        "INSERT INTO warm_bases (name, base_image, base_sha256, logical_bytes, allocated_bytes,
           compressed_bytes, saved_at, last_used_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?7)
         ON CONFLICT(name) DO UPDATE SET base_image=?2, base_sha256=?3, logical_bytes=?4, allocated_bytes=?5,
           compressed_bytes=?6, saved_at=?7, last_used_at=?7",
        params![
            m.name,
            m.base_image,
            m.base_sha256,
            m.logical_bytes as i64,
            m.allocated_bytes as i64,
            m.compressed_bytes as i64,
            m.saved_at
        ],
    )
    .map_err(dbe)?;
    Ok(())
}

impl Store {
    /// Open (and create) the store at `root`: force the root to `0700`, take the exclusive lock, reconcile the
    /// index with the manifests, rebuild the chunk refcounts, and size the chunk set.
    pub fn open(root: &Path) -> Result<Arc<Store>, SnapError> {
        fs::create_dir_all(root).map_err(ioe(root.display()))?;
        // m4: chunk hashes and warm base names are nobody else's business (zot and every VM uid traverse the pool).
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .map_err(ioe(format!("chmod 0700 {}", root.display())))?;
        let lp = root.join(".lock");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lp)
            .map_err(ioe(lp.display()))?;
        // SAFETY: flock on an fd we own.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                SnapError::Busy(format!("{} is in use by another process", root.display()))
            } else {
                SnapError::Io(format!("flock {}: {e}", lp.display()))
            });
        }
        for d in ["chunks", "manifests"] {
            fs::create_dir_all(root.join(d)).map_err(ioe(root.join(d).display()))?;
        }
        let conn = Connection::open(root.join("index.db")).map_err(dbe)?;
        conn.pragma_update(None, "journal_mode", "WAL").map_err(dbe)?;
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(dbe)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(dbe)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS warm_bases (
                name TEXT PRIMARY KEY,
                base_image TEXT NOT NULL,
                base_sha256 TEXT NOT NULL,
                logical_bytes INTEGER NOT NULL,
                allocated_bytes INTEGER NOT NULL,
                compressed_bytes INTEGER NOT NULL,
                saved_at INTEGER NOT NULL,
                last_used_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS warm_bases_lru ON warm_bases(last_used_at, name);
            CREATE TABLE IF NOT EXISTS chunks (
                sha256 TEXT PRIMARY KEY,
                bytes INTEGER NOT NULL,
                refcount INTEGER NOT NULL
            );",
        )
        .map_err(dbe)?;
        let s = Store {
            root: root.to_path_buf(),
            db: Mutex::new(conn),
            pins: Mutex::new(Pins::default()),
            commit: Mutex::new(()),
            used: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            _lock: lock,
        };
        s.reconcile()?;
        Ok(Arc::new(s))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn pins(&self) -> MutexGuard<'_, Pins> {
        self.pins.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn commit_lock(&self) -> MutexGuard<'_, ()> {
        self.commit.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn unpin_chunks(&self, hashes: &[Hash]) {
        let mut p = self.pins();
        for h in hashes {
            if let Some(c) = p.chunks.get_mut(h) {
                *c -= 1;
                if *c == 0 {
                    p.chunks.remove(h);
                }
            }
        }
    }

    fn sub_used(&self, n: u64) {
        let mut cur = self.used.load(Ordering::SeqCst);
        while let Err(v) =
            self.used
                .compare_exchange_weak(cur, cur.saturating_sub(n), Ordering::SeqCst, Ordering::SeqCst)
        {
            cur = v;
        }
    }

    /// Bytes the stored chunks occupy on the pool.
    pub fn used_bytes(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    pub fn chunk_path(&self, h: &str) -> PathBuf {
        self.root.join("chunks").join(&h[..2]).join(format!("{h}.zst"))
    }

    fn manifest_path(&self, name: &str) -> PathBuf {
        self.root.join("manifests").join(format!("{name}.json"))
    }

    pub fn read_manifest(&self, name: &str) -> Result<Manifest, SnapError> {
        if !valid_name(name) {
            return Err(SnapError::BadName(name.into()));
        }
        let p = self.manifest_path(name);
        let b = match fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(SnapError::NotFound(name.into())),
            Err(e) => return Err(SnapError::Io(format!("{}: {e}", p.display()))),
        };
        let m: Manifest =
            serde_json::from_slice(&b).map_err(|e| SnapError::Corrupt(format!("{}: {e}", p.display())))?;
        if m.schema != SCHEMA || m.name != name {
            return Err(SnapError::Corrupt(format!(
                "{}: schema {} name {:?}",
                p.display(),
                m.schema,
                m.name
            )));
        }
        // Every chunk id must be a well-formed hash, or neither refcounts nor restore can use it.
        m.distinct()?;
        Ok(m)
    }

    fn manifest_names(&self) -> Result<Vec<String>, SnapError> {
        let dir = self.root.join("manifests");
        let mut v = vec![];
        for e in fs::read_dir(&dir).map_err(ioe(dir.display()))?.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = n.strip_suffix(".json") {
                if valid_name(stem) {
                    v.push(stem.to_string());
                }
            }
        }
        v.sort();
        Ok(v)
    }

    /// Startup: index rows follow the manifests, a manifest that does not parse (`Corrupt`) is set aside, and the
    /// `chunks` refcounts and `used` are rebuilt from the manifests and the chunk files. An I/O error is returned as
    /// it is (m5): nothing is set aside and the caller never sweeps on a half-read store.
    fn reconcile(&self) -> Result<(), SnapError> {
        let names: HashSet<String> = self.manifest_names()?.into_iter().collect();
        let mut db = self.db();
        let tx = db.transaction().map_err(dbe)?;
        let rows: Vec<String> = {
            let mut st = tx.prepare("SELECT name FROM warm_bases").map_err(dbe)?;
            let it = st.query_map([], |r| r.get(0)).map_err(dbe)?;
            it.collect::<rusqlite::Result<Vec<String>>>().map_err(dbe)?
        };
        for r in &rows {
            if !names.contains(r) {
                eprintln!("sbx-snapstore: index row {r} has no manifest: dropped");
                tx.execute("DELETE FROM warm_bases WHERE name = ?1", [r])
                    .map_err(dbe)?;
            }
        }
        let have: HashSet<&String> = rows.iter().collect();
        tx.execute("DELETE FROM chunks", []).map_err(dbe)?;
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort();
        {
            let mut inc = tx.prepare(INC_CHUNK).map_err(dbe)?;
            for n in sorted {
                match self.read_manifest(n) {
                    Ok(m) => {
                        if !have.contains(n) {
                            eprintln!("sbx-snapstore: manifest {n} was not indexed: re-indexed");
                            upsert_row(&tx, &m)?;
                        }
                        for h in m.distinct()? {
                            inc.execute(params![hex(&h), 0i64]).map_err(dbe)?;
                        }
                    }
                    Err(SnapError::Corrupt(e)) => {
                        // A broken manifest can neither be restored nor hold chunks: set it aside, un-indexed.
                        let p = self.manifest_path(n);
                        let _ = fs::rename(&p, p.with_extension("json.corrupt"));
                        tx.execute("DELETE FROM warm_bases WHERE name = ?1", [n])
                            .map_err(dbe)?;
                        eprintln!("sbx-snapstore: {e}: set aside as {n}.json.corrupt");
                    }
                    Err(e) => return Err(e),
                }
            }
            let mut used = 0u64;
            let mut set_bytes = tx
                .prepare("UPDATE chunks SET bytes = ?2 WHERE sha256 = ?1")
                .map_err(dbe)?;
            self.walk_chunks(|_, name, m| {
                if let Some(h) = unhex(name) {
                    let size = disk_size(m);
                    used += size;
                    set_bytes.execute(params![hex(&h), size as i64]).map_err(dbe)?;
                }
                Ok(())
            })?;
            self.used.store(used, Ordering::SeqCst);
        }
        tx.commit().map_err(dbe)?;
        Ok(())
    }

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<WarmBase> {
        Ok(WarmBase {
            name: r.get(0)?,
            base_image: r.get(1)?,
            base_sha256: r.get(2)?,
            logical_bytes: r.get::<_, i64>(3)?.max(0) as u64,
            allocated_bytes: r.get::<_, i64>(4)?.max(0) as u64,
            compressed_bytes: r.get::<_, i64>(5)?.max(0) as u64,
            saved_at: r.get(6)?,
            last_used_at: r.get(7)?,
        })
    }

    const COLS: &'static str =
        "name, base_image, base_sha256, logical_bytes, allocated_bytes, compressed_bytes, saved_at, last_used_at";

    pub fn get(&self, name: &str) -> Result<Option<WarmBase>, SnapError> {
        self.db()
            .query_row(
                &format!("SELECT {} FROM warm_bases WHERE name = ?1", Self::COLS),
                [name],
                Self::row,
            )
            .optional()
            .map_err(dbe)
    }

    /// Warm bases ordered by name, after `cursor`.
    pub fn list(&self, cursor: Option<&str>, limit: u32) -> Result<Vec<WarmBase>, SnapError> {
        let db = self.db();
        let mut st = db
            .prepare(&format!(
                "SELECT {} FROM warm_bases WHERE name > ?1 ORDER BY name LIMIT ?2",
                Self::COLS
            ))
            .map_err(dbe)?;
        let it = st
            .query_map(params![cursor.unwrap_or(""), limit], Self::row)
            .map_err(dbe)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(dbe)
    }

    pub fn count(&self) -> Result<u64, SnapError> {
        self.db()
            .query_row("SELECT COUNT(*) FROM warm_bases", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .map_err(dbe)
    }

    /// Test and maintenance hook: set a row's `last_used_at`.
    pub fn set_last_used(&self, name: &str, at: i64) -> Result<(), SnapError> {
        self.db()
            .execute(
                "UPDATE warm_bases SET last_used_at = ?2 WHERE name = ?1",
                params![name, at],
            )
            .map_err(dbe)?;
        Ok(())
    }

    /// How many manifests reference chunk `sha256` (`None`: no row).
    pub fn refcount(&self, sha256: &str) -> Result<Option<i64>, SnapError> {
        self.db()
            .query_row("SELECT refcount FROM chunks WHERE sha256 = ?1", [sha256], |r| {
                r.get(0)
            })
            .optional()
            .map_err(dbe)
    }

    /// Pin `name` against eviction, replace and delete for as long as the guard lives.
    pub fn pin_name(self: &Arc<Self>, name: &str) -> NamePin {
        *self.pins().names.entry(name.to_string()).or_default() += 1;
        NamePin {
            store: self.clone(),
            name: name.to_string(),
        }
    }

    pub fn is_name_pinned(&self, name: &str) -> bool {
        self.pins().names.contains_key(name)
    }

    pub fn pinned_chunks(&self) -> usize {
        self.pins().chunks.len()
    }

    fn new_pins(&self) -> ChunkPins<'_> {
        ChunkPins {
            store: self,
            hashes: vec![],
        }
    }

    /// Pin warm base `name`, then read its manifest once and pin every chunk it references, both under the commit
    /// lock: no replace, delete or eviction can change or collect what the guard holds.
    pub fn pin_manifest(self: &Arc<Self>, name: &str) -> Result<PinnedManifest, SnapError> {
        if !valid_name(name) {
            return Err(SnapError::BadName(name.into()));
        }
        let np = self.pin_name(name);
        let _c = self.commit_lock();
        let m = self.read_manifest(name)?;
        let hashes = m.distinct()?;
        {
            let mut p = self.pins();
            for h in &hashes {
                *p.chunks.entry(*h).or_default() += 1;
            }
        }
        Ok(PinnedManifest {
            manifest: m,
            _name: np,
            store: self.clone(),
            hashes,
        })
    }

    /// Write one compressed chunk: temp file + fsync, then published with a no-clobber `link` (m2: of two saves that
    /// race on the same new chunk, exactly one publishes it and counts its bytes). Its hash must be pinned by the
    /// caller. Returns whether this call published it, and the bytes the chunk file occupies.
    fn write_chunk(&self, h: &Hash, compressed: &[u8]) -> Result<(bool, u64), SnapError> {
        let hx = hex(h);
        let chunks = self.root.join("chunks");
        let dir = chunks.join(&hx[..2]);
        match fs::create_dir(&dir) {
            // m6: a new bucket dir is durable before any manifest points into it.
            Ok(()) => fsync_dir(&chunks)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(SnapError::Io(format!("{}: {e}", dir.display()))),
        }
        let tmp = dir.join(format!(".{hx}.{}.tmp", tmp_suffix()));
        let dst = dir.join(format!("{hx}.zst"));
        let res = (|| {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(compressed)?;
            f.sync_all()?;
            drop(f);
            let published = match fs::hard_link(&tmp, &dst) {
                Ok(()) => true,
                // Another save wrote the same content meanwhile (both saw it missing): keep theirs.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e),
            };
            fs::remove_file(&tmp)?;
            Ok((published, disk_size(&fs::symlink_metadata(&dst)?)))
        })();
        match res {
            Ok((true, size)) => {
                self.used.fetch_add(size, Ordering::SeqCst);
                Ok((true, size))
            }
            Ok(r) => Ok(r),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(SnapError::Io(format!("chunk {hx}: {e}")))
            }
        }
    }

    /// Unlink each candidate chunk that is unpinned and referenced by no manifest. The pin set and the refcount are
    /// both checked under the pin lock, right before the unlink: a save pins a chunk before it looks for it, and a
    /// commit raises a refcount only while its pins are held, so nothing a manifest or an in-flight save needs goes.
    fn collect(&self, cands: &[Hash]) -> GcStats {
        let mut st = GcStats::default();
        if cands.is_empty() {
            return st;
        }
        if self.poisoned.load(Ordering::SeqCst) {
            eprintln!(
                "sbx-snapstore: refcounts are stale until the next restart: {} released chunks kept",
                cands.len()
            );
            return st;
        }
        for (i, h) in cands.iter().enumerate() {
            #[cfg(test)]
            DURING_COLLECT.with(|hk| {
                if let Some(f) = hk.borrow_mut().as_mut() {
                    f(i)
                }
            });
            let pins = self.pins();
            // #71 m-G: a commit on another thread may fail (and poison the store) while this loop runs. Checked again
            // per candidate under the pin lock, the refcount read below is never trusted once it may be stale.
            if self.poisoned.load(Ordering::SeqCst) {
                eprintln!(
                    "sbx-snapstore: the store was poisoned during a collection: {} released chunks kept",
                    cands.len() - i
                );
                break;
            }
            if pins.chunks.contains_key(h) {
                continue;
            }
            let hx = hex(h);
            let db = self.db();
            let rc = db
                .query_row("SELECT refcount FROM chunks WHERE sha256 = ?1", [&hx], |r| {
                    r.get::<_, i64>(0)
                })
                .optional();
            match rc {
                Ok(Some(n)) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("sbx-snapstore: chunk {hx}: {e}: kept");
                    continue;
                }
            }
            let p = self.chunk_path(&hx);
            match fs::symlink_metadata(&p) {
                Ok(m) => match fs::remove_file(&p) {
                    Ok(()) => {
                        let size = disk_size(&m);
                        st.removed_chunks += 1;
                        st.freed_bytes += size;
                        self.sub_used(size);
                    }
                    Err(e) => eprintln!("sbx-snapstore: unlink {}: {e}", p.display()),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("sbx-snapstore: {}: {e}", p.display()),
            }
            let _ = db.execute("DELETE FROM chunks WHERE sha256 = ?1 AND refcount <= 0", [&hx]);
        }
        st
    }

    /// Chunk the sparse file at `src` into the store and commit it as warm base `opts.name`. On failure, the chunks
    /// this save wrote that nothing else references are collected before it returns.
    pub fn save(&self, src: &Path, opts: &SaveOpts<'_>) -> Result<(Manifest, SaveStats), SnapError> {
        let mut touched = vec![];
        match self.save_inner(src, opts, &mut touched) {
            Ok((m, st, released)) => {
                self.collect(&released);
                Ok((m, st))
            }
            Err(e) => {
                // The save's pins are gone (dropped with its producer): collect what it alone wrote.
                self.collect(&touched);
                Err(e)
            }
        }
    }

    fn save_inner(
        &self,
        src: &Path,
        opts: &SaveOpts<'_>,
        touched: &mut Vec<Hash>,
    ) -> Result<(Manifest, SaveStats, Vec<Hash>), SnapError> {
        if !valid_name(opts.name) {
            return Err(SnapError::BadName(opts.name.into()));
        }
        if !opts.replace && (self.get(opts.name)?.is_some() || self.manifest_path(opts.name).exists()) {
            return Err(SnapError::Exists(opts.name.into()));
        }
        if opts.replace && self.is_name_pinned(opts.name) {
            return Err(SnapError::Busy(format!(
                "warm base {} is being restored",
                opts.name
            )));
        }
        let t0 = Instant::now();
        let level = clamp_level(opts.level);
        let f = File::open(src).map_err(ioe(src.display()))?;
        let meta = f.metadata().map_err(ioe(src.display()))?;
        let (logical, allocated) = (meta.len(), meta.blocks() * 512);
        let chunker = cdc::Chunker::default();
        let threads = match opts.threads {
            0 => std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .min(8),
            n => n,
        };
        let new_bytes = AtomicU64::new(0);
        let new_chunks = AtomicU64::new(0);
        let written: Mutex<HashMap<Hash, u64>> = Mutex::new(HashMap::new());
        let failed: Mutex<Option<SnapError>> = Mutex::new(None);
        let stop = AtomicBool::new(false);
        let (scanned, prod) = std::thread::scope(|sc| {
            let (tx, rx) = mpsc::sync_channel::<(Hash, Vec<u8>)>(threads * 2);
            let rx = Arc::new(Mutex::new(rx));
            for _ in 0..threads {
                let rx = rx.clone();
                let (new_bytes, new_chunks, failed, stop, written) =
                    (&new_bytes, &new_chunks, &failed, &stop, &written);
                sc.spawn(move || {
                    let mut z = match zstd::bulk::Compressor::new(level) {
                        Ok(z) => z,
                        Err(e) => {
                            *failed.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(SnapError::Io(format!("zstd: {e}")));
                            stop.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    loop {
                        let job = rx.lock().unwrap_or_else(|p| p.into_inner()).recv();
                        let Ok((h, raw)) = job else { return };
                        if stop.load(Ordering::SeqCst) {
                            continue; // drain
                        }
                        let r = z
                            .compress(&raw)
                            .map_err(|e| SnapError::Io(format!("zstd: {e}")))
                            .and_then(|c| self.write_chunk(&h, &c).map(|w| (c.len(), w)));
                        match r {
                            Ok((n, (published, size))) => {
                                written.lock().unwrap_or_else(|p| p.into_inner()).insert(h, size);
                                if published {
                                    new_bytes.fetch_add(n as u64, Ordering::SeqCst);
                                    new_chunks.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            Err(e) => {
                                failed.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert(e);
                                stop.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                });
            }
            let mut prod = Producer {
                store: self,
                chunker,
                pins: self.new_pins(),
                extents: vec![],
                seen: HashMap::new(),
                existing_bytes: 0,
                total_chunks: 0,
                pending: Vec::with_capacity(chunker.max_size() * 2),
                tx: Some(tx),
                new_bytes: &new_bytes,
                stop: &stop,
                failed: &failed,
                max_compressed: opts.max_compressed,
            };
            let mut since_check: u64 = 0;
            let r = sparse::scan(&f, logical, |ev| {
                let mut res = match ev {
                    sparse::Event::Hole(n) => prod.flush(true).map(|_| prod.hole(n)),
                    sparse::Event::Data(d) => {
                        since_check += d.len() as u64;
                        prod.pending.extend_from_slice(d);
                        prod.flush(false)
                    }
                };
                if res.is_ok() && since_check >= 256 << 20 {
                    since_check = 0;
                    if let Some(c) = opts.check {
                        res = c().map_err(SnapError::Aborted);
                    }
                }
                res.map_err(|e| io::Error::other(SnapErrorBox(e)))
            });
            let r = r.and_then(|n| {
                prod.flush(true).map_err(|e| io::Error::other(SnapErrorBox(e)))?;
                Ok(n)
            });
            // Closing the queue lets the workers finish; the scope joins them before it returns.
            prod.tx = None;
            let r = r.map_err(|e| {
                if e.get_ref().is_some_and(|i| i.is::<SnapErrorBox>()) {
                    match e.into_inner().map(|b| b.downcast::<SnapErrorBox>()) {
                        Some(Ok(b)) => (*b).0,
                        _ => SnapError::Io("snapshot failed".into()),
                    }
                } else {
                    SnapError::Io(format!("{}: {e}", src.display()))
                }
            });
            (r, prod)
        });
        // Workers have finished (scope joined): every chunk written or an error recorded.
        *touched = prod.seen.keys().copied().collect();
        let data_bytes = scanned?;
        if let Some(e) = failed.lock().unwrap_or_else(|p| p.into_inner()).take() {
            return Err(e);
        }
        let Producer {
            pins,
            extents,
            seen,
            existing_bytes,
            total_chunks,
            ..
        } = prod;
        let compressed = existing_bytes + new_bytes.load(Ordering::SeqCst);
        if let Some(max) = opts.max_compressed {
            if compressed > max {
                return Err(SnapError::TooLarge {
                    need: compressed,
                    budget: max,
                });
            }
        }
        for d in fs::read_dir(self.root.join("chunks"))
            .map_err(ioe("chunks"))?
            .flatten()
        {
            if d.path().is_dir() {
                fsync_dir(&d.path())?;
            }
        }
        let m = Manifest {
            schema: SCHEMA,
            name: opts.name.into(),
            base_image: opts.base_image.into(),
            base_sha256: opts.base_sha256.into(),
            logical_bytes: logical,
            allocated_bytes: allocated,
            data_bytes,
            compressed_bytes: compressed,
            unique_chunks: seen.len() as u64,
            total_chunks,
            zstd_level: level,
            saved_at: now(),
            scrub_targets: opts.scrub_targets.clone(),
            extents,
        };
        let written = written.into_inner().unwrap_or_else(|p| p.into_inner());
        #[cfg(test)]
        if let Some(hook) = BEFORE_COMMIT.with(|h| h.borrow_mut().take()) {
            hook();
        }
        // Before the commit lock: the caller's own lock is always the outer one.
        let _guard = opts.commit_guard.map(|g| g()).transpose()?;
        let released = {
            let _c = self.commit_lock();
            if !opts.replace && (self.get(opts.name)?.is_some() || self.manifest_path(opts.name).exists()) {
                return Err(SnapError::Exists(opts.name.into()));
            }
            // P2-1: atomic with the commit (a restore pins the name before it reads the manifest).
            if opts.replace && self.is_name_pinned(opts.name) {
                return Err(SnapError::Busy(format!(
                    "warm base {} is being restored",
                    opts.name
                )));
            }
            let old: Vec<Hash> = if opts.replace {
                match self.read_manifest(opts.name) {
                    Ok(o) => o.distinct()?,
                    Err(SnapError::NotFound(_)) => vec![],
                    Err(SnapError::Corrupt(e)) => {
                        eprintln!(
                            "sbx-snapstore: replacing {}: {e}: its chunks stay until the next restart",
                            opts.name
                        );
                        vec![]
                    }
                    Err(e) => return Err(e),
                }
            } else {
                vec![]
            };
            let body = serde_json::to_vec(&m).map_err(|e| SnapError::Io(e.to_string()))?;
            let mut db = self.db();
            let tx = db.transaction().map_err(dbe)?;
            {
                let mut inc = tx.prepare(INC_CHUNK).map_err(dbe)?;
                for (h, exist) in &seen {
                    let bytes = written.get(h).copied().unwrap_or(*exist);
                    inc.execute(params![hex(h), bytes as i64]).map_err(dbe)?;
                }
                let mut dec = tx.prepare(DEC_CHUNK).map_err(dbe)?;
                for h in &old {
                    dec.execute([hex(h)]).map_err(dbe)?;
                }
            }
            upsert_row(&tx, &m)?;
            let dir = self.root.join("manifests");
            let tmp = dir.join(format!(".{}.{}.tmp", opts.name, tmp_suffix()));
            let res = (|| {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)?;
                f.write_all(&body)?;
                f.sync_all()?;
                fs::rename(&tmp, self.manifest_path(opts.name))
            })();
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp);
                return Err(SnapError::Io(format!("manifest {}: {e}", opts.name)));
                // tx rolls back
            }
            // P2-A: the manifest is published now, so nothing may return before the commit: a rolled-back
            // transaction would leave a visible manifest whose chunks are uncounted, and `save` would collect them.
            // Only the directory entry's durability is in doubt; a crash before it lands loses the new manifest and
            // the next open rebuilds the refcounts from whatever manifests survived.
            if let Err(e) = fsync_manifest_dir(&dir) {
                eprintln!(
                    "sbx-snapstore: warm base {}: {e}: the manifest is published, committing its refcounts anyway",
                    opts.name
                );
            }
            if let Err(e) = tx.commit() {
                // The manifest is published but its chunks are not counted: collect nothing until a restart rebuilds.
                self.poisoned.store(true, Ordering::SeqCst);
                return Err(dbe(e));
            }
            old
        };
        drop(pins);
        let st = SaveStats {
            logical_bytes: logical,
            allocated_bytes: allocated,
            data_bytes,
            compressed_bytes: compressed,
            new_bytes: new_bytes.load(Ordering::SeqCst),
            new_chunks: new_chunks.load(Ordering::SeqCst),
            unique_chunks: m.unique_chunks,
            total_chunks,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        };
        Ok((m, st, released))
    }

    /// Read and verify one chunk.
    pub fn read_chunk(&self, sha256: &str, raw_len: u32) -> Result<Vec<u8>, SnapError> {
        // m6: a manifest never names a chunk larger than FastCDC cuts; don't let one size the buffer.
        if raw_len as usize > cdc::MAX_SIZE || raw_len == 0 {
            return Err(SnapError::Corrupt(format!(
                "chunk {sha256}: raw_len {raw_len} is outside 1..={}",
                cdc::MAX_SIZE
            )));
        }
        let p = self.chunk_path(sha256);
        let c = fs::read(&p).map_err(|e| SnapError::Corrupt(format!("chunk {sha256}: {e}")))?;
        let raw = zstd::bulk::decompress(&c, raw_len as usize)
            .map_err(|e| SnapError::Corrupt(format!("chunk {sha256}: zstd: {e}")))?;
        if raw.len() != raw_len as usize {
            return Err(SnapError::Corrupt(format!(
                "chunk {sha256}: {} bytes, manifest says {raw_len}",
                raw.len()
            )));
        }
        let h: Hash = Sha256::digest(&raw).into();
        if hex(&h) != sha256 {
            return Err(SnapError::Corrupt(format!(
                "chunk {sha256}: content hash is {}",
                hex(&h)
            )));
        }
        Ok(raw)
    }

    /// Recreate the pinned manifest as a new sparse file at `dest` (`create_new`, mode 0600). Every chunk is
    /// verified; on any error the partial file is removed. Touches `last_used_at`.
    pub fn restore_manifest(&self, pm: &PinnedManifest, dest: &Path) -> Result<RestoreStats, SnapError> {
        let t0 = Instant::now();
        let m = &pm.manifest;
        let name = m.name.as_str();
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(ioe(dest.display()))?;
        let overflow = || SnapError::Corrupt(format!("{name}: extents overflow"));
        let res = (|| {
            f.set_len(m.logical_bytes).map_err(ioe(dest.display()))?;
            let mut off: u64 = 0;
            let mut data: u64 = 0;
            let mut chunks = 0u64;
            for e in &m.extents {
                match e {
                    Extent::Hole(n) => off = off.checked_add(*n).ok_or_else(overflow)?,
                    Extent::Chunk { sha256, raw_len } => {
                        let end = off.checked_add(u64::from(*raw_len)).ok_or_else(overflow)?;
                        if end > m.logical_bytes {
                            return Err(SnapError::Corrupt(format!(
                                "{name}: extents run past the logical size {}",
                                m.logical_bytes
                            )));
                        }
                        let raw = self.read_chunk(sha256, *raw_len)?;
                        f.write_all_at(&raw, off).map_err(ioe(dest.display()))?;
                        off = end;
                        data += u64::from(*raw_len);
                        chunks += 1;
                    }
                }
            }
            if off != m.logical_bytes {
                return Err(SnapError::Corrupt(format!(
                    "{name}: extents cover {off} bytes, logical size is {}",
                    m.logical_bytes
                )));
            }
            f.sync_all().map_err(ioe(dest.display()))?;
            Ok((data, chunks))
        })();
        match res {
            Ok((data, chunks)) => {
                self.set_last_used(name, now())?;
                Ok(RestoreStats {
                    logical_bytes: m.logical_bytes,
                    data_bytes: data,
                    chunks,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                })
            }
            Err(e) => {
                drop(f);
                let _ = fs::remove_file(dest);
                Err(e)
            }
        }
    }

    /// [`pin_manifest`](Self::pin_manifest) + [`restore_manifest`](Self::restore_manifest).
    pub fn restore(self: &Arc<Self>, name: &str, dest: &Path) -> Result<(Manifest, RestoreStats), SnapError> {
        let pm = self.pin_manifest(name)?;
        let st = self.restore_manifest(&pm, dest)?;
        Ok((pm.manifest.clone(), st))
    }

    /// Delete warm base `name` and collect the chunks only it referenced. `Ok(false)` when it did not exist;
    /// `Busy` while a restore holds it.
    pub fn delete(&self, name: &str) -> Result<bool, SnapError> {
        if !valid_name(name) {
            return Err(SnapError::BadName(name.into()));
        }
        let (existed, released) = {
            let _c = self.commit_lock();
            if self.is_name_pinned(name) {
                return Err(SnapError::Busy(format!("warm base {name} is being restored")));
            }
            self.delete_locked(name)?
        };
        self.collect(&released);
        Ok(existed)
    }

    /// Under the commit lock: drop the manifest's refcounts and its row, then the manifest file, in one transaction.
    /// Returns whether it existed and the chunks it referenced (candidates for [`collect`](Self::collect)).
    fn delete_locked(&self, name: &str) -> Result<(bool, Vec<Hash>), SnapError> {
        let old = match self.read_manifest(name) {
            Ok(m) => m.distinct()?,
            Err(SnapError::NotFound(_)) => vec![],
            Err(SnapError::Corrupt(e)) => {
                eprintln!("sbx-snapstore: deleting {name}: {e}: its chunks stay until the next restart");
                vec![]
            }
            Err(e) => return Err(e),
        };
        let mut db = self.db();
        let tx = db.transaction().map_err(dbe)?;
        {
            let mut dec = tx.prepare(DEC_CHUNK).map_err(dbe)?;
            for h in &old {
                dec.execute([hex(h)]).map_err(dbe)?;
            }
        }
        let rows = tx
            .execute("DELETE FROM warm_bases WHERE name = ?1", [name])
            .map_err(dbe)?;
        let p = self.manifest_path(name);
        let had_file = match fs::remove_file(&p) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(SnapError::Io(format!("{}: {e}", p.display()))), // tx rolls back
        };
        if had_file {
            fsync_dir(&self.root.join("manifests"))?;
        }
        // A failed commit after the unlink leaves refcounts too high: a leak until restart, never a lost chunk.
        tx.commit().map_err(dbe)?;
        Ok((had_file || rows > 0, old))
    }

    fn walk_chunks(
        &self,
        mut f: impl FnMut(&Path, &str, &fs::Metadata) -> Result<(), SnapError>,
    ) -> Result<(), SnapError> {
        let top = self.root.join("chunks");
        for d in fs::read_dir(&top).map_err(ioe(top.display()))?.flatten() {
            let dp = d.path();
            if !dp.is_dir() {
                continue;
            }
            for e in fs::read_dir(&dp).map_err(ioe(dp.display()))?.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let Ok(m) = e.metadata() else { continue };
                if let Some(h) = n.strip_suffix(".zst") {
                    f(&e.path(), h, &m)?;
                } else if n.ends_with(".tmp") {
                    f(&e.path(), &n, &m)?;
                }
            }
        }
        Ok(())
    }

    /// The full sweep (startup and explicit maintenance only): remove every chunk file no manifest references (by the
    /// refcounts) and no in-flight save or restore pins, plus orphaned temp files.
    pub fn gc(&self) -> Result<GcStats, SnapError> {
        let _c = self.commit_lock();
        let mut st = GcStats::default();
        if self.poisoned.load(Ordering::SeqCst) {
            return Ok(st);
        }
        self.walk_chunks(|p, name, m| {
            let (h, tmp) = match name.strip_suffix(".tmp") {
                // `.<hash>.<suffix>.tmp`: a write in progress holds a pin on <hash>.
                Some(t) => (
                    t.strip_prefix('.').and_then(|t| t.get(..64)).and_then(unhex),
                    true,
                ),
                None => match unhex(name) {
                    Some(h) => (Some(h), false),
                    None => return Ok(()),
                },
            };
            let pins = self.pins();
            if h.is_some_and(|h| pins.chunks.contains_key(&h)) {
                return Ok(());
            }
            if !tmp {
                let hx = name.to_string();
                let rc: Option<i64> = self
                    .db()
                    .query_row("SELECT refcount FROM chunks WHERE sha256 = ?1", [&hx], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(dbe)?;
                if rc.unwrap_or(0) > 0 {
                    return Ok(());
                }
            }
            if fs::remove_file(p).is_ok() {
                if tmp {
                    st.removed_temp += 1;
                } else {
                    let size = disk_size(m);
                    st.removed_chunks += 1;
                    st.freed_bytes += size;
                    self.sub_used(size);
                }
            }
            drop(pins);
            Ok(())
        })?;
        self.db()
            .execute("DELETE FROM chunks WHERE refcount <= 0", [])
            .map_err(dbe)?;
        let mdir = self.root.join("manifests");
        for e in fs::read_dir(&mdir).map_err(ioe(mdir.display()))?.flatten() {
            if e.file_name().to_string_lossy().ends_with(".tmp") && fs::remove_file(e.path()).is_ok() {
                st.removed_temp += 1;
            }
        }
        Ok(st)
    }

    /// Evict least-recently-used warm bases (never a pinned one, never one in `keep`) until the chunk store fits
    /// in `budget` bytes, collecting each victim's released chunks right away. Returns the evicted names, oldest
    /// first.
    pub fn evict_to(&self, budget: u64, keep: &[&str]) -> Result<Vec<String>, SnapError> {
        let mut evicted = vec![];
        while self.used_bytes() > budget {
            // m-A: a poisoned store collects nothing, so `used` would never drop and every unpinned warm base would
            // go. Stop until a restart rebuilds the refcounts.
            if self.poisoned.load(Ordering::SeqCst) {
                eprintln!(
                    "sbx-snapstore: refcounts are stale until the next restart: not evicting ({} bytes used, budget {budget})",
                    self.used_bytes()
                );
                break;
            }
            let cands: Vec<String> = {
                let db = self.db();
                let mut st = db
                    .prepare("SELECT name FROM warm_bases ORDER BY last_used_at ASC, name ASC")
                    .map_err(dbe)?;
                let it = st.query_map([], |r| r.get(0)).map_err(dbe)?;
                it.collect::<rusqlite::Result<Vec<String>>>().map_err(dbe)?
            };
            let victim = cands
                .into_iter()
                .find(|n| !keep.contains(&n.as_str()) && !self.is_name_pinned(n));
            let Some(v) = victim else { break };
            let released = {
                let _c = self.commit_lock();
                if self.is_name_pinned(&v) {
                    continue;
                }
                self.delete_locked(&v)?.1
            };
            let g = self.collect(&released);
            eprintln!(
                "sbx-snapstore: evicted warm base {v} (LRU, store over its {budget}-byte budget): {} chunks, {} bytes freed",
                g.removed_chunks, g.freed_bytes
            );
            evicted.push(v);
        }
        Ok(evicted)
    }
}

/// The sequential side of a save: cuts the scanned data into chunks, hashes and pins each one, records the
/// extents, and queues chunks the store does not have yet for the compression workers.
struct Producer<'a> {
    store: &'a Store,
    chunker: cdc::Chunker,
    pins: ChunkPins<'a>,
    extents: Vec<Extent>,
    /// Every distinct chunk, with the bytes its file occupies when it already existed (0: queued for writing).
    seen: HashMap<Hash, u64>,
    existing_bytes: u64,
    total_chunks: u64,
    pending: Vec<u8>,
    tx: Option<mpsc::SyncSender<(Hash, Vec<u8>)>>,
    new_bytes: &'a AtomicU64,
    stop: &'a AtomicBool,
    failed: &'a Mutex<Option<SnapError>>,
    max_compressed: Option<u64>,
}

impl Producer<'_> {
    fn emit(&mut self, data: &[u8]) -> Result<(), SnapError> {
        let h: Hash = Sha256::digest(data).into();
        self.total_chunks += 1;
        self.extents.push(Extent::Chunk {
            sha256: hex(&h),
            raw_len: data.len() as u32,
        });
        if !self.seen.contains_key(&h) {
            // Pin first, then look: chunks are unlinked only unpinned, under the pin lock.
            self.pins.add(h);
            match fs::metadata(self.store.chunk_path(&hex(&h))) {
                Ok(m) => {
                    self.existing_bytes += m.len();
                    self.seen.insert(h, disk_size(&m));
                }
                Err(_) => {
                    self.seen.insert(h, 0);
                    self.tx
                        .as_ref()
                        .ok_or_else(|| SnapError::Io("compression queue closed".into()))?
                        .send((h, data.to_vec()))
                        .map_err(|_| SnapError::Io("compression workers stopped".into()))?
                }
            }
        }
        if let Some(max) = self.max_compressed {
            let need = self.existing_bytes + self.new_bytes.load(Ordering::SeqCst);
            if need > max {
                return Err(SnapError::TooLarge { need, budget: max });
            }
        }
        if self.stop.load(Ordering::SeqCst) {
            return Err(self
                .failed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
                .unwrap_or_else(|| SnapError::Io("compression failed".into())));
        }
        Ok(())
    }

    /// Cut every chunk whose boundary is decided (all of `pending` when `all`: a hole or the end follows).
    fn flush(&mut self, all: bool) -> Result<(), SnapError> {
        let mut buf = std::mem::take(&mut self.pending);
        let mut off = 0;
        let mut res = Ok(());
        while buf.len() - off >= self.chunker.max_size() || (all && off < buf.len()) {
            let c = self.chunker.cut(&buf[off..]);
            if let Err(e) = self.emit(&buf[off..off + c]) {
                res = Err(e);
                break;
            }
            off += c;
        }
        buf.drain(..off);
        self.pending = buf;
        res
    }

    fn hole(&mut self, n: u64) {
        match self.extents.last_mut() {
            Some(Extent::Hole(m)) => *m += n,
            _ => self.extents.push(Extent::Hole(n)),
        }
    }
}

/// Carries a `SnapError` through `io::Error` (the scanner's error type).
#[derive(Debug)]
struct SnapErrorBox(SnapError);
impl fmt::Display for SnapErrorBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for SnapErrorBox {}

#[cfg(test)]
mod tests;
