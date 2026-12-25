//! SQLite (WAL) state: one row per sandbox, plus its IPv4 / vsock-CID / TAP leases. A lease is held while
//! the column is non-NULL; unique partial indexes make a double lease impossible even under a bug.

use crate::admission::HostState;
use crate::auth::ScopedToken;
use crate::config::Config;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::OnceLock;

pub const ACTIVE: &[&str] = &["starting", "running", "stopping"];
/// States whose row still owns an upper disk: the live ones (it may grow up to `disk_gib`) and `stopped` (dormant:
/// it cannot grow; Phase 5e counts it at what it allocates).
pub const HOLDS_DISK: &[&str] = &["starting", "running", "stopping", "stopped"];
/// States the watchdog reaps: `stopped` after `SBX_STOPPED_TTL_S`, `failed` after `SBX_FAILED_TTL_S`.
pub const REAPABLE: &[&str] = &["stopped", "failed"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub thread: String,
    pub project: Option<String>,
    pub image: String,
    pub state: String,
    pub vcpu: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    pub ip: Option<Ipv4Addr>,
    pub cid: Option<u32>,
    pub tap: Option<String>,
    pub pid: Option<i32>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub error: Option<String>,
    /// The EROFS base the VM boots on when `image` is a warm base (Phase 3); `None`: `image` itself.
    pub base: Option<String>,
    /// SHA-256 of the EROFS base this sandbox booted on, recorded before its VMM opened it (P1-1).
    pub base_sha256: Option<String>,
    /// Phase 4: longest active lifetime in seconds (`60..=86400`), counted from the last (re)start.
    pub ttl_s: Option<i64>,
    /// Phase 4: `home-only` (default), `open` or `closed`: which endpoints the sandbox may have.
    pub inbound: String,
    /// Phase 4: booted isolated (a warm base's third-party credential files removed before it ran).
    pub isolated: bool,
    /// Phase 4: when the watchdog reaped this sandbox's kept upper (a later `resume` is `snapshot_expired`).
    pub expired_at: Option<i64>,
    /// Phase 5g: what this row's dormant upper allocates (`st_blocks * 512`), measured once when it went dormant (a
    /// `stopped`, or `failed` with its upper kept, row after its upper was reclaimed `0600 root`; or backfilled by the
    /// startup reconcile). `None` for every live row, every destroyed one, and a dormant one never measured (then it is
    /// `lstat`ed as before). A dormant upper never changes, so tier 2 reads this instead of `lstat`ing it.
    pub upper_alloc_bytes: Option<u64>,
    /// OSS Phase 2: a persistent sandbox is never reaped, evicted, expired or destroyed by the daemon on its own
    /// (only `DELETE ?force=true` destroys it); an unclean stop leaves it `stopped` with `needs_fsck`.
    pub persistent: bool,
    /// OSS Phase 2: its upper was cut mid-write (kill, OOM, unclean exit, daemon crash): `resume` runs the
    /// unprivileged `e2fsck -p -f` on it first.
    pub needs_fsck: bool,
    /// OSS Phase 2: an optional human name, unique among non-destroyed sandboxes (`sandboxes_name` index).
    pub name: Option<String>,
    /// OSS Phase 2: free-form labels, stored as a canonical JSON object (`{}` when empty).
    pub labels: BTreeMap<String, String>,
    /// What an isolation pass must scrub on this sandbox's disk for bases it was on before the present one
    /// ([`crate::base_build::carried_from_row`]); empty: nothing.
    pub scrub_targets: String,
}

impl Row {
    /// The read-only EROFS base under this sandbox.
    pub fn base_image(&self) -> &str {
        self.base.as_deref().unwrap_or(&self.image)
    }
}

pub struct Db {
    conn: Connection,
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const COLS: &str =
    "id, thread, project, image, state, vcpu, mem_mib, disk_gib, ip, cid, tap, pid, created_at, started_at, error, base, \
     base_sha256, ttl_s, inbound, isolated, expired_at, upper_alloc_bytes, persistent, needs_fsck, name, labels, \
     scrub_targets";

/// The inbound modes a sandbox may have (`home-only` is the default).
pub const INBOUND_MODES: &[&str] = &["home-only", "open", "closed"];

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let ip: Option<String> = r.get(8)?;
    Ok(Row {
        id: r.get(0)?,
        thread: r.get(1)?,
        project: r.get(2)?,
        image: r.get(3)?,
        state: r.get(4)?,
        vcpu: r.get(5)?,
        mem_mib: r.get(6)?,
        disk_gib: r.get(7)?,
        ip: ip.and_then(|s| s.parse().ok()),
        cid: r.get(9)?,
        tap: r.get(10)?,
        pid: r.get(11)?,
        created_at: r.get(12)?,
        started_at: r.get(13)?,
        error: r.get(14)?,
        base: r.get(15)?,
        base_sha256: r.get(16)?,
        ttl_s: r.get(17)?,
        inbound: r.get(18)?,
        isolated: r.get::<_, i64>(19)? != 0,
        expired_at: r.get(20)?,
        upper_alloc_bytes: alloc_from_sql(r.get(21)?),
        persistent: r.get::<_, i64>(22)? != 0,
        needs_fsck: r.get::<_, i64>(23)? != 0,
        name: r.get(24)?,
        labels: labels_from_sql(&r.get::<_, String>(25)?),
        scrub_targets: r.get(26)?,
    })
}

/// OSS Phase 2: a `labels` cell. Only [`labels_to_sql`] writes it; anything that does not parse as a JSON object of
/// strings (a hand-edited DB) reads as no labels rather than failing every query that touches the row.
fn labels_from_sql(s: &str) -> BTreeMap<String, String> {
    serde_json::from_str(s).unwrap_or_default()
}

/// OSS Phase 2: labels as their canonical JSON object (`BTreeMap`: keys sorted; `{}` when empty).
fn labels_to_sql(l: &BTreeMap<String, String>) -> String {
    serde_json::to_string(l).unwrap_or_else(|_| "{}".into())
}

/// OSS Phase 2: the prefix of a [`Db`] error that is the `sandboxes_name` unique index refusing a name that a
/// non-destroyed sandbox already has (the manager maps it to `409 name_conflict`).
pub const NAME_CONFLICT: &str = "name_conflict: ";

/// OSS Phase 2: a write refused by the `sandboxes_name` partial unique index (not by an IP/CID/TAP lease index).
fn is_name_conflict(err: &rusqlite::Error) -> bool {
    matches!(err, rusqlite::Error::SqliteFailure(f, Some(m))
        if f.code == rusqlite::ErrorCode::ConstraintViolation && m.contains("sandboxes.name"))
}

/// [`e`], with a name conflict tagged [`NAME_CONFLICT`].
fn e_named(err: rusqlite::Error) -> String {
    if is_name_conflict(&err) {
        format!("{NAME_CONFLICT}{err}")
    } else {
        e(err)
    }
}

/// OSS Phase 2: `GET /v1/sandboxes` filters ([`Db::list_filtered`]); every `None` / empty one matches everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListFilter {
    /// This sandbox only (a token bound to one).
    pub id: Option<String>,
    pub state: Option<String>,
    /// Any of these states.
    pub states: Vec<String>,
    pub persistent: Option<bool>,
    /// The EROFS base (`COALESCE(base, image)`).
    pub base: Option<String>,
    pub name: Option<String>,
    /// Every `(key, value)` must be among the row's labels.
    pub labels: Vec<(String, String)>,
}

/// OSS Phase 2: `GET /v1/sandboxes/count`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// `starting` / `running` / `stopping`.
    pub active: u32,
    pub stopped: u32,
    /// Non-destroyed rows by kind.
    pub persistent: u32,
    pub ephemeral: u32,
}

/// Every non-destroyed sandbox, counted for `GET /metrics`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateCounts {
    pub starting: u64,
    pub running: u64,
    pub stopping: u64,
    pub stopped: u64,
    pub failed: u64,
    pub persistent: u64,
    pub ephemeral: u64,
    /// `isolated` ones that are `starting`, `running` or `stopping`.
    pub isolated_active: u64,
}

/// OSS Phase 2: `PATCH /v1/sandboxes/{id}`'s new values, all of them (the manager merged the request into the row).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub persistent: bool,
    pub name: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub ttl_s: Option<i64>,
}

type R<T> = Result<T, String>;

/// How long a statement waits for another process's lock on the state DB.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const TOKEN_COLS: &str =
    "id, name, scopes, sandbox_id, label_selector, created_at, expires_at, revoked_at, last_used_at";

/// An `api_tokens` row's [`TOKEN_COLS`]. A cell that does not read back exactly fails the row: a scope list or a
/// selector that was dropped or guessed at would widen what the token may do.
fn token_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ScopedToken> {
    let corrupt = |col: usize, what: &str| {
        rusqlite::Error::FromSqlConversionFailure(
            col,
            rusqlite::types::Type::Text,
            format!("corrupt {what}").into(),
        )
    };
    let scopes = serde_json::from_str::<Vec<String>>(&r.get::<_, String>(2)?)
        .ok()
        .and_then(|v| crate::auth::canonical_scopes(&v).ok())
        .ok_or_else(|| corrupt(2, "scopes"))?;
    let label_selector = r
        .get::<_, Option<String>>(4)?
        .map(|s| {
            serde_json::from_str::<BTreeMap<String, String>>(&s)
                .ok()
                .filter(|m| !m.is_empty())
                .ok_or_else(|| corrupt(4, "label_selector"))
        })
        .transpose()?;
    Ok(ScopedToken {
        id: r.get(0)?,
        name: r.get(1)?,
        scopes,
        sandbox_id: r.get(3)?,
        label_selector,
        created_at: r.get(5)?,
        expires_at: r.get(6)?,
        revoked_at: r.get(7)?,
        last_used_at: r.get(8)?,
    })
}

/// The clauses of `f` (each `" AND ..."`) appended to `sql`, their values to `args`.
fn filter_sql(f: &ListFilter, sql: &mut String, args: &mut Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value as V;
    let mut arg = |clause: &str, v: V| {
        args.push(v);
        sql.push_str(&clause.replace('?', &format!("?{}", args.len())));
    };
    if let Some(i) = &f.id {
        arg(" AND id = ?", V::Text(i.clone()));
    }
    if let Some(s) = &f.state {
        arg(" AND state = ?", V::Text(s.clone()));
    }
    if !f.states.is_empty() {
        arg(
            " AND state IN (SELECT value FROM json_each(?))",
            V::Text(serde_json::json!(f.states).to_string()),
        );
    }
    if let Some(p) = f.persistent {
        arg(" AND persistent = ?", V::Integer(i64::from(p)));
    }
    if let Some(b) = &f.base {
        arg(" AND COALESCE(base, image) = ?", V::Text(b.clone()));
    }
    if let Some(n) = &f.name {
        arg(" AND name = ?", V::Text(n.clone()));
    }
    for (k, v) in &f.labels {
        arg(
            " AND EXISTS (SELECT 1 FROM json_each(sandboxes.labels) WHERE json_each.key = ?",
            V::Text(k.clone()),
        );
        arg(
            " AND json_each.type = 'text' AND json_each.value = ?)",
            V::Text(v.clone()),
        );
    }
}

/// `(id, disk_gib, state, upper_alloc_bytes)` of a row that holds an upper disk ([`Db::disk_holders`]).
pub type HolderRow = (String, u32, String, Option<u64>);

/// Phase 5g: an `upper_alloc_bytes` cell (a negative one, which no write produces, reads as unmeasured).
fn alloc_from_sql(v: Option<i64>) -> Option<u64> {
    v.and_then(|v| u64::try_from(v).ok())
}

/// Phase 5g: an `upper_alloc_bytes` value for SQLite (past `i64::MAX`, impossible for a file, it is stored unmeasured).
fn alloc_to_sql(v: Option<u64>) -> Option<i64> {
    v.and_then(|v| i64::try_from(v).ok())
}

fn e(err: rusqlite::Error) -> String {
    format!("state db: {err}")
}

/// How stale `last_used_at` may get before a use is written: at most one write a minute per token.
const TOKEN_USE_EVERY_S: u64 = 60;

/// Uses waiting to be written; more are dropped (the next one is as good).
const TOKEN_USE_QUEUE: usize = 256;

/// Records when scoped tokens were last used, best effort, without ever holding a request: a use is handed over with a
/// `try_send`, and one thread writes it through a connection of its own. So neither a lock another process holds nor a
/// slow disk is waited for under the daemon's [`Db`] mutex, whose busy timeout nothing changes.
pub struct TokenUses {
    path: Option<PathBuf>,
    /// The writer, started by the first use; it ends with this struct. `None`: it could not be started.
    tx: OnceLock<Option<SyncSender<(String, i64)>>>,
}

impl TokenUses {
    /// `path`: the state DB's file (`None`: nothing is recorded).
    pub fn new(path: Option<PathBuf>) -> TokenUses {
        TokenUses {
            path,
            tx: OnceLock::new(),
        }
    }

    /// `t` was used at `at`: written unless its last recorded use is less than [`TOKEN_USE_EVERY_S`] away.
    pub fn record(&self, t: &ScopedToken, at: i64) {
        if t.last_used_at
            .is_some_and(|last| last.abs_diff(at) < TOKEN_USE_EVERY_S)
        {
            return;
        }
        let tx = self.tx.get_or_init(|| {
            let path = self.path.clone()?;
            let (tx, rx) = sync_channel(TOKEN_USE_QUEUE);
            std::thread::Builder::new()
                .name("token-uses".into())
                .spawn(move || write_token_uses(&path, &rx))
                .map_err(|err| eprintln!("home-sandboxd: token uses are not recorded: {err}"))
                .ok()?;
            Some(tx)
        });
        if let Some(tx) = tx {
            let _ = tx.try_send((t.id.clone(), at));
        }
    }
}

/// The writer of [`TokenUses`]: what is queued goes in one transaction, the latest use of each token.
fn write_token_uses(path: &Path, rx: &Receiver<(String, i64)>) {
    let mut conn = None;
    while let Ok(first) = rx.recv() {
        let mut uses = BTreeMap::from([first]);
        uses.extend(rx.try_iter().take(TOKEN_USE_QUEUE));
        let written = match conn.take().map_or_else(|| open_for_token_uses(path), Ok) {
            Ok(mut c) => {
                let r = set_last_used(&mut c, &uses);
                conn = Some(c);
                r
            }
            Err(err) => Err(err),
        };
        if let Err(err) = written {
            eprintln!(
                "home-sandboxd: last use of {} API tokens not recorded: {err}",
                uses.len()
            );
        }
    }
}

/// An existing state DB, for [`write_token_uses`] alone. It never checkpoints the WAL (the daemon's own connection
/// does), so it holds the write lock only for its few rows.
fn open_for_token_uses(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    Ok(conn)
}

fn set_last_used(conn: &mut Connection, uses: &BTreeMap<String, i64>) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (id, at) in uses {
        tx.execute(
            "UPDATE api_tokens SET last_used_at = ?2 WHERE id = ?1",
            params![id, at],
        )?;
    }
    tx.commit()
}

impl Db {
    pub fn open(path: &Path) -> R<Db> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        }
        let conn = Connection::open(path).map_err(e)?;
        Db::init(conn)
    }

    /// The file it is in; `None` in memory.
    pub fn path(&self) -> Option<PathBuf> {
        self.conn.path().filter(|p| !p.is_empty()).map(PathBuf::from)
    }

    pub fn open_memory() -> R<Db> {
        Db::init(Connection::open_in_memory().map_err(e)?)
    }

    fn init(conn: Connection) -> R<Db> {
        conn.pragma_update(None, "journal_mode", "WAL").map_err(e)?;
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(e)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(e)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sandboxes (
                id TEXT PRIMARY KEY,
                thread TEXT NOT NULL,
                project TEXT,
                image TEXT NOT NULL,
                state TEXT NOT NULL,
                vcpu INTEGER NOT NULL,
                mem_mib INTEGER NOT NULL,
                disk_gib INTEGER NOT NULL,
                ip TEXT,
                cid INTEGER,
                tap TEXT,
                pid INTEGER,
                created_at INTEGER NOT NULL,
                started_at INTEGER,
                updated_at INTEGER NOT NULL,
                error TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS sandboxes_ip ON sandboxes(ip) WHERE ip IS NOT NULL;
            CREATE UNIQUE INDEX IF NOT EXISTS sandboxes_cid ON sandboxes(cid) WHERE cid IS NOT NULL;
            CREATE UNIQUE INDEX IF NOT EXISTS sandboxes_tap ON sandboxes(tap) WHERE tap IS NOT NULL;
            CREATE INDEX IF NOT EXISTS sandboxes_state ON sandboxes(state);",
        )
        .map_err(e)?;
        // Phase 3: `base` (a Phase 2 database gains it in place; NULL means `image`).
        let has_base: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('sandboxes') WHERE name = 'base'")
            .and_then(|mut st| st.exists([]))
            .map_err(e)?;
        if !has_base {
            conn.execute_batch("ALTER TABLE sandboxes ADD COLUMN base TEXT")
                .map_err(e)?;
        }
        // P1-1: `base_sha256`, added in place the same way (NULL: booted before it was recorded; such a sandbox
        // cannot be saved as a warm base).
        let has_sum: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('sandboxes') WHERE name = 'base_sha256'")
            .and_then(|mut st| st.exists([]))
            .map_err(e)?;
        if !has_sum {
            conn.execute_batch("ALTER TABLE sandboxes ADD COLUMN base_sha256 TEXT")
                .map_err(e)?;
        }
        // Phase 4: additive columns, each added in place when missing (a Phase 2/3 row reads as no TTL, `home-only`,
        // not isolated, not expired).
        for (col, ddl) in [
            ("ttl_s", "ALTER TABLE sandboxes ADD COLUMN ttl_s INTEGER"),
            (
                "inbound",
                "ALTER TABLE sandboxes ADD COLUMN inbound TEXT NOT NULL DEFAULT 'home-only'",
            ),
            (
                "isolated",
                "ALTER TABLE sandboxes ADD COLUMN isolated INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "expired_at",
                "ALTER TABLE sandboxes ADD COLUMN expired_at INTEGER",
            ),
            // Phase 5g: a pre-5g row reads as unmeasured (its dormant upper is `lstat`ed until the startup reconcile
            // backfills it).
            (
                "upper_alloc_bytes",
                "ALTER TABLE sandboxes ADD COLUMN upper_alloc_bytes INTEGER",
            ),
            // OSS Phase 2: a pre-Phase-2 row reads as ephemeral, clean, unnamed and unlabelled.
            (
                "persistent",
                "ALTER TABLE sandboxes ADD COLUMN persistent INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "needs_fsck",
                "ALTER TABLE sandboxes ADD COLUMN needs_fsck INTEGER NOT NULL DEFAULT 0",
            ),
            ("name", "ALTER TABLE sandboxes ADD COLUMN name TEXT"),
            (
                "labels",
                "ALTER TABLE sandboxes ADD COLUMN labels TEXT NOT NULL DEFAULT '{}'",
            ),
            // A row from before it was never on a base built from an image.
            (
                "scrub_targets",
                "ALTER TABLE sandboxes ADD COLUMN scrub_targets TEXT NOT NULL DEFAULT ''",
            ),
        ] {
            let has: bool = conn
                .prepare("SELECT 1 FROM pragma_table_info('sandboxes') WHERE name = ?1")
                .and_then(|mut st| st.exists([col]))
                .map_err(e)?;
            if !has {
                conn.execute_batch(ddl).map_err(e)?;
            }
        }
        // OSS Phase 2: a name is unique among non-destroyed sandboxes (freed by the destroy, atomically: two creates
        // racing for one name cannot both insert), and the persistent rows' pinned bases are found by an index.
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS sandboxes_name
               ON sandboxes(name) WHERE name IS NOT NULL AND state != 'destroyed';
             CREATE INDEX IF NOT EXISTS sandboxes_persistent_base
               ON sandboxes(base_sha256) WHERE persistent = 1 AND state != 'destroyed';",
        )
        .map_err(e)?;
        // Scoped API tokens (see `crate::auth`): `digest` is all that is kept of the token itself.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS api_tokens (
                id             TEXT PRIMARY KEY,
                name           TEXT NOT NULL,
                digest         BLOB NOT NULL,
                scopes         TEXT NOT NULL,
                sandbox_id     TEXT,
                label_selector TEXT,
                created_at     INTEGER NOT NULL,
                expires_at     INTEGER,
                revoked_at     INTEGER,
                last_used_at   INTEGER
             );
             CREATE INDEX IF NOT EXISTS api_tokens_active ON api_tokens(revoked_at, expires_at);",
        )
        .map_err(e)?;
        Ok(Db { conn })
    }

    /// Active VM count, RAM and vCPU sums, and the `starting` share the `MemAvailable` guard charges. `committed_disk_bytes` is filled in by the manager (it needs the
    /// uppers' allocated sizes, read outside this lock).
    pub fn host_state(&self) -> R<HostState> {
        let (n, mib, vcpu, sn, smib): (u32, i64, i64, u32, i64) = self
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(mem_mib), 0), COALESCE(SUM(vcpu), 0),
                        COALESCE(SUM(state = 'starting'), 0),
                        COALESCE(SUM(CASE WHEN state = 'starting' THEN mem_mib ELSE 0 END), 0)
                 FROM sandboxes WHERE state IN ('starting','running','stopping')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(e)?;
        Ok(HostState {
            active_vms: n,
            allocated_mib: mib.max(0) as u64,
            allocated_vcpu: vcpu.clamp(0, i64::from(u32::MAX)) as u32,
            starting_vms: sn,
            starting_mib: smib.max(0) as u64,
            committed_disk_bytes: 0,
            active_disk_bytes: 0,
        })
    }

    /// `(id, disk_gib, state, upper_alloc_bytes)` of every row that still owns an upper disk by its state
    /// (`HOLDS_DISK`).
    pub fn disk_holders(&self) -> R<Vec<HolderRow>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id, disk_gib, state, upper_alloc_bytes FROM sandboxes
                 WHERE state IN ('starting','running','stopping','stopped')",
            )
            .map_err(e)?;
        let it = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, alloc_from_sql(r.get(3)?)))
            })
            .map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// `(id, disk_gib, upper_alloc_bytes)` of every `failed` row (the manager counts those whose upper is still on
    /// disk; Phase 5g: a measured one is known to be kept without an `lstat`).
    pub fn failed_rows(&self) -> R<Vec<(String, u32, Option<u64>)>> {
        let mut st = self
            .conn
            .prepare("SELECT id, disk_gib, upper_alloc_bytes FROM sandboxes WHERE state = 'failed'")
            .map_err(e)?;
        let it = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, alloc_from_sql(r.get(2)?))))
            .map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Phase 5d: `(id, disk_gib)` of the `limit` least recently used `stopped` rows (oldest `updated_at` first; the
    /// stop, or the restart that kept it, set it), the tier-2 eviction order of `create` and (Phase 5e) `resume`.
    /// OSS Phase 2: the eviction candidates of the reactive admission and the proactive watchdog pass alike (and so
    /// what their `evictable` totals sum), so a `persistent` row is never among them.
    pub fn oldest_stopped(&self, limit: u32) -> R<Vec<(String, u32)>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id, disk_gib FROM sandboxes WHERE state = 'stopped' AND persistent = 0
                 ORDER BY updated_at ASC, id ASC LIMIT ?1",
            )
            .map_err(e)?;
        let it = st.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?))).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Phase 5d startup reconcile: a `stopped` row kept across a restart holds no lease (its VMM, TAP and run dir are
    /// gone). Clears any stale IP/CID/TAP/PID, leaving its state and `updated_at` (its LRU age and reap clock) as
    /// they are. Phase 5g: records what its verified, reclaimed upper allocates (`alloc`; `None`: unmeasured).
    /// `false` when the row is not `stopped`.
    pub fn clear_stopped_leases(&self, id: &str, alloc: Option<u64>) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET ip = NULL, cid = NULL, tap = NULL, pid = NULL, upper_alloc_bytes = ?2
                 WHERE id = ?1 AND state = 'stopped'",
                params![id, alloc_to_sql(alloc)],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// Phase 5d eviction: a `stopped` row becomes `destroyed` and expired (a later `resume` is `snapshot_expired`) in
    /// one statement, leases dropped. `false` when the row is not `stopped` (nothing changed). OSS Phase 2: never a
    /// `persistent` row (`false`), whatever the caller planned. With `error`, the row says why in the same statement;
    /// without, it keeps the error it has.
    pub fn expire_and_destroy(&self, id: &str, error: Option<&str>) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET state = 'destroyed', ip = NULL, cid = NULL, tap = NULL, pid = NULL,
                 upper_alloc_bytes = NULL, expired_at = COALESCE(expired_at, ?2), error = COALESCE(?3, error),
                 updated_at = ?2
                 WHERE id = ?1 AND state = 'stopped' AND persistent = 0",
                params![id, now(), error],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// Ids of `stopped` rows last changed before `stopped_before` and `failed` rows last changed before `failed_before`
    /// (unix seconds). OSS Phase 2: never a `persistent` row (no `SBX_STOPPED_TTL_S` / `SBX_FAILED_TTL_S` for it; a
    /// persistent sandbox that holds data never becomes `failed` anyway, its unclean stops end `stopped`).
    pub fn reapable(&self, stopped_before: i64, failed_before: i64) -> R<Vec<String>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id FROM sandboxes WHERE persistent = 0 AND ((state = 'stopped' AND updated_at < ?1)
                 OR (state = 'failed' AND updated_at < ?2)) ORDER BY id",
            )
            .map_err(e)?;
        let it = st
            .query_map([stopped_before, failed_before], |r| r.get(0))
            .map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Forget `destroyed` rows older than `before`; returns how many.
    pub fn prune_destroyed(&self, before: i64) -> R<usize> {
        self.conn
            .execute(
                "DELETE FROM sandboxes WHERE state = 'destroyed' AND updated_at < ?1",
                [before],
            )
            .map_err(e)
    }

    /// Test hook: age a row.
    pub fn set_updated_at(&self, id: &str, at: i64) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET updated_at = ?2 WHERE id = ?1",
                params![id, at],
            )
            .map_err(e)?;
        Ok(())
    }

    fn used<T: rusqlite::types::FromSql + std::hash::Hash + Eq>(&self, col: &str) -> R<HashSet<T>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {col} FROM sandboxes WHERE {col} IS NOT NULL"))
            .map_err(e)?;
        let it = st.query_map([], |r| r.get::<_, T>(0)).map_err(e)?;
        it.collect::<rusqlite::Result<HashSet<T>>>().map_err(e)
    }

    /// Lowest free address of the pool, or `None` when it is exhausted.
    pub fn free_ip(&self, cfg: &Config) -> R<Option<Ipv4Addr>> {
        let used: HashSet<String> = self.used("ip")?;
        Ok((u32::from(cfg.ip_first)..=u32::from(cfg.ip_last))
            .map(Ipv4Addr::from)
            .find(|ip| !used.contains(&ip.to_string())))
    }

    /// Lowest free guest CID (>= 3), or `None`.
    pub fn free_cid(&self, cfg: &Config) -> R<Option<u32>> {
        let used: HashSet<u32> = self.used("cid")?;
        Ok((cfg.cid_first..=cfg.cid_last).find(|c| !used.contains(c)))
    }

    /// Insert `r` as it is (Phase 5g: a new `starting` row carries `upper_alloc_bytes: None`).
    pub fn insert(&self, r: &Row) -> R<()> {
        self.conn
            .execute(
                &format!("INSERT INTO sandboxes ({COLS}, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28)"),
                params![
                    r.id,
                    r.thread,
                    r.project,
                    r.image,
                    r.state,
                    r.vcpu,
                    r.mem_mib,
                    r.disk_gib,
                    r.ip.map(|i| i.to_string()),
                    r.cid,
                    r.tap,
                    r.pid,
                    r.created_at,
                    r.started_at,
                    r.error,
                    r.base,
                    r.base_sha256,
                    r.ttl_s,
                    r.inbound,
                    i64::from(r.isolated),
                    r.expired_at,
                    alloc_to_sql(r.upper_alloc_bytes),
                    i64::from(r.persistent),
                    i64::from(r.needs_fsck),
                    r.name,
                    labels_to_sql(&r.labels),
                    r.scrub_targets,
                    now()
                ],
            )
            .map_err(e_named)?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> R<Option<Row>> {
        self.conn
            .query_row(&format!("SELECT {COLS} FROM sandboxes WHERE id = ?1"), [id], row)
            .optional()
            .map_err(e)
    }

    /// Rows that are not destroyed, ordered by id, after `cursor`.
    pub fn list(&self, cursor: Option<&str>, limit: u32) -> R<Vec<Row>> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM sandboxes WHERE state != 'destroyed' AND id > ?1 ORDER BY id LIMIT ?2"
            ))
            .map_err(e)?;
        let it = st
            .query_map(params![cursor.unwrap_or(""), limit], row)
            .map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Phase 5f (#554 M2): the `running` rows only (the reclaim tick's candidates), never the stopped ones kept for days.
    pub fn running_sandboxes(&self) -> R<Vec<Row>> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {COLS} FROM sandboxes WHERE state = 'running' ORDER BY id"
            ))
            .map_err(e)?;
        let it = st.query_map([], row).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    pub fn not_destroyed(&self) -> R<Vec<Row>> {
        self.list(None, u32::MAX)
    }

    pub fn count_active(&self) -> R<u32> {
        Ok(self.host_state()?.active_vms)
    }

    pub fn set_state(&self, id: &str, state: &str) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET state = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, state, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn set_running(&self, id: &str) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET state = 'running', started_at = ?2, updated_at = ?2
                 WHERE id = ?1 AND state = 'starting'",
                params![id, now()],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    pub fn set_pid(&self, id: &str, pid: Option<i32>) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET pid = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, pid, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// P1-1: the SHA-256 of the base image this sandbox's VMM is about to open.
    pub fn set_base_sha256(&self, id: &str, sum: &str) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET base_sha256 = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, sum, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// What the disk this `starting` sandbox is about to get carries. `false` when it is no longer `starting`.
    pub fn set_scrub_targets(&self, id: &str, targets: &str) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET scrub_targets = ?2 WHERE id = ?1 AND state = 'starting'",
                params![id, targets],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// Tests: set a row's error on its own. Never in the daemon: a final state and its reason go in one statement
    /// ([`Self::release_with_alloc`], [`Self::release_dormant`], [`Self::expire_and_destroy`]), or a reader (or a
    /// crash) in between sees the state without the reason.
    #[cfg(test)]
    pub fn set_error(&self, id: &str, msg: &str) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET error = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, msg, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Phase 4 `resume`: a `stopped` row takes fresh leases and becomes `starting` again (its active lifetime and its
    /// error start over). `false` when the row is no longer `stopped` (nothing changed). The unique lease indexes still
    /// refuse a double lease. Phase 5g: its upper is live again (a VMM may grow it), so its cached allocation goes.
    pub fn resume_lease(&self, id: &str, ip: Ipv4Addr, cid: u32, tap: &str) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET state = 'starting', ip = ?2, cid = ?3, tap = ?4, pid = NULL, error = NULL,
                 upper_alloc_bytes = NULL, started_at = ?5, updated_at = ?5 WHERE id = ?1 AND state = 'stopped'",
                params![id, ip.to_string(), cid, tap, now()],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// The watchdog reaped this sandbox's kept upper: `resume` answers `snapshot_expired` until the row is forgotten.
    pub fn set_expired(&self, id: &str) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET expired_at = ?2 WHERE id = ?1",
                params![id, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Ids of `starting`/`running` rows whose `ttl_s` has run out at `at`, counted from their last (re)start.
    pub fn ttl_due(&self, at: i64) -> R<Vec<String>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id FROM sandboxes WHERE state IN ('starting','running') AND ttl_s IS NOT NULL
                 AND COALESCE(started_at, created_at) + ttl_s <= ?1 ORDER BY id",
            )
            .map_err(e)?;
        let it = st.query_map([at], |r| r.get(0)).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Test hook: move a row's (re)start back in time.
    pub fn set_started_at(&self, id: &str, at: i64) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET started_at = ?2, created_at = MIN(created_at, ?2) WHERE id = ?1",
                params![id, at],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Drop every lease (IP, CID, TAP, PID) and set the final state; the upper is not measured (`upper_alloc_bytes`
    /// cleared). `error` as for [`Self::release_with_alloc`].
    pub fn release(&self, id: &str, state: &str, error: Option<&str>) -> R<()> {
        self.release_with_alloc(id, state, None, error)
    }

    /// Phase 5g: [`Self::release`], recording in the same statement what the row's now dormant upper allocates
    /// (`None`: no kept upper, or unmeasured) and why it ended (`error`; `None` keeps the error it has).
    pub fn release_with_alloc(
        &self,
        id: &str,
        state: &str,
        alloc: Option<u64>,
        error: Option<&str>,
    ) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET ip = NULL, cid = NULL, tap = NULL, pid = NULL, state = ?2, updated_at = ?3,
                 upper_alloc_bytes = ?4, error = COALESCE(?5, error) WHERE id = ?1",
                params![id, state, now(), alloc_to_sql(alloc), error],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Phase 5g: re-measured once its VMM was reaped, a dormant row's cached allocation is updated, only while it is
    /// still in `state` and already measured (a row resumed, destroyed or never measured meanwhile is left alone).
    pub fn refresh_upper_alloc(&self, id: &str, state: &str, alloc: u64) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET upper_alloc_bytes = ?3
                 WHERE id = ?1 AND state = ?2 AND upper_alloc_bytes IS NOT NULL",
                params![id, state, alloc_to_sql(Some(alloc))],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// Tests: set a row's cached dormant allocation directly.
    #[cfg(test)]
    pub fn set_upper_alloc_bytes(&self, id: &str, alloc: Option<u64>) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET upper_alloc_bytes = ?2 WHERE id = ?1",
                params![id, alloc_to_sql(alloc)],
            )
            .map_err(e)?;
        Ok(())
    }

    // ---- OSS Phase 2: persistent sandboxes, names, labels ----

    /// The id of the non-destroyed sandbox named `name` (the partial unique index makes it at most one).
    pub fn id_by_name(&self, name: &str) -> R<Option<String>> {
        self.conn
            .query_row(
                "SELECT id FROM sandboxes WHERE name = ?1 AND state != 'destroyed'",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)
    }

    /// [`Self::list`] narrowed by `f` (labels through SQLite's `json_each`, so every page is full and the cursor
    /// stays the id).
    pub fn list_filtered(&self, f: &ListFilter, cursor: Option<&str>, limit: u32) -> R<Vec<Row>> {
        use rusqlite::types::Value as V;
        let mut sql = format!("SELECT {COLS} FROM sandboxes WHERE state != 'destroyed' AND id > ?1");
        let mut args: Vec<V> = vec![V::Text(cursor.unwrap_or("").to_string())];
        filter_sql(f, &mut sql, &mut args);
        args.push(V::Integer(i64::from(limit)));
        sql.push_str(&format!(" ORDER BY id LIMIT ?{}", args.len()));
        let mut st = self.conn.prepare(&sql).map_err(e)?;
        let it = st.query_map(rusqlite::params_from_iter(args), row).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Every non-destroyed sandbox `f` matches, by id: no page, so none is missed.
    pub fn list_all_filtered(&self, f: &ListFilter) -> R<Vec<Row>> {
        let mut sql = format!("SELECT {COLS} FROM sandboxes WHERE state != 'destroyed'");
        let mut args = Vec::new();
        filter_sql(f, &mut sql, &mut args);
        sql.push_str(" ORDER BY id");
        let mut st = self.conn.prepare(&sql).map_err(e)?;
        let it = st.query_map(rusqlite::params_from_iter(args), row).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// The sandbox gauges of `GET /metrics`, in one statement.
    pub fn metrics_counts(&self) -> R<StateCounts> {
        self.conn
            .query_row(
                "SELECT COALESCE(SUM(state = 'starting'), 0),
                        COALESCE(SUM(state = 'running'), 0),
                        COALESCE(SUM(state = 'stopping'), 0),
                        COALESCE(SUM(state = 'stopped'), 0),
                        COALESCE(SUM(state = 'failed'), 0),
                        COALESCE(SUM(persistent != 0), 0),
                        COALESCE(SUM(persistent = 0), 0),
                        COALESCE(SUM(isolated != 0 AND state IN ('starting','running','stopping')), 0)
                 FROM sandboxes WHERE state != 'destroyed'",
                [],
                |r| {
                    let n = |i: usize| r.get::<_, i64>(i).map(|n| n.max(0) as u64);
                    Ok(StateCounts {
                        starting: n(0)?,
                        running: n(1)?,
                        stopping: n(2)?,
                        stopped: n(3)?,
                        failed: n(4)?,
                        persistent: n(5)?,
                        ephemeral: n(6)?,
                        isolated_active: n(7)?,
                    })
                },
            )
            .map_err(e)
    }

    /// `GET /v1/sandboxes/count`, over the sandboxes `f` matches.
    pub fn counts(&self, f: &ListFilter) -> R<Counts> {
        let mut sql = String::from(
            "SELECT COALESCE(SUM(state IN ('starting','running','stopping')), 0),
                    COALESCE(SUM(state = 'stopped'), 0),
                    COALESCE(SUM(persistent != 0), 0),
                    COALESCE(SUM(persistent = 0), 0)
             FROM sandboxes WHERE state != 'destroyed'",
        );
        let mut args = Vec::new();
        filter_sql(f, &mut sql, &mut args);
        self.conn
            .query_row(&sql, rusqlite::params_from_iter(args), |r| {
                Ok(Counts {
                    active: r.get(0)?,
                    stopped: r.get(1)?,
                    persistent: r.get(2)?,
                    ephemeral: r.get(3)?,
                })
            })
            .map_err(e)
    }

    // ---- Scoped API tokens ----

    /// Records a new token and the digest it is recognised by.
    pub fn insert_token(&self, t: &ScopedToken, digest: &[u8; 32]) -> R<()> {
        let scopes: Vec<&str> = t.scopes.iter().map(|s| s.as_str()).collect();
        self.conn
            .execute(
                &format!(
                    "INSERT INTO api_tokens ({TOKEN_COLS}, digest) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
                ),
                params![
                    t.id,
                    t.name,
                    serde_json::json!(scopes).to_string(),
                    t.sandbox_id,
                    t.label_selector.as_ref().map(labels_to_sql),
                    t.created_at,
                    t.expires_at,
                    t.revoked_at,
                    t.last_used_at,
                    &digest[..],
                ],
            )
            .map_err(e)?;
        Ok(())
    }

    /// The token `id`, revoked and expired ones included, with its digest. For [`crate::auth::authenticate`] alone:
    /// nothing else reads a digest.
    pub fn token_for_auth(&self, id: &str) -> R<Option<(ScopedToken, [u8; 32])>> {
        self.conn
            .query_row(
                &format!("SELECT {TOKEN_COLS}, digest FROM api_tokens WHERE id = ?1"),
                [id],
                |r| Ok((token_row(r)?, r.get(9)?)),
            )
            .optional()
            .map_err(e)
    }

    /// Every token, oldest first; revoked ones only with `include_revoked`. One that does not read back (damaged, or
    /// with a scope only a later version knows) authenticates nobody: it is left out and logged, and hides no other.
    pub fn list_tokens(&self, include_revoked: bool) -> R<Vec<ScopedToken>> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {TOKEN_COLS} FROM api_tokens WHERE revoked_at IS NULL OR ?1 ORDER BY created_at, id"
            ))
            .map_err(e)?;
        let mut rows = st.query([include_revoked]).map_err(e)?;
        let mut out = vec![];
        while let Some(r) = rows.next().map_err(e)? {
            match token_row(r) {
                Ok(t) => out.push(t),
                Err(err) => {
                    let id = r.get::<_, String>(0).unwrap_or_default();
                    eprintln!("home-sandboxd: API token {id:?} left out of the list: {err}");
                }
            }
        }
        Ok(out)
    }

    /// Revokes `id` at `at` and answers when it was revoked (the first time stands); `None`: no such token.
    pub fn revoke_token(&self, id: &str, at: i64) -> R<Option<i64>> {
        self.conn
            .execute(
                "UPDATE api_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                params![id, at],
            )
            .map_err(e)?;
        self.conn
            .query_row("SELECT revoked_at FROM api_tokens WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(e)
    }

    /// Tests: any SQL on the state DB (aging or damaging a token).
    #[cfg(test)]
    pub fn raw(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }

    /// `(id, disk_gib, state, upper_alloc_bytes)` of every non-destroyed persistent row (the persistent quota).
    pub fn persistent_rows(&self) -> R<Vec<HolderRow>> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id, disk_gib, state, upper_alloc_bytes FROM sandboxes
                 WHERE persistent = 1 AND state != 'destroyed' ORDER BY id",
            )
            .map_err(e)?;
        let it = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, alloc_from_sql(r.get(3)?)))
            })
            .map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Ids of the `running` persistent rows (`graceful_shutdown_persistent`).
    pub fn running_persistent(&self) -> R<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM sandboxes WHERE persistent = 1 AND state = 'running' ORDER BY id")
            .map_err(e)?;
        let it = st.query_map([], |r| r.get(0)).map_err(e)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
    }

    /// Set (or clear) `needs_fsck`, whatever the state.
    pub fn set_needs_fsck(&self, id: &str, needs: bool) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET needs_fsck = ?2 WHERE id = ?1",
                params![id, i64::from(needs)],
            )
            .map_err(e)?;
        Ok(())
    }

    /// A clean `e2fsck` of a `stopped` row's upper: `needs_fsck` cleared and the repaired upper's allocation recorded
    /// in one statement. `false` when the row is no longer `stopped`.
    pub fn fsck_passed(&self, id: &str, alloc: Option<u64>) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET needs_fsck = 0, upper_alloc_bytes = COALESCE(?2, upper_alloc_bytes)
                 WHERE id = ?1 AND state = 'stopped'",
                params![id, alloc_to_sql(alloc)],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// An `e2fsck` that could not repair a `stopped` row's upper: `needs_fsck` set, and with `failed` (an ephemeral
    /// sandbox) the row made `failed` with that error in the same statement. `false` when it is no longer `stopped`.
    pub fn fsck_failed(&self, id: &str, failed: Option<&str>) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET needs_fsck = 1,
                 state = CASE WHEN ?2 IS NULL THEN state ELSE 'failed' END, error = COALESCE(?2, error),
                 updated_at = CASE WHEN ?2 IS NULL THEN updated_at ELSE ?3 END
                 WHERE id = ?1 AND state = 'stopped'",
                params![id, failed, now()],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    /// [`Self::release_with_alloc`] that also sets `needs_fsck` in the same statement (a sandbox's stop: a
    /// crash can never leave it `stopped` with a cut upper and no flag).
    pub fn release_dormant(
        &self,
        id: &str,
        state: &str,
        alloc: Option<u64>,
        needs_fsck: bool,
        error: Option<&str>,
    ) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET ip = NULL, cid = NULL, tap = NULL, pid = NULL, state = ?2, updated_at = ?3,
                 upper_alloc_bytes = ?4, needs_fsck = ?5, error = COALESCE(?6, error) WHERE id = ?1",
                params![
                    id,
                    state,
                    now(),
                    alloc_to_sql(alloc),
                    i64::from(needs_fsck),
                    error
                ],
            )
            .map_err(e)?;
        Ok(())
    }

    /// `PATCH`: the row's persistence, name, labels and TTL, unless it is `destroyed` or `failed` (`false`). A name
    /// another non-destroyed sandbox holds is refused by the unique index ([`NAME_CONFLICT`]).
    pub fn update_meta(&self, id: &str, m: &Meta) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET persistent = ?2, name = ?3, labels = ?4, ttl_s = ?5
                 WHERE id = ?1 AND state NOT IN ('destroyed', 'failed')",
                params![
                    id,
                    i64::from(m.persistent),
                    m.name,
                    labels_to_sql(&m.labels),
                    m.ttl_s
                ],
            )
            .map_err(e_named)?;
        Ok(n == 1)
    }

    /// Startup reconcile of a persistent row: leases dropped, the row in `state` with `needs_fsck` and (when given)
    /// `error`, its upper's allocation recorded; `updated_at` is now (the stop happened at this restart). OSS Phase 2
    /// Step 4 M2: a row that was `failed` with an error already keeps that error (the original cause), so restarts never
    /// overwrite it with what they see of its leftovers.
    pub fn recover_persistent(
        &self,
        id: &str,
        state: &str,
        needs_fsck: bool,
        alloc: Option<u64>,
        error: Option<&str>,
    ) -> R<()> {
        self.conn
            .execute(
                "UPDATE sandboxes SET ip = NULL, cid = NULL, tap = NULL, pid = NULL, state = ?2, needs_fsck = ?3,
                 upper_alloc_bytes = ?4,
                 error = CASE WHEN state = 'failed' AND error IS NOT NULL THEN error ELSE COALESCE(?5, error) END,
                 updated_at = ?6 WHERE id = ?1",
                params![id, state, i64::from(needs_fsck), alloc_to_sql(alloc), error, now()],
            )
            .map_err(e)?;
        Ok(())
    }

    /// OSS Phase 2 `rebase`: a `stopped` persistent row now boots on `base` (`base_sha256`). With `fresh_upper` (a
    /// `workspace_only` rebase swapped in a new, `e2fsck`-clean upper) `needs_fsck` is cleared and the new upper's
    /// allocation recorded too. `scrub_targets` is what the kept files carry from the bases left behind: in the same
    /// statement, so no row is ever on a new base without it. `false` when the row is no longer a `stopped` persistent one.
    pub fn rebase(
        &self,
        id: &str,
        base: &str,
        sha256: &str,
        scrub_targets: &str,
        fresh_upper: bool,
        alloc: Option<u64>,
    ) -> R<bool> {
        let n = self
            .conn
            .execute(
                "UPDATE sandboxes SET base = ?2, base_sha256 = ?3,
                 needs_fsck = CASE WHEN ?4 THEN 0 ELSE needs_fsck END,
                 upper_alloc_bytes = CASE WHEN ?4 THEN ?5 ELSE upper_alloc_bytes END, scrub_targets = ?6
                 WHERE id = ?1 AND state = 'stopped' AND persistent = 1",
                params![id, base, sha256, fresh_upper, alloc_to_sql(alloc), scrub_targets],
            )
            .map_err(e)?;
        Ok(n == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn row(id: &str, ip: Option<Ipv4Addr>, cid: Option<u32>, state: &str) -> Row {
        Row {
            id: id.into(),
            thread: "thr_x".into(),
            project: None,
            image: "smoke-docker".into(),
            state: state.into(),
            vcpu: 2,
            mem_mib: 1024,
            disk_gib: 8,
            ip,
            cid,
            tap: None,
            pid: None,
            created_at: now(),
            started_at: None,
            error: None,
            base: None,
            base_sha256: None,
            ttl_s: None,
            inbound: "home-only".into(),
            isolated: false,
            expired_at: None,
            upper_alloc_bytes: None,
            persistent: false,
            needs_fsck: false,
            name: None,
            labels: BTreeMap::new(),
            scrub_targets: String::new(),
        }
    }

    #[test]
    fn ip_and_cid_pool_exhaust_and_release() {
        let db = Db::open_memory().unwrap();
        let cfg = Config {
            ip_first: Ipv4Addr::new(10, 200, 0, 10),
            ip_last: Ipv4Addr::new(10, 200, 0, 12),
            cid_last: 5,
            ..Config::default()
        };
        let mut ids = vec![];
        for i in 0..3 {
            let ip = db.free_ip(&cfg).unwrap().unwrap();
            let cid = db.free_cid(&cfg).unwrap().unwrap();
            assert_eq!(ip, Ipv4Addr::new(10, 200, 0, 10 + i));
            assert_eq!(cid, 3 + i as u32);
            let id = format!("sbx_{i}");
            db.insert(&row(&id, Some(ip), Some(cid), "running")).unwrap();
            ids.push(id);
        }
        assert_eq!(db.free_ip(&cfg).unwrap(), None);
        assert_eq!(db.free_cid(&cfg).unwrap(), None);
        // a duplicate lease is refused by the unique index
        assert!(db
            .insert(&row(
                "sbx_dup",
                Some(Ipv4Addr::new(10, 200, 0, 10)),
                None,
                "starting"
            ))
            .is_err());
        db.release(&ids[1], "destroyed", None).unwrap();
        assert_eq!(db.free_ip(&cfg).unwrap(), Some(Ipv4Addr::new(10, 200, 0, 11)));
        assert_eq!(db.free_cid(&cfg).unwrap(), Some(4));
        let hs = db.host_state().unwrap();
        assert_eq!((hs.active_vms, hs.allocated_mib, hs.allocated_vcpu), (2, 2048, 4));
        assert_eq!(db.list(None, 10).unwrap().len(), 2);
        assert_eq!(db.list(Some("sbx_0"), 10).unwrap()[0].id, "sbx_2");
    }

    #[test]
    fn disk_holders_reap_and_prune() {
        let db = Db::open_memory().unwrap();
        for (id, state) in [
            ("sbx_a", "running"),
            ("sbx_b", "stopped"),
            ("sbx_c", "failed"),
            ("sbx_d", "destroyed"),
            ("sbx_e", "starting"),
        ] {
            db.insert(&row(id, None, None, state)).unwrap();
        }
        let mut h: Vec<(String, String)> = db
            .disk_holders()
            .unwrap()
            .into_iter()
            .map(|(i, _, st, _)| (i, st))
            .collect();
        h.sort();
        let want = [("sbx_a", "running"), ("sbx_b", "stopped"), ("sbx_e", "starting")];
        assert_eq!(h, want.map(|(i, st)| (i.to_string(), st.to_string())));
        // Phase 5: only the `starting` row is charged as not yet resident (row() is 1024 MiB / 2 vCPU).
        let hs = db.host_state().unwrap();
        assert_eq!((hs.active_vms, hs.allocated_mib), (2, 2048));
        assert_eq!((hs.starting_vms, hs.starting_mib), (1, 1024));
        assert!(db.reapable(now() - 100, now() - 100).unwrap().is_empty());
        for id in ["sbx_a", "sbx_b", "sbx_c", "sbx_d"] {
            db.set_updated_at(id, now() - 1000).unwrap();
        }
        assert_eq!(db.reapable(now() - 100, now() - 100).unwrap(), ["sbx_b", "sbx_c"]);
        // Phase 5: separate TTLs, a 14-day stopped one and a 24 h failed one.
        assert_eq!(db.reapable(now() - 2000, now() - 100).unwrap(), ["sbx_c"]);
        assert_eq!(db.reapable(now() - 100, now() - 2000).unwrap(), ["sbx_b"]);
        assert_eq!(db.prune_destroyed(now() - 100).unwrap(), 1);
        assert!(db.get("sbx_d").unwrap().is_none());
    }

    #[test]
    fn oldest_stopped_is_lru_and_leases_clear_without_aging() {
        let db = Db::open_memory().unwrap();
        for (id, state, age) in [
            ("sbx_a", "stopped", 100),
            ("sbx_b", "stopped", 300),
            ("sbx_c", "running", 900),
            ("sbx_d", "stopped", 300),
            ("sbx_e", "failed", 999),
            ("sbx_f", "destroyed", 999),
            ("sbx_g", "stopped", 50),
        ] {
            db.insert(&row(id, None, None, state)).unwrap();
            db.set_updated_at(id, now() - age).unwrap();
        }
        let ids = |v: Vec<(String, u32)>| v.into_iter().map(|(i, _)| i).collect::<Vec<_>>();
        // Oldest first, ties by id; only stopped rows.
        assert_eq!(
            ids(db.oldest_stopped(10).unwrap()),
            ["sbx_b", "sbx_d", "sbx_a", "sbx_g"]
        );
        assert_eq!(ids(db.oldest_stopped(2).unwrap()), ["sbx_b", "sbx_d"]);
        assert_eq!(db.oldest_stopped(1).unwrap()[0].1, 8);
        // A stale lease on a stopped row clears; updated_at and state stay.
        db.insert(&row(
            "sbx_h",
            Some("10.200.0.20".parse().unwrap()),
            Some(9),
            "stopped",
        ))
        .unwrap();
        db.set_updated_at("sbx_h", now() - 5000).unwrap();
        assert!(db.clear_stopped_leases("sbx_h", Some(4096)).unwrap());
        let h = db.get("sbx_h").unwrap().unwrap();
        assert_eq!(
            (h.state.as_str(), h.ip, h.cid, h.tap, h.pid),
            ("stopped", None, None, None, None)
        );
        assert_eq!(db.oldest_stopped(1).unwrap()[0].0, "sbx_h", "kept its age");
        assert!(
            !db.clear_stopped_leases("sbx_c", Some(1)).unwrap(),
            "only stopped rows"
        );
        assert_eq!(
            db.get("sbx_h").unwrap().unwrap().upper_alloc_bytes,
            Some(4096),
            "backfilled"
        );
        assert_eq!(db.get("sbx_c").unwrap().unwrap().upper_alloc_bytes, None);
        // Eviction: stopped -> destroyed + expired in one statement; anything else is left alone.
        assert!(db.expire_and_destroy("sbx_h", None).unwrap());
        let h = db.get("sbx_h").unwrap().unwrap();
        assert_eq!((h.state.as_str(), h.ip, h.tap), ("destroyed", None, None));
        assert_eq!(h.upper_alloc_bytes, None, "Phase 5g: an evicted upper is gone");
        assert!(h.expired_at.is_some());
        assert!(
            !db.expire_and_destroy("sbx_h", None).unwrap(),
            "already destroyed"
        );
        assert!(
            !db.expire_and_destroy("sbx_c", None).unwrap(),
            "running rows are never evicted"
        );
        assert_eq!(db.get("sbx_c").unwrap().unwrap().state, "running");
    }

    #[test]
    fn phase2_database_gains_the_base_column() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE sandboxes (id TEXT PRIMARY KEY, thread TEXT NOT NULL, project TEXT, image TEXT NOT NULL,
                 state TEXT NOT NULL, vcpu INTEGER NOT NULL, mem_mib INTEGER NOT NULL, disk_gib INTEGER NOT NULL,
                 ip TEXT, cid INTEGER, tap TEXT, pid INTEGER, created_at INTEGER NOT NULL, started_at INTEGER,
                 updated_at INTEGER NOT NULL, error TEXT);
                 INSERT INTO sandboxes VALUES ('sbx_old','t',NULL,'smoke-docker','stopped',1,512,4,NULL,NULL,NULL,
                 NULL,1,NULL,1,NULL);",
            )
            .unwrap();
        }
        let db = Db::open(&p).unwrap();
        let old = db.get("sbx_old").unwrap().unwrap();
        assert_eq!((old.base.as_deref(), old.base_image()), (None, "smoke-docker"));
        assert_eq!(old.base_sha256, None, "booted before P1-1: no recorded base");
        db.set_base_sha256("sbx_old", "ab12").unwrap();
        assert_eq!(
            db.get("sbx_old").unwrap().unwrap().base_sha256.as_deref(),
            Some("ab12")
        );
        let mut r = row("sbx_new", None, None, "starting");
        r.image = "my-warm".into();
        r.base = Some("rust-dev".into());
        db.insert(&r).unwrap();
        assert_eq!(db.get("sbx_new").unwrap().unwrap().base_image(), "rust-dev");
        drop(db);
        let db = Db::open(&p).unwrap(); // idempotent
                                        // Phase 4 columns: an old row reads as no TTL, home-only, not isolated, not expired.
        let old = db.get("sbx_old").unwrap().unwrap();
        assert_eq!(
            (old.ttl_s, old.inbound.as_str(), old.isolated, old.expired_at),
            (None, "home-only", false, None)
        );
        assert_eq!(old.scrub_targets, "");
        let mut r = row("sbx_p4", None, None, "running");
        r.ttl_s = Some(60);
        r.inbound = "open".into();
        r.isolated = true;
        db.insert(&r).unwrap();
        let got = db.get("sbx_p4").unwrap().unwrap();
        assert_eq!(
            (got.ttl_s, got.inbound.as_str(), got.isolated),
            (Some(60), "open", true)
        );
        assert!(db.ttl_due(now()).unwrap().is_empty());
        db.set_started_at("sbx_p4", now() - 61).unwrap();
        assert_eq!(db.ttl_due(now()).unwrap(), ["sbx_p4"]);
        db.set_expired("sbx_p4").unwrap();
        assert!(db.get("sbx_p4").unwrap().unwrap().expired_at.is_some());
    }

    #[test]
    fn resume_takes_fresh_leases_only_from_stopped() {
        let db = Db::open_memory().unwrap();
        db.insert(&row("sbx_s", None, None, "stopped")).unwrap();
        db.set_error("sbx_s", "VM exited").unwrap();
        db.insert(&row(
            "sbx_r",
            Some(Ipv4Addr::new(10, 200, 0, 10)),
            Some(3),
            "running",
        ))
        .unwrap();
        // The lease of a live row is refused by the unique index, whatever the state check says.
        assert!(db
            .resume_lease("sbx_s", Ipv4Addr::new(10, 200, 0, 10), 4, "sbx-s")
            .is_err());
        assert!(db
            .resume_lease("sbx_s", Ipv4Addr::new(10, 200, 0, 11), 4, "sbx-s")
            .unwrap());
        let r = db.get("sbx_s").unwrap().unwrap();
        assert_eq!(
            (r.state.as_str(), r.cid, r.tap.as_deref(), r.error),
            ("starting", Some(4), Some("sbx-s"), None)
        );
        assert!(r.started_at.is_some());
        // Not stopped any more: nothing changes.
        assert!(!db
            .resume_lease("sbx_s", Ipv4Addr::new(10, 200, 0, 12), 5, "sbx-t")
            .unwrap());
        assert!(!db
            .resume_lease("sbx_r", Ipv4Addr::new(10, 200, 0, 12), 5, "sbx-t")
            .unwrap());
    }

    #[test]
    fn phase5g_upper_alloc_bytes_migrates_in_place_and_follows_every_transition() {
        // A Phase 5f database (every column but upper_alloc_bytes) gains it in place; old rows read as unmeasured.
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE sandboxes (id TEXT PRIMARY KEY, thread TEXT NOT NULL, project TEXT, image TEXT NOT NULL,
                 state TEXT NOT NULL, vcpu INTEGER NOT NULL, mem_mib INTEGER NOT NULL, disk_gib INTEGER NOT NULL,
                 ip TEXT, cid INTEGER, tap TEXT, pid INTEGER, created_at INTEGER NOT NULL, started_at INTEGER,
                 updated_at INTEGER NOT NULL, error TEXT, base TEXT, base_sha256 TEXT, ttl_s INTEGER,
                 inbound TEXT NOT NULL DEFAULT 'home-only', isolated INTEGER NOT NULL DEFAULT 0, expired_at INTEGER);
                 INSERT INTO sandboxes (id, thread, image, state, vcpu, mem_mib, disk_gib, created_at, updated_at)
                 VALUES ('sbx_old','t','smoke-docker','stopped',1,512,4,1,1),
                        ('sbx_bad','t','smoke-docker','failed',1,512,4,1,1);",
            )
            .unwrap();
        }
        let db = Db::open(&p).unwrap();
        assert_eq!(db.get("sbx_old").unwrap().unwrap().upper_alloc_bytes, None);
        assert_eq!(
            db.disk_holders().unwrap(),
            [("sbx_old".to_string(), 4, "stopped".to_string(), None)]
        );
        assert_eq!(db.failed_rows().unwrap(), [("sbx_bad".to_string(), 4, None)]);
        drop(db);
        let db = Db::open(&p).unwrap(); // idempotent
                                        // Startup reconcile backfills a kept stopped row.
        assert!(db.clear_stopped_leases("sbx_old", Some(3 << 20)).unwrap());
        assert_eq!(db.disk_holders().unwrap()[0].3, Some(3 << 20));
        // resume: live again, the cache goes in the same statement.
        assert!(db
            .resume_lease("sbx_old", Ipv4Addr::new(10, 200, 0, 10), 3, "sbx-old")
            .unwrap());
        assert_eq!(db.get("sbx_old").unwrap().unwrap().upper_alloc_bytes, None);
        // A stop records the reclaimed upper's allocation with the release.
        db.release_with_alloc("sbx_old", "stopped", Some(7 << 20), None)
            .unwrap();
        let r = db.get("sbx_old").unwrap().unwrap();
        assert_eq!(
            (r.state.as_str(), r.ip, r.upper_alloc_bytes),
            ("stopped", None, Some(7 << 20))
        );
        // Re-measured after the reap: only a measured row still in that state.
        assert!(db.refresh_upper_alloc("sbx_old", "stopped", 8 << 20).unwrap());
        assert!(!db.refresh_upper_alloc("sbx_old", "failed", 9 << 20).unwrap());
        assert_eq!(
            db.get("sbx_old").unwrap().unwrap().upper_alloc_bytes,
            Some(8 << 20)
        );
        assert!(!db.refresh_upper_alloc("sbx_new_none", "stopped", 1).unwrap());
        // A failed resume keeps its upper: measured, it is listed with its allocation.
        db.release_with_alloc("sbx_bad", "failed", Some(5 << 20), None)
            .unwrap();
        assert_eq!(
            db.failed_rows().unwrap(),
            [("sbx_bad".to_string(), 4, Some(5 << 20))]
        );
        // A plain release (destroy, or a teardown that lost its upper) clears it.
        db.release("sbx_bad", "destroyed", None).unwrap();
        assert_eq!(db.get("sbx_bad").unwrap().unwrap().upper_alloc_bytes, None);
        // Eviction clears it with the destroy.
        assert!(db.expire_and_destroy("sbx_old", None).unwrap());
        assert_eq!(db.get("sbx_old").unwrap().unwrap().upper_alloc_bytes, None);
        // A new row is inserted as given (a `starting` one unmeasured).
        db.insert(&row("sbx_new", None, None, "starting")).unwrap();
        assert_eq!(db.get("sbx_new").unwrap().unwrap().upper_alloc_bytes, None);
        let mut m = row("sbx_m", None, None, "stopped");
        m.upper_alloc_bytes = Some(42);
        db.insert(&m).unwrap();
        assert_eq!(db.get("sbx_m").unwrap().unwrap(), m);
    }

    /// A final state and its reason are one statement: `Some` is written with the state, `None` keeps what the row has.
    #[test]
    fn a_release_sets_its_error_with_the_state_or_keeps_the_one_it_has() {
        type End = fn(&Db, &str, Option<&str>);
        // (what, the state it starts from, the one it ends in, the call)
        let ends: [(&str, &str, &str, End); 4] = [
            ("release", "running", "destroyed", |db, id, why| {
                db.release(id, "destroyed", why).unwrap()
            }),
            ("release_with_alloc", "running", "failed", |db, id, why| {
                db.release_with_alloc(id, "failed", Some(4096), why).unwrap()
            }),
            ("release_dormant", "running", "stopped", |db, id, why| {
                db.release_dormant(id, "stopped", Some(4096), true, why).unwrap()
            }),
            ("expire_and_destroy", "stopped", "destroyed", |db, id, why| {
                assert!(db.expire_and_destroy(id, why).unwrap())
            }),
        ];
        for (what, from, to, end) in ends {
            for (had, why, want) in [
                (None, None, None),
                (None, Some("new"), Some("new")),
                (Some("old"), None, Some("old")),
                (Some("old"), Some("new"), Some("new")),
            ] {
                let db = Db::open_memory().unwrap();
                let mut r = row("sbx_e", Some(Ipv4Addr::new(10, 200, 0, 10)), Some(3), from);
                r.error = had.map(String::from);
                db.insert(&r).unwrap();
                // Another row is never touched.
                db.insert(&row("sbx_other", None, None, "stopped")).unwrap();
                let writes = db.conn.total_changes();
                end(&db, "sbx_e", why);
                assert_eq!(
                    db.conn.total_changes() - writes,
                    1,
                    "{what}: one row, written once"
                );
                let r = db.get("sbx_e").unwrap().unwrap();
                assert_eq!(
                    (r.state.as_str(), r.error.as_deref(), r.ip, r.cid),
                    (to, want, None, None),
                    "{what}: had {had:?}, given {why:?}"
                );
                assert_eq!(db.get("sbx_other").unwrap().unwrap().error, None, "{what}");
            }
        }
        // Refused (not `stopped`): its error is not written either.
        let db = Db::open_memory().unwrap();
        db.insert(&row("sbx_live", None, None, "running")).unwrap();
        assert!(!db.expire_and_destroy("sbx_live", Some("new")).unwrap());
        let r = db.get("sbx_live").unwrap().unwrap();
        assert_eq!((r.state.as_str(), r.error), ("running", None));
    }

    #[test]
    fn wal_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/state.db");
        let db = Db::open(&p).unwrap();
        let mode: String = db
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        db.insert(&row("sbx_a", None, None, "starting")).unwrap();
        assert!(db.set_running("sbx_a").unwrap());
        assert!(!db.set_running("sbx_a").unwrap());
        drop(db);
        let db = Db::open(&p).unwrap();
        assert_eq!(db.get("sbx_a").unwrap().unwrap().state, "running");
    }
}
