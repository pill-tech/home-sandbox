//! `POST /v1/bases/build`: an EROFS base from an OCI image.
//!
//! The daemon is root on the host, so it never unpacks, mounts or parses an image. It starts a throwaway builder VM (an
//! ordinary ephemeral sandbox: admission, its own uid, a capped disk, the sandbox network), has the guest agent there
//! do all of it (`sbx-guest-agent build-oci`), and takes back two regular files over the agent's sync stream:
//! `base.erofs` and `meta.json`. What the guest sends is not trusted either: the tar may hold nothing else, both sizes
//! are capped while they arrive, the pool floor is checked again as the file grows, the EROFS magic and the SHA-256 are
//! checked here, and only checked fields of `meta.json` are kept. The kernel that will mount the image is a guest's.
//!
//! Registry credentials go to the builder on its stdin only: never an argument, a log line, a file or an error.
//!
//! The build runs in its own task, so a client that hangs up cannot leave a VM behind. The builder is destroyed on every
//! path ([`Builder`]), before the base is installed. The install (under [`Manager::base_lock`]) puts the image in
//! `.store/<sha256>.erofs`, what it was made from in `.store/<sha256>.meta.json`, and points the alias
//! `<name>.erofs` at it, each by an atomic rename: a crash leaves the old base or the new one.

use crate::admission;
use crate::bases::{next_sync_frame, SyncFrame};
use crate::config::{Config, MIB};
use crate::db::now;
use crate::manager::{CreateReq, Fail, Manager, ERR_BASE_NOT_FOUND, ERR_INVALID_INPUT};
use crate::storage;
use crate::vsock;
use sbx_proto::asyncio::{read_msg, write_msg};
use sbx_proto::cred_env;
use sbx_proto::oci::{valid_digest, ImageRef, BASE_UUID_AT, BASE_UUID_TAG};
use sbx_proto::{ExecStart, Message};
use sbx_snapstore::ScrubTargets;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

/// `409`: a base (or warm base) of that name is there and `replace` was not given.
pub const ERR_BASE_EXISTS: &str = "base_exists";
/// `413`: the unpacked image or the packed base is over its cap.
pub const ERR_BASE_TOO_LARGE: &str = "base_too_large";
/// `422`: the image could not be made into a base (not there, refused, hostile, unsupported) or the builder failed.
pub const ERR_BASE_BUILD_FAILED: &str = "base_build_failed";
/// `504`: the build did not finish in `timeout_s`.
pub const ERR_BASE_BUILD_TIMEOUT: &str = "base_build_timeout";

/// The only platform built.
pub const PLATFORM: &str = "linux/amd64";
/// Bases a builder is looked for in, in this order, when nobody names one.
const BUILDERS: [&str; 3] = ["base", "dev", "docker"];
const DEFAULT_VCPU: u32 = 2;
const DEFAULT_MEM_MIB: u32 = 2048;
const DEFAULT_DISK_GIB: u32 = 16;
/// The least a build may be given.
pub const MIN_TIMEOUT_S: u64 = 30;
const MAX_ENTRIES: u64 = 500_000;
const MAX_LAYERS: u32 = 128;
/// `build-oci`'s exit code for an image over a cap.
const EXIT_TOO_LARGE: i32 = 3;
/// The builder's last words kept.
const STDERR_TAIL: usize = 4096;
/// The most of a `meta.json`, the guest's or the store's own.
pub const MAX_META: u64 = 256 * 1024;
/// Every temporary file of a build in `.store` starts with this.
const TMP_PREFIX: &str = ".tmp-build-";
const EROFS_MAGIC: [u8; 4] = 0xe0f5_e1e2_u32.to_le_bytes();

fn coded(status: u16, code: &'static str, m: impl Into<String>) -> Fail {
    Fail::Coded(status, code, m.into())
}

fn invalid(m: impl Into<String>) -> Fail {
    coded(400, ERR_INVALID_INPUT, m)
}

fn failed(m: impl Into<String>) -> Fail {
    coded(422, ERR_BASE_BUILD_FAILED, m)
}

/// Registry credentials. `Debug` never shows them.
#[derive(Clone, PartialEq, Eq)]
pub enum RegistryAuth {
    Login { username: String, secret: String },
    Token(String),
}

impl std::fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistryAuth(redacted)")
    }
}

impl RegistryAuth {
    /// `{"username", "password"}` or `{"token"}`. Read by hand: a JSON library's error may repeat the value.
    pub fn from_json(v: &Value) -> Result<RegistryAuth, Fail> {
        let bad = || {
            invalid("registry_auth must be {\"username\", \"password\"} or {\"token\"}, printable strings of at most 8192 bytes")
        };
        let o = v.as_object().ok_or_else(bad)?;
        let get = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 8192 && !s.chars().any(char::is_control))
                .map(str::to_string)
        };
        match (o.len(), get("username"), get("password"), get("token")) {
            (2, Some(username), Some(secret), None) if !username.contains(':') => {
                Ok(RegistryAuth::Login { username, secret })
            }
            (1, None, None, Some(t))
                if t.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\') =>
            {
                Ok(RegistryAuth::Token(t))
            }
            _ => Err(bad()),
        }
    }

    /// The line the builder reads.
    fn stdin(&self) -> Vec<u8> {
        match self {
            RegistryAuth::Login { username, secret } => {
                json!({"username": username, "password": secret})
            }
            RegistryAuth::Token(t) => json!({ "token": t }),
        }
        .to_string()
        .into_bytes()
    }

    /// `text` without the secret, should the builder ever repeat it.
    fn redact(&self, text: String) -> String {
        let (RegistryAuth::Login { secret: s, .. } | RegistryAuth::Token(s)) = self;
        text.replace(s.as_str(), "***")
    }
}

/// The label of a builder's sandbox.
const BUILDER_LABEL: (&str, &str) = ("home-sandbox/role", "base-builder");

/// Whether a sandbox with `labels` builds a base. The base it makes is in its `/workspace` and the registry's credentials
/// are in its memory, so whoever works in it has what the scope `bases` guards: no scoped token gets there.
pub fn is_builder(labels: &BTreeMap<String, String>) -> bool {
    labels.get(BUILDER_LABEL.0).is_some_and(|v| v == BUILDER_LABEL.1)
}

#[derive(Clone, Debug, Default)]
pub struct BuildReq {
    pub name: String,
    pub from_image: String,
    pub replace: bool,
    pub builder_base: Option<String>,
    pub platform: Option<String>,
    pub vcpu: Option<u32>,
    pub mem_mib: Option<u32>,
    pub disk_gib: Option<u32>,
    pub timeout_s: Option<u64>,
    pub registry_auth: Option<RegistryAuth>,
}

/// What a base was built from, as `GET /v1/bases` shows it (`source`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub oci_ref: String,
    pub oci_digest: String,
    pub platform: String,
    pub built_at: String,
    pub layer_count: u32,
    pub working_dir: String,
    pub user: String,
}

/// `.store/<sha256>.meta.json`, written by the daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMeta {
    pub schema_version: u32,
    pub erofs_sha256: String,
    pub bytes: u64,
    pub unpacked_bytes: u64,
    pub compression: String,
    pub source: Source,
    /// Every directory a command on this base may take for its home, whatever a sandbox on it writes later: what the
    /// isolation pass scrubs besides `/root` and `/home/*` ([`scrub_targets_of`]). `null` (`Some(None)`): the builder
    /// could not say. Not there (`None`): it was never asked.
    #[serde(default, deserialize_with = "given", skip_serializing_if = "Option::is_none")]
    pub homes: Option<Option<Vec<String>>>,
    /// Every sign-in the image's environment puts outside a home (`CARGO_HOME` and the like, [`cred_env`]): scrubbed
    /// too. `null` or not there: as above.
    #[serde(default, deserialize_with = "given", skip_serializing_if = "Option::is_none")]
    pub cred_paths: Option<Option<Vec<String>>>,
    /// The [`cred_env::CRED_TABLE_VERSION`] its builder looked with; 0: from before there was one.
    #[serde(default)]
    pub cred_table_version: u32,
}

/// A field that is there, `null` included: with `default`, a missing one stays `None`.
fn given<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// `<store>/<sha256>.meta.json`.
pub fn meta_path(cfg: &Config, sha256: &str) -> PathBuf {
    storage::store_dir(cfg).join(format!("{sha256}.meta.json"))
}

/// The record of `.store/<sha256>.erofs` (never read through a symlink). `Ok(None)`: there is none, as for every base
/// that was not built from an image here.
fn record_of(cfg: &Config, sha256: &str) -> Result<Option<StoreMeta>, String> {
    let p = meta_path(cfg, sha256);
    let bad = |e: String| format!("{}: {e}", p.display());
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(e.to_string())),
    };
    if !f.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_META) {
        return Err(bad("not a regular file, or too large".into()));
    }
    let mut b = vec![];
    f.take(MAX_META)
        .read_to_end(&mut b)
        .map_err(|e| bad(e.to_string()))?;
    let m: StoreMeta = serde_json::from_slice(&b).map_err(|e| bad(e.to_string()))?;
    if m.erofs_sha256 != sha256 {
        return Err(bad("it describes another image".into()));
    }
    Ok(Some(m))
}

/// What `.store/<sha256>.erofs` was built from, when that is on record.
pub fn source_of(cfg: &Config, sha256: &str) -> Option<Source> {
    record_of(cfg, sha256).ok().flatten().map(|m| m.source)
}

/// What the isolation pass must scrub on base `sha256` besides `/root` and `/home/*`, from the daemon's own record: never
/// from a sandbox's disk. Nothing for a base that was not built from an image; an error when it was, and they are not
/// known. `erofs`: the file of that very base, asked which it is when there is no record (one copied from another host has
/// none); `None` when it is gone. What another file says decides nothing, so a caller that needs the answer to hold checks
/// the file's hash first.
pub fn scrub_targets_of(cfg: &Config, sha256: &str, erofs: Option<&Path>) -> Result<ScrubTargets, String> {
    let Some(m) = record_of(cfg, sha256)? else {
        let erofs = erofs.ok_or(
            "the file of the base it is on is gone, and whether that was built from an OCI image is not on record \
             (put that base back)",
        )?;
        return match built_from_image(erofs) {
            Ok(false) => Ok(ScrubTargets::default()),
            Ok(true) => Err(NOT_ON_RECORD.into()),
            Err(e) => Err(format!("{}: {e}", erofs.display())),
        };
    };
    if m.cred_table_version < cfg.cred_table_version {
        return Err(OLD_RECORD.into());
    }
    match (m.homes, m.cred_paths) {
        (None, _) | (_, None) => Err(NOT_ON_RECORD.into()),
        (Some(None), _) | (_, Some(None)) => Err(NOT_KNOWABLE.into()),
        (Some(Some(homes)), Some(Some(cred_paths)))
            if valid_homes(&homes) && cred_env::valid_paths(&cred_paths) =>
        {
            Ok(ScrubTargets {
                homes,
                cred_paths,
                cred_table_version: m.cred_table_version,
            })
        }
        _ => Err(NOT_ON_RECORD.into()),
    }
}

/// Its builder knew fewer places than this daemon: what it did not look for is not in the record.
const OLD_RECORD: &str =
    "its OCI base was built by an older release, which did not look everywhere for where commands keep \
                          their sign-ins (build that base again, on a builder base of this release)";

/// The same of the list kept with a disk: it stays as it was made, whatever record its bases have by now.
const OLD_CARRIED: &str =
    "its disk carries files from an OCI base built by an older release, which did not look everywhere for where \
     commands keep their sign-ins (build that base again, on a builder base of this release, and save a new warm base \
     from a new sandbox on it)";

const NOT_ON_RECORD: &str =
    "where commands on its OCI base have their home and keep their sign-ins is not on record \
                             (build that base again)";

/// The builder looked and answered `null`: the same image gives the same answer again.
const NOT_KNOWABLE: &str = "the image of its OCI base does not say where commands have their home or keep their sign-ins: \
                            HOME, or a variable like CARGO_HOME or KUBECONFIG, is a relative path, has `..` in it or \
                            leads through a symlink that cannot be followed, or the file it names is itself a symlink \
                            (building the same image again does not help: set an absolute path without such a link in \
                            the image)";

/// Whether the EROFS image `p` has the UUID our builder gives: a few bytes at a fixed place, like the magic. Nothing of
/// the image is parsed.
fn built_from_image(p: &Path) -> io::Result<bool> {
    let mut b = [0u8; BASE_UUID_TAG.len()];
    match std::fs::File::open(p)?.read_exact_at(&mut b, BASE_UUID_AT) {
        Ok(()) => Ok(b == BASE_UUID_TAG),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// The most a disk carries from the bases it was on: far more than any use, and each list still fits one argument of
/// the pass.
const MAX_CARRIED: usize = 1024;
const MAX_CARRIED_LEN: usize = 64 * 1024;

/// Whether `t` may be carried: every entry is one a base's record may hold, and there are not too many.
pub fn valid_carried(t: &ScrubTargets) -> bool {
    let fits = |l: &[String]| {
        l.len() <= MAX_CARRIED && l.iter().map(|p| p.len() + 1).sum::<usize>() <= MAX_CARRIED_LEN
    };
    fits(&t.homes)
        && fits(&t.cred_paths)
        && t.homes.iter().all(|h| plain_home(h))
        && t.cred_paths.iter().all(|p| cred_env::valid_path(p))
}

/// Refuses, for an isolated sandbox, what a disk carries when a base it was on was looked through with an older table
/// than this daemon's, or with none on record: the places only the newer one knows are not in the list.
pub fn carried_is_current(cfg: &Config, t: &ScrubTargets) -> Result<(), String> {
    if t.is_empty() || t.cred_table_version >= cfg.cred_table_version {
        Ok(())
    } else {
        Err(OLD_CARRIED.into())
    }
}

/// `a` and what only `b` has, known as well as the lesser known of the two.
pub fn union(mut a: ScrubTargets, b: ScrubTargets) -> Result<ScrubTargets, String> {
    // One that names nothing has no version to speak of.
    a.cred_table_version = match (a.is_empty(), b.is_empty()) {
        (true, _) => b.cred_table_version,
        (_, true) => a.cred_table_version,
        _ => a.cred_table_version.min(b.cred_table_version),
    };
    for (to, from) in [(&mut a.homes, b.homes), (&mut a.cred_paths, b.cred_paths)] {
        for p in from {
            if !to.contains(&p) {
                to.push(p);
            }
        }
    }
    if valid_carried(&a) {
        Ok(a)
    } else {
        Err("its disk has been on too many bases built from OCI images".into())
    }
}

/// A row's `scrub_targets` ([`crate::db::Row`]). What cannot be read is an error, never "nothing".
pub fn carried_from_row(text: &str) -> Result<ScrubTargets, String> {
    if text.is_empty() {
        return Ok(ScrubTargets::default());
    }
    serde_json::from_str(text)
        .ok()
        .filter(valid_carried)
        .ok_or_else(|| {
            "what its disk carries from earlier bases is not readable in the state database".into()
        })
}

/// The other way round.
pub fn carried_to_row(t: &ScrubTargets) -> Result<String, String> {
    if t.is_empty() {
        return Ok(String::new());
    }
    serde_json::to_string(t).map_err(|e| e.to_string())
}

fn plain_home(h: &str) -> bool {
    h.starts_with('/') && h.len() <= 4096 && !h.chars().any(char::is_control)
}

/// One to eight plain absolute paths.
fn valid_homes(l: &[String]) -> bool {
    (1..=8).contains(&l.len()) && l.iter().all(|h| plain_home(h))
}

/// The store's GC, once it is done with the images: remove every `<sha256>.meta.json` whose image is gone. Whether any
/// was.
pub fn sweep_meta(cfg: &Config) -> Result<bool, String> {
    let dir = storage::store_dir(cfg);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Ok(false);
    }
    let mut swept = false;
    let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = ent.file_name();
        let orphan = name
            .to_str()
            .and_then(|n| n.strip_suffix(".meta.json"))
            .filter(|s| storage::valid_sha256(s))
            .is_some_and(|sha| {
                matches!(std::fs::symlink_metadata(dir.join(format!("{sha}.erofs"))),
                    Err(e) if e.kind() == io::ErrorKind::NotFound)
            });
        if orphan {
            let p = ent.path();
            std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            swept = true;
        }
    }
    Ok(swept)
}

/// At startup, before any build: remove what a build cut by a crash left (`.store/.tmp-build-*`, an alias not yet
/// renamed). How many.
pub fn sweep_temps(cfg: &Config) -> usize {
    let mut n = 0;
    let mut sweep = |dir: &Path, ours: &dyn Fn(&str, &std::fs::Metadata) -> bool| {
        for ent in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = ent.file_name();
            let Ok(m) = ent.path().symlink_metadata() else {
                continue;
            };
            if name.to_str().is_some_and(|s| ours(s, &m)) && std::fs::remove_file(ent.path()).is_ok() {
                n += 1;
            }
        }
    };
    let store = storage::store_dir(cfg);
    if std::fs::symlink_metadata(&store).is_ok_and(|m| m.is_dir()) {
        sweep(&store, &|s, m| s.starts_with(TMP_PREFIX) && m.is_file());
    }
    sweep(&cfg.bases_dir, &|s, m| {
        s.starts_with('.') && s.contains(".erofs.tmp-") && m.file_type().is_symlink()
    });
    n
}

/// `t` (Unix seconds) as `YYYY-MM-DDThh:mm:ssZ`.
fn rfc3339(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Days to a civil date, in 400-year eras starting on 1 March.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Removes a file unless it was renamed into place.
struct Tmp(Option<PathBuf>);
impl Drop for Tmp {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn tmp_name() -> String {
    storage::new_id()[4..].to_string()
}

/// The fields of the guest's `meta.json` that are used.
#[derive(Debug, Deserialize)]
struct GuestMeta {
    source_digest: String,
    platform: String,
    erofs_sha256: String,
    unpacked_bytes: u64,
    layer_count: u32,
    #[serde(default)]
    compression: String,
    #[serde(default)]
    working_dir: String,
    #[serde(default)]
    user: String,
    /// As in [`StoreMeta`]: left out by a builder from before it was asked for them, `null` when it cannot say.
    #[serde(default, deserialize_with = "given")]
    homes: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "given")]
    cred_paths: Option<Option<Vec<String>>>,
    #[serde(default)]
    cred_table_version: u32,
}

/// A base the builder sent, checked, and still a temporary file.
struct Received {
    tmp: Tmp,
    sha256: String,
    bytes: u64,
    meta: GuestMeta,
}

/// Read the builder's tar: exactly one regular `base.erofs` (at most `max` bytes, into a new file in `store`) and one
/// regular `meta.json`, with or without the directory they are in. Then check both.
fn read_build(src: impl Read, store: &Path, max: u64) -> Result<Received, Fail> {
    let odd = |m: &str| failed(format!("the builder's answer was refused: {m}"));
    let cut = |e: io::Error| failed(format!("the builder's answer was cut short: {e}"));
    let mut ar = tar::Archive::new(src);
    let mut image: Option<(Tmp, String, u64)> = None;
    let mut meta: Option<Vec<u8>> = None;
    // Raw: a long-name or PAX header is an entry of its own, refused like every other kind before it is read.
    for (n, ent) in ar.entries().map_err(cut)?.raw(true).enumerate() {
        let mut ent = ent.map_err(cut)?;
        let h = ent.header();
        let path = h.path_bytes().into_owned();
        let name = path.strip_prefix(b"./").unwrap_or(&path).to_vec();
        let size = h.entry_size().map_err(|_| odd("a bad size"))?;
        match (h.entry_type(), name.as_slice()) {
            (tar::EntryType::Directory, b"" | b"." | b"/") if n < 3 => {}
            (tar::EntryType::Regular, b"meta.json") if meta.is_none() => {
                if size > MAX_META {
                    return Err(odd("meta.json is too large"));
                }
                let mut b = vec![];
                ent.read_to_end(&mut b).map_err(cut)?;
                meta = Some(b);
            }
            (tar::EntryType::Regular, b"base.erofs") if image.is_none() => {
                if size > max {
                    return Err(coded(
                        413,
                        ERR_BASE_TOO_LARGE,
                        format!("the base is {size} bytes, more than SBX_BASE_BUILD_MAX_BYTES ({max})"),
                    ));
                }
                image = Some(save_image(&mut ent, size, store)?);
            }
            _ => return Err(odd("something else than one base.erofs and one meta.json")),
        }
    }
    io::copy(&mut ar.into_inner(), &mut io::sink()).map_err(cut)?;
    let (tmp, sha256, bytes) = image.ok_or_else(|| odd("no base.erofs"))?;
    let meta = meta.ok_or_else(|| odd("no meta.json"))?;
    let meta: GuestMeta = serde_json::from_slice(&meta).map_err(|_| odd("meta.json is not valid"))?;
    if meta.erofs_sha256 != sha256 {
        return Err(odd("base.erofs is not the image meta.json describes (SHA-256)"));
    }
    if !valid_digest(&meta.source_digest) || meta.platform != PLATFORM {
        return Err(odd("meta.json names no image digest or another platform"));
    }
    let plain = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
    if !plain(&meta.working_dir, 4096) || !plain(&meta.user, 256) || !plain(&meta.compression, 32) {
        return Err(odd("meta.json holds text that is not plain"));
    }
    if meta.homes.iter().flatten().any(|h| !valid_homes(h)) {
        return Err(odd("meta.json names homes that are not plain absolute paths"));
    }
    if meta
        .cred_paths
        .iter()
        .flatten()
        .any(|p| !cred_env::valid_paths(p))
    {
        return Err(odd(
            "meta.json names sign-ins at paths that are not plain or are the system's",
        ));
    }
    Ok(Received {
        tmp,
        sha256,
        bytes,
        meta,
    })
}

/// Save `size` bytes of `src` as a new file in `store`, hashed; refused unless they start as an EROFS image does.
fn save_image(src: &mut impl Read, size: u64, store: &Path) -> Result<(Tmp, String, u64), Fail> {
    use sha2::{Digest, Sha256};
    let path = store.join(format!("{TMP_PREFIX}{}.erofs", tmp_name()));
    let host = |e: io::Error| match e.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => Fail::Storage(format!("saving the base: {e}")),
        _ => Fail::Internal(format!("{}: {e}", path.display())),
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(host)?;
    let tmp = Tmp(Some(path.clone()));
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; MIB as usize];
    let mut left = size;
    while left > 0 {
        let want = buf.len().min(left as usize);
        let n = src
            .read(&mut buf[..want])
            .map_err(|e| failed(format!("the builder's answer was cut short: {e}")))?;
        if n == 0 {
            return Err(failed("the builder's answer was cut short"));
        }
        hash.update(&buf[..n]);
        f.write_all(&buf[..n]).map_err(host)?;
        left -= n as u64;
    }
    let mut magic = [0u8; 4];
    if size < 2048 || f.read_exact_at(&mut magic, 1024).is_err() || magic != EROFS_MAGIC {
        return Err(failed(
            "the builder's answer was refused: base.erofs is not an EROFS image",
        ));
    }
    f.sync_all().map_err(host)?;
    let sha: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((tmp, sha, size))
}

/// The builder's stream as a blocking reader: it ends only where the guest said it does.
struct Frames {
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    cur: Vec<u8>,
    at: usize,
    done: bool,
}

impl Read for Frames {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.cur.len() && !self.done {
            match self.rx.blocking_recv() {
                Some(Some(b)) => (self.cur, self.at) = (b, 0),
                Some(None) => self.done = true,
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        let n = buf.len().min(self.cur.len() - self.at);
        buf[..n].copy_from_slice(&self.cur[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Put a received base in the store and point `name` at it. The caller holds [`Manager::base_lock`]. The store path,
/// and whether a base of that name was replaced.
fn install(
    cfg: &Config,
    warm: &sbx_snapstore::Store,
    name: &str,
    mut r: Received,
    meta: &StoreMeta,
    replace: bool,
) -> Result<(PathBuf, bool), Fail> {
    let err = |p: &Path, e: io::Error| Fail::Internal(format!("{}: {e}", p.display()));
    let (store, alias) = (
        storage::store_dir(cfg),
        cfg.bases_dir.join(format!("{name}.erofs")),
    );
    let replaced = check_free(cfg, warm, name, replace)?;
    let dst = store.join(format!("{}.erofs", r.sha256));
    match std::fs::symlink_metadata(&dst) {
        // The same image is there already: nothing that boots on it may see it change.
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(Fail::Internal(format!("{} is not a regular file", dst.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let tmp = r.tmp.0.as_ref().expect("not renamed yet");
            std::fs::rename(tmp, &dst).map_err(|e| err(&dst, e))?;
            r.tmp.0 = None;
        }
        Err(e) => return Err(err(&dst, e)),
    }
    let body = serde_json::to_vec(meta).map_err(|e| Fail::Internal(e.to_string()))?;
    let p = store.join(format!("{TMP_PREFIX}{}.json", tmp_name()));
    let mut tmp = Tmp(Some(p.clone()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&p)
        .and_then(|mut f| f.write_all(&body).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&p, meta_path(cfg, &r.sha256)))
        .map_err(|e| err(&p, e))?;
    tmp.0 = None;
    storage::fsync_dir(&store).map_err(Fail::Internal)?;
    let p = cfg.bases_dir.join(format!(".{name}.erofs.tmp-{}", tmp_name()));
    std::os::unix::fs::symlink(format!("{}/{}.erofs", storage::STORE_DIR, r.sha256), &p)
        .map_err(|e| err(&p, e))?;
    let mut tmp = Tmp(Some(p.clone()));
    std::fs::rename(&p, &alias).map_err(|e| err(&alias, e))?;
    tmp.0 = None;
    storage::fsync_dir(&cfg.bases_dir).map_err(Fail::Internal)?;
    Ok((dst, replaced))
}

/// `409` when `name` is taken and may not be replaced (a warm base's never may); else whether it is taken. Final only
/// under [`Manager::base_lock`], which a warm base's commit holds too.
fn check_free(cfg: &Config, warm: &sbx_snapstore::Store, name: &str, replace: bool) -> Result<bool, Fail> {
    let taken = |why: &str| coded(409, ERR_BASE_EXISTS, format!("base {name} {why}"));
    let is_warm = warm.get(name).map_err(|e| Fail::Internal(e.to_string()))?;
    if is_warm.is_some() {
        return Err(coded(
            409,
            ERR_BASE_EXISTS,
            format!("a warm base is named {name} already"),
        ));
    }
    let p = cfg.bases_dir.join(format!("{name}.erofs"));
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Fail::Internal(format!("{}: {e}", p.display()))),
        Ok(m) if m.is_dir() => Err(taken("is a directory on this host")),
        Ok(_) if !replace => Err(taken("exists already: pass replace to replace it")),
        Ok(_) => Ok(true),
    }
}

/// The builder VM: destroyed when this goes, however the build ends.
struct Builder {
    mgr: Arc<Manager>,
    id: Option<String>,
    slot: Option<OwnedSemaphorePermit>,
}

impl Builder {
    async fn destroy(mut self) {
        // Its own task: also done when whoever asked for it stops waiting.
        if let Some(t) = self.spawn_destroy() {
            let _ = t.await;
        }
    }

    fn spawn_destroy(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let id = self.id.take()?;
        let (mgr, slot) = (self.mgr.clone(), self.slot.take());
        Some(tokio::spawn(async move {
            for wait in [1, 5, 0] {
                match mgr.destroy_with(&id, true, None).await {
                    Ok(()) => break,
                    // Left to its TTL and the next startup's reconcile after that.
                    Err(e) => eprintln!("home-sandboxd: {id}: destroying a base builder: {e:?}"),
                }
                tokio::time::sleep(Duration::from_secs(wait)).await;
            }
            drop(slot);
        }))
    }
}

impl Drop for Builder {
    fn drop(&mut self) {
        // Only a runtime that is gone cannot do it, and then the daemon is going too.
        if tokio::runtime::Handle::try_current().is_ok() {
            let _ = self.spawn_destroy();
        }
    }
}

impl Manager {
    /// `POST /v1/bases/build` (see the module docs): the `201` body.
    pub async fn build_base(self: &Arc<Self>, req: BuildReq) -> Result<Value, Fail> {
        if !storage::valid_image(&req.name) {
            return Err(invalid("name must match [a-z0-9][a-z0-9._-]{0,63}"));
        }
        ImageRef::parse(&req.from_image).map_err(|e| invalid(format!("from_image: {e}")))?;
        if req.platform.as_deref().is_some_and(|p| p != PLATFORM) {
            return Err(invalid(format!("platform must be {PLATFORM}")));
        }
        let res = admission::resources_for(
            &self.cfg,
            req.vcpu.or(Some(DEFAULT_VCPU)),
            req.mem_mib.or(Some(DEFAULT_MEM_MIB)),
            req.disk_gib.or(Some(DEFAULT_DISK_GIB)),
        )
        .map_err(invalid)?;
        if let Some(b) = req.builder_base.as_deref().filter(|b| !storage::valid_image(b)) {
            return Err(invalid(format!("builder_base {b:?} is not a valid base name")));
        }
        check_free(&self.cfg, &self.store, &req.name, req.replace)?;
        let builder = self.pick_builder(req.builder_base.as_deref())?;
        self.refuse_boots()?;
        let slot = self.base_builds.clone().try_acquire_owned().map_err(|_| {
            Fail::Capacity(format!(
                "{} base builds are already running; retry later",
                self.cfg.max_concurrent_base_builds
            ))
        })?;
        self.check_pool_floor().await?;
        let me = self.clone();
        tokio::spawn(async move { me.build_base_task(req, res, builder, slot).await })
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
    }

    fn pick_builder(&self, asked: Option<&str>) -> Result<String, Fail> {
        let there = |b: &str| storage::base_path(&self.cfg, b).is_some();
        if let Some(b) = asked.or(self.cfg.base_builder_image.as_deref()) {
            return if there(b) {
                Ok(b.to_string())
            } else {
                Err(coded(
                    404,
                    ERR_BASE_NOT_FOUND,
                    format!("builder base {b} is not installed"),
                ))
            };
        }
        if let Some(b) = BUILDERS.iter().find(|b| there(b)) {
            return Ok(b.to_string());
        }
        match storage::list_bases(&self.cfg).as_slice() {
            [(only, _, _)] => Ok(only.clone()),
            _ => Err(coded(
                404,
                ERR_BASE_NOT_FOUND,
                format!(
                    "no builder base: install one of {}, or name one (builder_base, SBX_BASE_BUILDER_IMAGE)",
                    BUILDERS.join(", ")
                ),
            )),
        }
    }

    async fn build_base_task(
        self: &Arc<Self>,
        req: BuildReq,
        res: admission::Resources,
        builder: String,
        slot: OwnedSemaphorePermit,
    ) -> Result<Value, Fail> {
        let t0 = Instant::now();
        let max_s = self.cfg.base_build_timeout_s;
        let timeout_s = req.timeout_s.unwrap_or(max_s).max(MIN_TIMEOUT_S).min(max_s);
        let deadline = t0 + Duration::from_secs(timeout_s);
        let row = self
            .create(CreateReq {
                image: builder.clone(),
                vcpu: Some(res.vcpu),
                mem_mib: Some(res.mem_mib),
                disk_gib: Some(res.disk_gib),
                // A backstop only: this task destroys it long before.
                ttl_s: Some((timeout_s + 300).clamp(60, 86_400)),
                inbound: Some("closed".into()),
                labels: BTreeMap::from([(BUILDER_LABEL.0.into(), BUILDER_LABEL.1.into())]),
                ..Default::default()
            })
            .await?;
        let vm = Builder {
            mgr: self.clone(),
            id: Some(row.id.clone()),
            slot: Some(slot),
        };
        eprintln!(
            "home-sandboxd: {}: building base {} from {} (on {builder})",
            row.id, req.name, req.from_image
        );
        let got = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.run_builder(&row.id, &req, deadline),
        )
        .await
        .unwrap_or_else(|_| {
            Err(coded(
                504,
                ERR_BASE_BUILD_TIMEOUT,
                format!("building {} took longer than {timeout_s} s", req.from_image),
            ))
        });
        vm.destroy().await;
        let r = got.inspect_err(|e| {
            eprintln!(
                "home-sandboxd: {}: building base {} failed: {e:?}",
                row.id, req.name
            )
        })?;
        let meta = StoreMeta {
            schema_version: 1,
            erofs_sha256: r.sha256.clone(),
            bytes: r.bytes,
            unpacked_bytes: r.meta.unpacked_bytes,
            compression: r.meta.compression.clone(),
            source: Source {
                oci_ref: req.from_image.clone(),
                oci_digest: r.meta.source_digest.clone(),
                platform: PLATFORM.into(),
                built_at: rfc3339(now()),
                layer_count: r.meta.layer_count,
                working_dir: r.meta.working_dir.clone(),
                user: r.meta.user.clone(),
            },
            homes: r.meta.homes.clone(),
            cred_paths: r.meta.cred_paths.clone(),
            cred_table_version: r.meta.cred_table_version,
        };
        let held = self.base_lock.clone().lock_owned().await;
        // A base installed as a plain file is in no store yet: kept there, the stopped sandboxes on it can still resume
        // (the GC removes it once none is left).
        let old = self.cfg.bases_dir.join(format!("{}.erofs", req.name));
        if req.replace && std::fs::symlink_metadata(&old).is_ok_and(|m| m.is_file()) {
            self.pin_base_held(&req.name).await?;
        }
        let (cfg, warm, name, m) = (
            self.cfg.clone(),
            self.store.clone(),
            req.name.clone(),
            meta.clone(),
        );
        let (path, replaced) = tokio::task::spawn_blocking(move || {
            let _held = held;
            install(&cfg, &warm, &name, r, &m, req.replace)
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))??;
        self.remember_base_sum(&path, &meta.erofs_sha256);
        eprintln!(
            "home-sandboxd: base {} is {} ({} bytes, from {} {}) after {} s",
            req.name,
            meta.erofs_sha256,
            meta.bytes,
            req.from_image,
            meta.source.oci_digest,
            t0.elapsed().as_secs()
        );
        Ok(json!({
            "name": req.name,
            "sha256": meta.erofs_sha256,
            "bytes": meta.bytes,
            "unpacked_bytes": meta.unpacked_bytes,
            "replaced": replaced,
            "source": meta.source,
        }))
    }

    /// Everything that needs the builder VM: wait for it, build in it, take the result out.
    async fn run_builder(&self, id: &str, req: &BuildReq, deadline: Instant) -> Result<Received, Fail> {
        loop {
            self.refuse_if_shutting_down()?;
            let row = self.db().get(id).map_err(Fail::Internal)?;
            match row {
                Some(r) if r.state == "running" => break,
                Some(r) if r.state == "starting" => tokio::time::sleep(Duration::from_millis(50)).await,
                r => {
                    let why = r.and_then(|r| r.error).unwrap_or_else(|| "it was stopped".into());
                    return Err(failed(format!("the builder VM did not start: {why}")));
                }
            }
        }
        let uds = self.agent_uds(id)?;
        self.exec_build(&uds, req).await?;
        self.receive(&uds, deadline).await
    }

    /// Run `build-oci` in the builder.
    async fn exec_build(&self, uds: &Path, req: &BuildReq) -> Result<(), Fail> {
        let c = &self.cfg;
        let mut cmd = vec![
            c.guest_agent_path.to_string_lossy().into_owned(),
            "build-oci".into(),
        ];
        for (k, v) in [
            ("--image", req.from_image.clone()),
            ("--out-dir", "/workspace/out".into()),
            ("--work-dir", "/workspace/work".into()),
            ("--platform", PLATFORM.into()),
            (
                "--max-unpacked-bytes",
                c.base_build_max_unpacked_bytes.to_string(),
            ),
            ("--max-erofs-bytes", c.base_build_max_bytes.to_string()),
            ("--max-entries", MAX_ENTRIES.to_string()),
            ("--max-layers", MAX_LAYERS.to_string()),
        ] {
            cmd.extend([k.to_string(), v]);
        }
        if c.base_build_allow_insecure_http {
            cmd.push("--allow-insecure-http".into());
        }
        let lost = |e: String| failed(format!("the builder VM was lost: {e}"));
        let mut s = vsock::connect(uds).await.map_err(lost)?;
        let start = ExecStart {
            cmd,
            cwd: Some("/".into()),
            root: true,
            ..Default::default()
        };
        let mut send = vec![Message::ExecStart(start)];
        send.extend(req.registry_auth.iter().map(|a| Message::Stdin(a.stdin())));
        send.push(Message::StdinEof);
        for m in &send {
            write_msg(&mut s, m).await.map_err(|e| lost(e.to_string()))?;
        }
        let mut tail: Vec<u8> = Vec::new();
        let code = loop {
            match read_msg(&mut s).await.map_err(|e| lost(e.to_string()))? {
                Message::Stdout(_) => {}
                Message::Stderr(b) => {
                    tail.extend_from_slice(&b);
                    let over = tail.len().saturating_sub(STDERR_TAIL);
                    tail.drain(..over);
                }
                Message::ExecExit { code } => break code,
                Message::Error { code, .. } => return Err(lost(format!("its agent answered {code:?}"))),
                _ => return Err(lost("its agent answered out of turn".into())),
            }
        };
        if code == 0 {
            return Ok(());
        }
        let mut why = last_words(&tail);
        if let Some(a) = &req.registry_auth {
            why = a.redact(why);
        }
        let m = format!("{}: {why}", req.from_image);
        Err(match code {
            EXIT_TOO_LARGE => coded(413, ERR_BASE_TOO_LARGE, m),
            // Its usage error: an agent from before `build-oci`.
            2 => failed("the builder base's guest agent cannot build images: install a newer builder base"),
            _ => failed(m),
        })
    }

    /// Take `/workspace/out` from the builder.
    async fn receive(&self, uds: &Path, deadline: Instant) -> Result<Received, Fail> {
        let lost = |e: String| failed(format!("the builder VM was lost: {e}"));
        let mut conn = vsock::connect(uds).await.map_err(lost)?;
        let start = Message::SyncStart {
            path: Some("out".into()),
        };
        write_msg(&mut conn, &start)
            .await
            .map_err(|e| lost(e.to_string()))?;
        let (tx, rx) = mpsc::channel(8);
        let (cfg, max) = (self.cfg.clone(), self.cfg.base_build_max_bytes);
        let parse = tokio::task::spawn_blocking(move || {
            let store = storage::ensure_store_dir(&cfg).map_err(Fail::Internal)?;
            let frames = Frames {
                rx,
                cur: vec![],
                at: 0,
                done: false,
            };
            read_build(frames, &store, max)
        });
        let idle = Duration::from_secs(self.cfg.sync_idle_timeout_s);
        // The two files, their headers and the padding.
        let cap = max + MAX_META + MIB;
        let (mut got, mut next_check) = (0u64, self.cfg.sync_check_every_bytes);
        let fed = loop {
            let c = match next_sync_frame(&mut conn, idle, deadline, &self.cfg).await {
                Ok(SyncFrame::Chunk(c)) => c,
                Ok(SyncFrame::Done(n)) if n == got => {
                    let _ = tx.send(None).await;
                    break Ok(());
                }
                Ok(SyncFrame::Done(_)) => break Err(lost("its answer has the wrong size".into())),
                Err(Fail::Agent(m) | Fail::Coded(_, _, m)) => break Err(lost(m)),
                Err(e) => break Err(e),
            };
            got += c.len() as u64;
            if got > cap {
                break Err(coded(
                    413,
                    ERR_BASE_TOO_LARGE,
                    format!("the base is larger than SBX_BASE_BUILD_MAX_BYTES ({max})"),
                ));
            }
            if got >= next_check {
                next_check = got + self.cfg.sync_check_every_bytes;
                if let Err(e) = self.check_pool_floor().await {
                    break Err(e);
                }
            }
            if tx.send(Some(c)).await.is_err() {
                break Ok(()); // refused already: `parse` says why
            }
        };
        drop(tx);
        let parsed = parse.await.map_err(|e| Fail::Internal(e.to_string()))?;
        fed.and(parsed)
    }
}

/// Why `build-oci` failed, from the end of its stderr: the line it ends with, or all there is.
fn last_words(tail: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(tail)
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    let text = text.trim();
    match text.lines().last().and_then(|l| l.split_once("build-oci: ")) {
        Some((_, m)) => m.trim().to_string(),
        None if text.is_empty() => "the builder said nothing".into(),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_rfc3339() {
        for (t, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_798_113_600, "2026-12-24T12:00:00Z"),
            (4_102_444_800, "2100-01-01T00:00:00Z"),
        ] {
            assert_eq!(rfc3339(t), want);
        }
    }

    #[test]
    fn credentials_are_checked_and_never_shown() {
        let a = RegistryAuth::from_json(&json!({"username": "u", "password": "hunter2"})).unwrap();
        assert_eq!(format!("{a:?}"), "RegistryAuth(redacted)");
        assert_eq!(a.stdin(), br#"{"password":"hunter2","username":"u"}"#);
        assert_eq!(a.redact("bad hunter2!".into()), "bad ***!");
        for bad in [
            json!("hunter2"),
            json!({"password": "hunter2"}),
            json!({"username": "u", "password": ""}),
            json!({"username": "u:x", "password": "hunter2"}),
            json!({"username": "u", "password": "hunter2", "token": "t"}),
            json!({"username": "u", "password": "hunter2\n"}),
            json!({"token": "hunter2 x"}),
            json!({"token": "hunter2", "extra": 1}),
            json!({}),
        ] {
            let e = format!("{:?}", RegistryAuth::from_json(&bad).unwrap_err());
            assert!(e.contains("invalid_input") && !e.contains("hunter2"), "{e}");
        }
    }

    #[test]
    fn what_a_disk_carries_is_checked_and_bounded() {
        let t = |h: &[&str], c: &[&str]| ScrubTargets {
            homes: h.iter().map(|s| s.to_string()).collect(),
            cred_paths: c.iter().map(|s| s.to_string()).collect(),
            cred_table_version: 1,
        };
        let u = union(t(&["/a"], &["/x/y"]), t(&["/b", "/a"], &["/x/y", "/z"])).unwrap();
        assert_eq!(u, t(&["/a", "/b"], &["/x/y", "/z"]));
        assert_eq!(carried_from_row(&carried_to_row(&u).unwrap()), Ok(u));
        assert_eq!(carried_to_row(&t(&[], &[])).unwrap(), "");
        assert_eq!(carried_from_row(""), Ok(ScrubTargets::default()));
        for bad in [
            "{",
            "[]x",
            r#"{"homes": ["rel"]}"#,
            r#"{"cred_paths": ["/usr"]}"#,
            r#"{"homes": 1}"#,
        ] {
            assert!(carried_from_row(bad).is_err(), "{bad}");
        }
        let many = |n: usize| ScrubTargets {
            homes: vec![],
            cred_paths: (0..n).map(|i| format!("/k/{i}")).collect(),
            cred_table_version: 1,
        };
        assert!(union(many(MAX_CARRIED), many(3)).is_ok());
        assert!(union(many(MAX_CARRIED), t(&[], &["/other"])).is_err());
        let long: Vec<String> = (0..20).map(|i| format!("/{i}{}", "a".repeat(4000))).collect();
        assert!(!valid_carried(&ScrubTargets {
            homes: long,
            ..Default::default()
        }));
    }

    #[test]
    fn a_disk_is_known_as_well_as_the_least_known_base_it_was_on() {
        let t = |home: &str, v: u32| ScrubTargets {
            homes: vec![home.into()],
            cred_paths: vec![],
            cred_table_version: v,
        };
        let none = ScrubTargets::default;
        let version = |a, b| union(a, b).unwrap().cred_table_version;
        assert_eq!(version(t("/a", 1), t("/b", 2)), 1);
        assert_eq!(version(t("/b", 2), t("/a", 1)), 1);
        assert_eq!(
            version(t("/a", 0), t("/b", 2)),
            0,
            "one from before there was a version"
        );
        // Also of a base it was on twice.
        assert_eq!(version(t("/a", 1), t("/a", 2)), 1);
        // A stock base leaves nothing, so it says nothing.
        assert_eq!(version(none(), t("/a", 2)), 2);
        assert_eq!(version(t("/a", 2), none()), 2);

        let cfg = Config {
            cred_table_version: 2,
            ..Config::default()
        };
        let ok = |t| carried_is_current(&cfg, &t).is_ok();
        assert!(ok(none()) && ok(t("/a", 2)) && ok(t("/a", 3)));
        assert!(!ok(t("/a", 1)) && !ok(t("/a", 0)));
        // The row keeps the version; one written without it is as old as can be.
        let row = carried_to_row(&t("/a", 2)).unwrap();
        assert_eq!(carried_from_row(&row), Ok(t("/a", 2)));
        assert_eq!(carried_from_row(r#"{"homes": ["/a"]}"#), Ok(t("/a", 0)));
    }

    #[test]
    fn the_last_line_is_the_reason() {
        let t = b"sbx-guest-agent: build-oci: layer 1/1\nsbx-guest-agent: build-oci: not_found: x\n";
        assert_eq!(last_words(t), "not_found: x");
        assert_eq!(last_words(b"sh: boom\x1b[0m\n"), "sh: boom [0m");
        assert_eq!(last_words(b""), "the builder said nothing");
    }
}
