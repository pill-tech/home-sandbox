//! `sbx-guest-agent build-oci`: turns an OCI image into an EROFS base, inside a throwaway builder VM that home-sandboxd
//! starts for it and destroys afterwards. Nothing here ever runs on the host.
//!
//! 1. pull the index, the linux/amd64 manifest, the config and each layer ([`crate::oci_registry`]), every one checked
//!    against its digest before a byte of it is used;
//! 2. unpack the layers in order into `<work>/rootfs` ([`crate::oci_unpack`]);
//! 3. make the tree bootable: this very binary as the agent and as `/sbin/sbx-init` ([`crate::init`]), the directories
//!    it mounts on, and the image's `Env`, `WorkingDir` and `User` as [`oci_runtime::RUNTIME_PATH`];
//! 4. pack it with `mkfs.erofs` into `<out>/base.erofs` and describe it in `<out>/meta.json`.
//!
//! Compression is zstd when the builder's `mkfs.erofs` has it (erofs-utils 1.8 and later), else lz4hc: Ubuntu 24.04,
//! which the stock bases are made of, ships 1.7.1 without zstd. The guest kernel reads both.
//!
//! On a failure the last line on stderr is `sbx-guest-agent: build-oci: <code>: <message>`; exit [`EXIT_TOO_LARGE`] for
//! an image over a cap, `1` for anything else, `2` for bad arguments.

use crate::oci_registry::{hex, Credentials, Registry};
use crate::oci_runtime::{self, OciRuntime};
use crate::oci_unpack::{components, io_err, unpack_layer, Kind, Limits, Meta, Refusal, Res, Tally, Tree};
use sbx_proto::cred_env;
use sbx_proto::oci::{valid_digest, ImageRef, BASE_UUID_TAG};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The only platform built.
pub const PLATFORM: &str = "linux/amd64";
/// Exit code of an image over `--max-unpacked-bytes`, `--max-entries` or `--max-erofs-bytes`.
pub const EXIT_TOO_LARGE: u8 = 3;
/// `/etc/passwd` and `/etc/group` are read up to this.
const MAX_ACCOUNTS: u64 = 4 << 20;
const AGENT: &str = "/usr/local/bin/sbx-guest-agent";

#[derive(Clone, Debug)]
pub struct Options {
    pub image: String,
    pub out_dir: PathBuf,
    pub work_dir: PathBuf,
    pub platform: String,
    pub max_unpacked_bytes: u64,
    pub max_erofs_bytes: u64,
    pub max_entries: u64,
    pub max_layers: usize,
    pub allow_insecure_http: bool,
    /// The static agent put into the base.
    pub agent: PathBuf,
    pub mkfs: PathBuf,
    pub fsck: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            image: String::new(),
            out_dir: "/workspace/out".into(),
            work_dir: "/workspace/work".into(),
            platform: PLATFORM.into(),
            max_unpacked_bytes: 8 << 30,
            max_erofs_bytes: 4 << 30,
            max_entries: 500_000,
            max_layers: 128,
            allow_insecure_http: false,
            agent: AGENT.into(),
            mkfs: "mkfs.erofs".into(),
            fsck: "fsck.erofs".into(),
        }
    }
}

impl Options {
    /// Parse the arguments after `build-oci`.
    pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut o = Options::default();
        while let Some(a) = args.next() {
            if a == "--allow-insecure-http" {
                o.allow_insecure_http = true;
                continue;
            }
            let v = args.next().ok_or_else(|| format!("{a} needs a value"))?;
            let num = || v.parse::<u64>().map_err(|_| format!("{a}: not a number"));
            match a.as_str() {
                "--image" => o.image = v,
                "--out-dir" => o.out_dir = v.into(),
                "--work-dir" => o.work_dir = v.into(),
                "--platform" => o.platform = v,
                "--max-unpacked-bytes" => o.max_unpacked_bytes = num()?,
                "--max-erofs-bytes" => o.max_erofs_bytes = num()?,
                "--max-entries" => o.max_entries = num()?,
                "--max-layers" => o.max_layers = num()?.min(4096) as usize,
                _ => return Err(format!("unknown option {a}")),
            }
        }
        if o.image.is_empty() {
            return Err("--image is needed".into());
        }
        Ok(o)
    }
}

/// `<out>/meta.json`: what the host is told about the base.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMeta {
    pub schema_version: u32,
    pub source_ref: String,
    /// The digest the reference resolved to: the index's when the image has one, else the manifest's.
    pub source_digest: String,
    pub platform: String,
    pub erofs_sha256: String,
    pub erofs_bytes: u64,
    pub unpacked_bytes: u64,
    pub entries: u64,
    pub layer_count: u32,
    pub compression: String,
    pub working_dir: String,
    pub user: String,
    /// Every directory a command of this base may take for its home ([`homes`]); `None` when that cannot be said.
    #[serde(default)]
    pub homes: Option<Vec<String>>,
    /// Every path outside a home where the environment of this base has its commands keep sign-ins ([`cred_paths`]);
    /// `None` when that cannot be said.
    #[serde(default)]
    pub cred_paths: Option<Vec<String>>,
    /// The table those were looked for with ([`cred_env::CRED_TABLE_VERSION`]).
    #[serde(default)]
    pub cred_table_version: u32,
}

#[derive(Clone, Debug, Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    size: u64,
    platform: Option<Platform>,
}

#[derive(Clone, Debug, Deserialize)]
struct Platform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    manifests: Option<Vec<Descriptor>>,
    config: Option<Descriptor>,
    layers: Option<Vec<Descriptor>>,
}

#[derive(Debug, Default, Deserialize)]
struct ImageConfig {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    config: Option<RunConfig>,
    rootfs: Option<RootFs>,
}

#[derive(Debug, Default, Deserialize)]
struct RunConfig {
    #[serde(rename = "Env")]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir")]
    working_dir: Option<String>,
    #[serde(rename = "User")]
    user: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RootFs {
    #[serde(default)]
    diff_ids: Vec<String>,
}

fn bad_manifest(m: impl Into<String>) -> Refusal {
    Refusal::new("bad_manifest", m)
}

fn bad_config(m: impl Into<String>) -> Refusal {
    Refusal::new("invalid_image_config", m)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Tar,
    Gzip,
    Zstd,
}

fn codec(media_type: &str) -> Res<Codec> {
    let t = media_type;
    match t {
        "application/vnd.oci.image.layer.v1.tar" | "application/vnd.docker.image.rootfs.diff.tar" => {
            Ok(Codec::Tar)
        }
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(Codec::Gzip),
        "application/vnd.oci.image.layer.v1.tar+zstd"
        | "application/vnd.docker.image.rootfs.diff.tar.zstd" => Ok(Codec::Zstd),
        _ => Err(bad_manifest("a layer of an unsupported media type")),
    }
}

fn parse_manifest(b: &[u8]) -> Res<Manifest> {
    let m: Manifest =
        serde_json::from_slice(b).map_err(|_| bad_manifest("the manifest is not an image manifest"))?;
    if m.schema_version != 2 {
        return Err(bad_manifest(format!(
            "manifest schema version {} is not supported",
            m.schema_version
        )));
    }
    // One document must not read as an index here and as an image elsewhere.
    if m.manifests.is_some() == (m.config.is_some() || m.layers.is_some()) {
        return Err(bad_manifest("the manifest is neither an index nor an image"));
    }
    let all = m
        .manifests
        .iter()
        .flatten()
        .chain(&m.config)
        .chain(m.layers.iter().flatten());
    for d in all {
        if !valid_digest(&d.digest) {
            return Err(bad_manifest("a digest that is not sha256:<64 lowercase hex>"));
        }
    }
    Ok(m)
}

/// The linux/amd64 entry of an index (attestations carry `unknown/unknown`).
fn pick(entries: &[Descriptor]) -> Res<&Descriptor> {
    entries
        .iter()
        .find(|d| {
            d.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
        })
        .ok_or_else(|| Refusal::new("unsupported_platform", "the image has no linux/amd64 variant"))
}

/// Hashes what passes through.
struct Hashed<R> {
    src: R,
    hash: Sha256,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.src.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

/// Unpack the layer blob `src`, and check its content against the config's `diff_id`.
fn apply_layer(
    tree: &mut Tree,
    src: impl Read,
    codec: Codec,
    diff_id: &str,
    limits: Limits,
    tally: &mut Tally,
) -> Res<()> {
    let src = BufReader::with_capacity(256 * 1024, src);
    let plain: Box<dyn Read + '_> = match codec {
        Codec::Tar => Box::new(src),
        Codec::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(src)),
        Codec::Zstd => {
            Box::new(zstd::stream::read::Decoder::with_buffer(src).map_err(|e| io_err("zstd", &e))?)
        }
    };
    let mut h = Hashed {
        src: plain,
        hash: Sha256::new(),
    };
    unpack_layer(tree, &mut h, limits, tally)?;
    let got = format!("sha256:{}", hex(&h.hash.finalize()));
    if got != diff_id {
        return Err(Refusal::new(
            "digest_mismatch",
            format!("a layer unpacks to {got}, not {diff_id}"),
        ));
    }
    Ok(())
}

/// The account an image's `User` names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Account {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    home: String,
}

/// Resolve `User` (`""`, `uid[:gid]`, `name[:group]`) against the image's `/etc/passwd` and `/etc/group`.
fn resolve_user(user: &str, accounts: &str, group: &str) -> Res<Account> {
    if user.is_empty() {
        return Ok(Account {
            home: "/root".into(),
            ..Default::default()
        });
    }
    if user.len() > 256 || user.chars().any(char::is_control) {
        return Err(bad_config("User is not valid"));
    }
    // A number is an id; the last one, -1, means "unchanged" to the kernel and is never one.
    let id = |s: &str| s.parse::<u32>().ok().filter(|&n| n != u32::MAX);
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (name, grp) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    // name:x:uid:gid:gecos:home:shell
    let entry = accounts.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let (n, u, g) = (*f.first()?, id(f.get(2)?)?, id(f.get(3)?)?);
        let hit = n == name && !n.is_empty() || numeric(name) && id(name) == Some(u);
        hit.then(|| (n.to_string(), u, g, f.get(5).unwrap_or(&"").to_string()))
    });
    let uid = match (&entry, numeric(name)) {
        (Some((_, u, _, _)), _) => *u,
        (None, true) => id(name).ok_or_else(|| bad_config("User names an id out of range"))?,
        (None, false) => {
            return Err(bad_config(format!(
                "User {name:?} is not in the image's /etc/passwd"
            )))
        }
    };
    // name:x:gid:member,member
    let groups: Vec<(&str, u32, &str)> = group
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((*f.first()?, id(f.get(2)?)?, *f.get(3).unwrap_or(&"")))
        })
        .collect();
    let gid = match grp {
        None => entry.as_ref().map_or(0, |e| e.2),
        Some(g) => match groups.iter().find(|(n, _, _)| *n == g && !g.is_empty()) {
            Some((_, n, _)) => *n,
            None if numeric(g) => id(g).ok_or_else(|| bad_config("User names a group id out of range"))?,
            None => {
                return Err(bad_config(format!(
                    "group {g:?} is not in the image's /etc/group"
                )))
            }
        },
    };
    let mut sup = Vec::new();
    // An explicit group is the only one, as container runtimes have it.
    if grp.is_none() {
        if let Some((n, ..)) = &entry {
            for (_, g, members) in &groups {
                if members.split(',').any(|m| m == n) && !sup.contains(g) {
                    sup.push(*g);
                }
            }
        }
    }
    if !sup.contains(&gid) {
        sup.insert(0, gid);
    }
    sup.truncate(oci_runtime::MAX_GROUPS);
    let home = entry
        .map(|e| e.3)
        .filter(|h| h.starts_with('/') && !h.chars().any(char::is_control))
        .unwrap_or_else(|| if uid == 0 { "/root" } else { "/" }.into());
    Ok(Account {
        uid,
        gid,
        groups: sup,
        home,
    })
}

/// A 64-bit x86 executable that needs no dynamic loader.
fn check_static(elf: &[u8]) -> Res<()> {
    let bad = |m: &str| Refusal::new("builder_bad_agent", format!("the builder's guest agent {m}"));
    let u16_at = |o: usize| elf.get(o..)?.first_chunk().map(|b| u16::from_le_bytes(*b));
    let u32_at = |o: usize| elf.get(o..)?.first_chunk().map(|b| u32::from_le_bytes(*b));
    // ELF magic, 64-bit, little-endian; e_machine EM_X86_64.
    if elf.get(..6) != Some(b"\x7fELF\x02\x01") || u16_at(18) != Some(62) {
        return Err(bad("is not an x86-64 ELF binary"));
    }
    let phoff = elf
        .get(32..)
        .and_then(|b| b.first_chunk())
        .map(|b| u64::from_le_bytes(*b));
    let (Some(phoff), Some(size), Some(n)) = (phoff, u16_at(54), u16_at(56)) else {
        return Err(bad("has no program headers"));
    };
    for i in 0..u64::from(n) {
        let at = phoff.saturating_add(i * u64::from(size));
        match usize::try_from(at).ok().and_then(u32_at) {
            Some(3) => return Err(bad("is dynamically linked (PT_INTERP)")),
            Some(_) => {}
            None => return Err(bad("is cut short")),
        }
    }
    Ok(())
}

fn read_text(tree: &mut Tree, path: &str) -> Res<String> {
    let Some(f) = tree.open_file(&components(path.as_bytes())?)? else {
        return Ok(String::new());
    };
    let mut b = Vec::new();
    f.take(MAX_ACCOUNTS + 1)
        .read_to_end(&mut b)
        .map_err(|e| io_err(path, &e))?;
    if b.len() as u64 > MAX_ACCOUNTS {
        return Err(bad_config(format!("{path} is larger than {MAX_ACCOUNTS} bytes")));
    }
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// What the image says about running it, checked.
fn runtime_of(tree: &mut Tree, run: RunConfig, image: &str, digest: &str) -> Res<OciRuntime> {
    let user = run.user.unwrap_or_default();
    let (accounts, group) = (read_text(tree, "/etc/passwd")?, read_text(tree, "/etc/group")?);
    let acc = resolve_user(&user, &accounts, &group)?;
    let wd = run.working_dir.unwrap_or_default();
    let working_dir = if wd.is_empty() {
        String::new()
    } else {
        let c = components(wd.as_bytes()).map_err(|r| bad_config(format!("WorkingDir: {}", r.message)))?;
        if !wd.starts_with('/') || wd.chars().any(char::is_control) {
            return Err(bad_config("WorkingDir is not a plain absolute path"));
        }
        let names: Vec<_> = c.iter().map(|n| String::from_utf8_lossy(n)).collect();
        format!("/{}", names.join("/"))
    };
    Ok(OciRuntime {
        schema_version: oci_runtime::SCHEMA_VERSION,
        source_ref: image.to_string(),
        source_digest: digest.to_string(),
        platform: PLATFORM.into(),
        env: run
            .env
            .unwrap_or_default()
            .into_iter()
            .filter(|e| oci_runtime::split_env(e).is_some())
            .collect(),
        working_dir,
        user,
        uid: acc.uid,
        gid: acc.gid,
        supplementary_gids: acc.groups,
        home: acc.home,
    })
}

/// Where commands of this base find their home: the user's, the `HOME` of the image's `Env`, and that of its
/// `/etc/environment` (`environment`), as `exec` applies them. The daemon removes credentials from all of them when it
/// makes an isolated sandbox, so what is not an absolute path (it would depend on the working directory) is `None`.
fn homes(rt: &OciRuntime, environment: &str) -> Option<Vec<String>> {
    let image = rt.env_pairs().filter(|(k, _)| *k == "HOME").last();
    let file = crate::parse_env_file(environment)
        .into_iter()
        .rfind(|(k, _)| k == "HOME");
    let all = [
        Some(rt.home.clone()),
        image.map(|(_, v)| v.to_string()),
        file.map(|(_, v)| v),
    ];
    let mut out: Vec<String> = vec![];
    for h in all.into_iter().flatten() {
        // `$HOME/.ssh` of an empty one is `/.ssh`.
        let h = if h.is_empty() { "/".to_string() } else { h };
        if !h.starts_with('/') || h.len() > 4096 || h.chars().any(char::is_control) {
            return None;
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Some(out)
}

/// `homes`, and where each really is when a link of the image leads there. `None` when that cannot be said of one.
fn with_real(tree: &mut Tree, mut homes: Vec<String>) -> Option<Vec<String>> {
    for h in homes.clone() {
        let real = real_path(tree, &h)?;
        if !homes.contains(&real) {
            homes.push(real);
        }
    }
    Some(homes)
}

/// Where commands of this base keep sign-ins because a variable moves them out of the home (`CARGO_HOME=/usr/local/cargo`
/// in the official `rust` images; the whole list is [`cred_env::CRED_VARS`]), from the image's `Env` and from its
/// `/etc/environment` (`environment`). The file's value is the one `exec` uses when both have one; both count, for a
/// command that does without the file. `None` when one of them cannot be said (nor where a link on the way leads), when a
/// sign-in is itself a link, or when there are too many.
fn cred_paths(tree: &mut Tree, rt: &OciRuntime, environment: &str) -> Option<Vec<String>> {
    // The last value of a variable is the one it has.
    let image: BTreeMap<String, String> = rt
        .env_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let file: BTreeMap<String, String> = crate::parse_env_file(environment).into_iter().collect();
    let mut out: Vec<String> = vec![];
    for (k, v) in image.iter().chain(&file) {
        for m in cred_env::moved(k, v)? {
            // `KUBECONFIG=/usr/bin` names no file anything could sign in to.
            let at = components(m.path.as_bytes()).ok()?;
            if m.file && matches!(tree.dir(&at, false), Ok(Some(_))) {
                continue;
            }
            let (dir, name) = m.path.rsplit_once('/')?;
            let real = format!("{}/{name}", real_path(tree, dir)?.trim_end_matches('/'));
            // Where a link leads to a place that is on no disk, or to the system's own, there is no sign-in: nothing goes
            // there, by either name.
            if cred_env::system_path(&real) {
                continue;
            }
            // Removing a link leaves what it leads to, and on another base, without the link, nobody finds that again.
            if tree.kind(&at).ok()? == Some(Kind::Symlink) || !cred_env::valid_path(&real) {
                return None;
            }
            for p in [m.path.clone(), real] {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    cred_env::valid_paths(&out).then_some(out)
}

/// `path` with the image's symlinks resolved as far as it is there: where what is written to it really ends up, which
/// still holds on another base without those links. Asked of the tree as it is packed, after [`inject`]: `/workspace` is
/// in no image. `None` when it cannot be said: a link on the way leads to nothing, in a circle or out of the image, or
/// the answer is no plain text.
fn real_path(tree: &mut Tree, path: &str) -> Option<String> {
    let at = components(path.as_bytes()).ok()?;
    for n in (0..=at.len()).rev() {
        let Some(d) = tree.dir(&at[..n], false).ok()? else {
            continue;
        };
        // The first name that is no directory: not there, so a command makes it here, unless it is a link.
        if n < at.len() && tree.kind(&at[..=n]).ok()? == Some(Kind::Symlink) {
            return None;
        }
        let mut p = d.name().to_vec();
        for c in &at[n..] {
            p.push(b'/');
            p.extend_from_slice(c);
        }
        if p.is_empty() {
            p.push(b'/');
        }
        return String::from_utf8(p)
            .ok()
            .filter(|p| !p.chars().any(char::is_control));
    }
    None
}

/// Make the unpacked image a guest: the agent, the init, their directories and the runtime file.
fn inject(tree: &mut Tree, agent: &[u8], rt: &OciRuntime) -> Res<()> {
    let path = |p: &str| components(p.as_bytes());
    // Mount points of the init must be real directories, whatever the image has there.
    for d in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/mnt",
        "/mnt/rw",
        "/mnt/lower",
        "/mnt/root",
    ] {
        if tree.kind(&path(d)?)? != Some(Kind::Dir) {
            tree.put_dir(&path(d)?, Meta::root(0o755))?;
        }
    }
    if tree.kind(&path("/tmp")?)?.is_none() {
        tree.put_dir(&path("/tmp")?, Meta::root(0o1777))?;
    }
    // Root's own, whatever the image has there: what is in it says who commands run as.
    tree.put_dir(&path("/etc/home-sandbox")?, Meta::root(0o755))?;
    // These may be links into a merged /usr: they stay, and what they lead to is made.
    for d in ["/workspace", "/usr/local/bin", "/sbin"] {
        tree.dir(&path(d)?, true)?;
    }
    if !rt.working_dir.is_empty() {
        let wd = path(&rt.working_dir)?;
        if tree
            .dir(&wd, false)
            .map_err(|r| bad_config(format!("WorkingDir: {}", r.message)))?
            .is_none()
        {
            if tree.kind(&wd)?.is_some() {
                return Err(bad_config("WorkingDir is not a directory in the image"));
            }
            tree.put_dir(
                &wd,
                Meta {
                    uid: rt.uid,
                    gid: rt.gid,
                    mode: 0o755,
                },
            )?;
        }
    }
    let mut put = |p: &str, mode: u32, body: &[u8]| -> Res<()> {
        tree.put_file(&path(p)?, Meta::root(mode), None, &mut &body[..])
            .map(|_| ())
    };
    put(AGENT, 0o755, agent)?;
    put("/etc/home-sandbox/no-docker-autostart", 0o644, b"")?;
    let body = serde_json::to_vec_pretty(rt).map_err(|e| bad_config(e.to_string()))?;
    if body.len() as u64 > oci_runtime::MAX_RUNTIME_LEN {
        return Err(bad_config("the image's environment is too large"));
    }
    put(oci_runtime::RUNTIME_PATH, 0o644, &body)?;
    tree.put_hardlink(&path("/sbin/sbx-init")?, &path(AGENT)?)?;
    // What a container build leaves behind.
    tree.remove_file(&path("/.dockerenv")?)
}

/// A fixed RFC 4122 (version 5 style) UUID per source digest, which says that the base was built from an image.
fn erofs_uuid(digest: &str) -> String {
    let h = Sha256::digest(format!("home-sandbox oci base {digest}").as_bytes());
    let mut b: [u8; 16] = h[..16].try_into().expect("16 bytes");
    b[..6].copy_from_slice(&BASE_UUID_TAG);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let s = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}

/// The `-z` argument for this `mkfs.erofs`, from its help text.
fn compression(help: &str) -> Res<&'static str> {
    let words: Vec<&str> = help.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    if words.contains(&"zstd") {
        Ok("zstd,level=6")
    } else if words.contains(&"lz4hc") {
        Ok("lz4hc")
    } else {
        Err(Refusal::new(
            "builder_missing_tool",
            "the builder base's mkfs.erofs has neither zstd nor lz4hc",
        ))
    }
}

fn missing(tool: &Path, e: &io::Error) -> Refusal {
    match e.kind() {
        io::ErrorKind::NotFound => Refusal::new(
            "builder_missing_tool",
            format!("the builder base has no {} (erofs-utils)", tool.display()),
        ),
        _ => io_err(&tool.display().to_string(), e),
    }
}

/// Run a tool to its end; its last words on a failure.
fn tool(cmd: &mut Command, name: &Path) -> Res<()> {
    let out = cmd.output().map_err(|e| missing(name, &e))?;
    if out.status.success() {
        return Ok(());
    }
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    let last = text.trim_end().lines().last().unwrap_or("");
    Err(Refusal::new(
        "pack_failed",
        format!(
            "{} ended with {}: {}",
            name.display(),
            out.status,
            crate::oci_unpack::show(last.as_bytes())
        ),
    ))
}

fn fresh_dir(p: &Path) -> Res<()> {
    let fail = |e: io::Error| io_err(&p.display().to_string(), &e);
    match std::fs::remove_dir_all(p) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(fail)
}

/// Build the base `o` asks for.
pub fn build(o: &Options, creds: Credentials) -> Res<BuildMeta> {
    if o.platform != PLATFORM {
        return Err(Refusal::new(
            "unsupported_platform",
            format!("only {PLATFORM} can be built"),
        ));
    }
    let image = ImageRef::parse(&o.image).map_err(|e| Refusal::new("bad_reference", e))?;
    // The tools first: an image is not pulled for nothing.
    let help = Command::new(&o.mkfs)
        .arg("--help")
        .output()
        .map_err(|e| missing(&o.mkfs, &e))?;
    let compress = compression(&String::from_utf8_lossy(&[help.stdout, help.stderr].concat()))?;
    let agent = std::fs::read(&o.agent).map_err(|e| io_err(&o.agent.display().to_string(), &e))?;
    check_static(&agent)?;
    fresh_dir(&o.work_dir)?;
    fresh_dir(&o.out_dir)?;
    let root = o.work_dir.join("rootfs");
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&root)
        .map_err(|e| io_err("the image root", &e))?;
    let mut tree = Tree::open(&root)?;
    tree.put_dir(&[], Meta::root(0o755))?;

    let mut reg = Registry::new(image.clone(), creds, o.allow_insecure_http, &o.work_dir);
    let (body, source_digest) = reg.manifest(image.reference())?;
    let mut man = parse_manifest(&body)?;
    if let Some(entries) = &man.manifests {
        let (body, _) = reg.manifest(&pick(entries)?.digest.clone())?;
        man = parse_manifest(&body)?;
    }
    let (Some(config), Some(layers)) = (man.config, man.layers) else {
        return Err(bad_manifest("an index inside an index"));
    };
    if layers.len() > o.max_layers {
        return Err(bad_manifest(format!(
            "{} layers, more than the {} allowed",
            layers.len(),
            o.max_layers
        )));
    }
    if config.size > crate::oci_registry::MAX_JSON {
        return Err(bad_manifest("the image config is too large"));
    }
    let body = reg.blob("the image config", &config.digest, config.size, || Ok(Vec::new()))?;
    let cfg: ImageConfig =
        serde_json::from_slice(&body).map_err(|_| bad_config("the image config is not one"))?;
    if cfg.os != "linux" || cfg.architecture != "amd64" {
        return Err(Refusal::new(
            "unsupported_platform",
            "the image is not a linux/amd64 one",
        ));
    }
    let diff_ids = cfg.rootfs.map(|r| r.diff_ids).unwrap_or_default();
    if diff_ids.len() != layers.len() {
        return Err(bad_config("the image config does not list the manifest's layers"));
    }

    let limits = Limits {
        max_bytes: o.max_unpacked_bytes,
        max_entries: o.max_entries,
    };
    let mut tally = Tally::default();
    let blob = o.work_dir.join("layer");
    for (i, (l, diff_id)) in layers.iter().zip(&diff_ids).enumerate() {
        let codec = codec(&l.media_type)?;
        if l.size > o.max_unpacked_bytes {
            return Err(Refusal::new(
                "layer_too_large",
                format!("layer {} alone is {} bytes", i + 1, l.size),
            ));
        }
        eprintln!(
            "sbx-guest-agent: build-oci: layer {}/{} ({} bytes)",
            i + 1,
            layers.len(),
            l.size
        );
        // Whole and verified before any of it is read as a layer.
        let f = reg.blob(&format!("layer {}", i + 1), &l.digest, l.size, || {
            File::create(&blob).map_err(|e| io_err("saving a layer", &e))
        })?;
        drop(f);
        let f = File::open(&blob).map_err(|e| io_err("a saved layer", &e))?;
        apply_layer(&mut tree, f, codec, diff_id, limits, &mut tally)?;
        std::fs::remove_file(&blob).map_err(|e| io_err("a saved layer", &e))?;
    }
    if tally.skipped > 0 {
        eprintln!(
            "sbx-guest-agent: build-oci: {} device nodes and FIFOs left out",
            tally.skipped
        );
    }

    let rt = runtime_of(
        &mut tree,
        cfg.config.unwrap_or_default(),
        &o.image,
        &source_digest,
    )?;
    inject(&mut tree, &agent, &rt)?;
    // Of the tree as it is packed: a link to `/workspace` leads somewhere only now.
    let environment = read_text(&mut tree, "/etc/environment").ok();
    let homes = environment
        .as_deref()
        .and_then(|e| homes(&rt, e))
        .and_then(|l| with_real(&mut tree, l));
    let cred_paths = environment.as_deref().and_then(|e| cred_paths(&mut tree, &rt, e));
    drop(tree);

    let erofs = o.out_dir.join("base.erofs");
    eprintln!("sbx-guest-agent: build-oci: packing ({compress})");
    tool(
        Command::new(&o.mkfs)
            .arg(format!("-z{compress}"))
            .arg("-T0")
            .args(["-U", &erofs_uuid(&source_digest)])
            .arg(&erofs)
            .arg(&root),
        &o.mkfs,
    )?;
    let erofs_bytes = std::fs::metadata(&erofs)
        .map_err(|e| io_err("the packed base", &e))?
        .len();
    if erofs_bytes > o.max_erofs_bytes {
        return Err(Refusal::new(
            "erofs_too_large",
            format!(
                "the base is {erofs_bytes} bytes, more than the {} allowed",
                o.max_erofs_bytes
            ),
        ));
    }
    match tool(Command::new(&o.fsck).arg(&erofs), &o.fsck) {
        Err(r) if r.code != "builder_missing_tool" => return Err(r),
        _ => {}
    }
    let mut h = Hashed {
        src: File::open(&erofs).map_err(|e| io_err("the packed base", &e))?,
        hash: Sha256::new(),
    };
    io::copy(&mut h, &mut io::sink()).map_err(|e| io_err("the packed base", &e))?;
    let meta = BuildMeta {
        schema_version: 1,
        source_ref: o.image.clone(),
        source_digest,
        platform: PLATFORM.into(),
        erofs_sha256: hex(&h.hash.finalize()),
        erofs_bytes,
        unpacked_bytes: tally.bytes,
        entries: tally.entries,
        layer_count: layers.len() as u32,
        compression: compress.split(',').next().unwrap_or(compress).into(),
        working_dir: rt.working_dir,
        user: rt.user,
        homes,
        cred_paths,
        cred_table_version: cred_env::CRED_TABLE_VERSION,
    };
    let body = serde_json::to_vec(&meta).map_err(|e| bad_config(e.to_string()))?;
    std::fs::write(o.out_dir.join("meta.json"), body).map_err(|e| io_err("meta.json", &e))?;
    let _ = std::fs::remove_dir_all(&o.work_dir);
    Ok(meta)
}

/// The `build-oci` command: its exit code.
pub fn main(args: impl Iterator<Item = String>) -> u8 {
    let o = match Options::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sbx-guest-agent: build-oci: {e}");
            return 2;
        }
    };
    match Credentials::read(&mut io::stdin()).and_then(|c| build(&o, c)) {
        Ok(m) => {
            eprintln!(
                "sbx-guest-agent: build-oci: {} bytes from {} layers ({} unpacked)",
                m.erofs_bytes, m.layer_count, m.unpacked_bytes
            );
            0
        }
        Err(r) => {
            eprintln!("sbx-guest-agent: build-oci: {r}");
            match r.code {
                "layer_too_large" | "too_many_entries" | "erofs_too_large" => EXIT_TOO_LARGE,
                _ => 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_unpack::tests::{dir, entry, file, layer, link};
    use serde_json::json;
    use std::collections::HashMap;
    use std::io::{BufRead, Write};
    use std::sync::{Arc, Mutex};

    fn digest(b: &[u8]) -> String {
        format!("sha256:{}", hex(&Sha256::digest(b)))
    }

    /// An OCI registry on a loopback port: `path -> body`, a bearer token asked for when `token` is set.
    struct FakeRegistry {
        addr: std::net::SocketAddr,
        paths: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        /// Every request line and `Authorization` it got.
        seen: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl FakeRegistry {
        fn start(token: Option<&'static str>) -> FakeRegistry {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let paths: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
            let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
            let (p, s) = (paths.clone(), seen.clone());
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let mut c = c;
                    let (mut first, mut auth) = (String::new(), String::new());
                    r.read_line(&mut first).unwrap();
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap() == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(a) = h.strip_prefix("Authorization: ") {
                            auth = a.trim().to_string();
                        }
                    }
                    let path = first.split(' ').nth(1).unwrap_or("").to_string();
                    s.lock().unwrap().push((path.clone(), auth.clone()));
                    let mut answer = |status: &str, extra: &str, body: &[u8]| {
                        let head = format!(
                            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = c.write_all(head.as_bytes());
                        let _ = c.write_all(body);
                    };
                    if path.starts_with("/token") {
                        answer("200 OK", "", br#"{"token":"tok-123"}"#);
                        continue;
                    }
                    if token.is_some_and(|t| auth != format!("Bearer {t}")) {
                        let ch = format!(
                            "WWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"svc\"\r\n"
                        );
                        answer("401 Unauthorized", &ch, b"");
                        continue;
                    }
                    match p.lock().unwrap().get(&path) {
                        Some(b) => answer("200 OK", "", b),
                        None => answer("404 Not Found", "", b""),
                    }
                }
            });
            FakeRegistry { addr, paths, seen }
        }

        fn put(&self, path: &str, body: impl Into<Vec<u8>>) {
            self.paths
                .lock()
                .unwrap()
                .insert(format!("/v2/t/img/{path}"), body.into());
        }

        fn blob(&self, body: &[u8]) -> String {
            let d = digest(body);
            self.put(&format!("blobs/{d}"), body);
            d
        }

        /// Publish an image of `layers` (tar, media type suffix) under tag `t`, behind an index; the index digest.
        fn image(&self, layers: &[(Vec<u8>, &str)], config: serde_json::Value) -> String {
            let mut descs = vec![];
            let mut diffs = vec![];
            for (tar, kind) in layers {
                diffs.push(digest(tar));
                let packed = match *kind {
                    "+gzip" => {
                        let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
                        e.write_all(tar).unwrap();
                        e.finish().unwrap()
                    }
                    "+zstd" => zstd::stream::encode_all(&tar[..], 1).unwrap(),
                    _ => tar.clone(),
                };
                descs.push(json!({
                    "mediaType": format!("application/vnd.oci.image.layer.v1.tar{kind}"),
                    "digest": self.blob(&packed), "size": packed.len(),
                }));
            }
            let cfg = json!({"os": "linux", "architecture": "amd64", "config": config,
                "rootfs": {"type": "layers", "diff_ids": diffs}})
            .to_string();
            let man = json!({"schemaVersion": 2,
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": self.blob(cfg.as_bytes()), "size": cfg.len()},
                "layers": descs})
            .to_string();
            let md = digest(man.as_bytes());
            self.put(&format!("manifests/{md}"), man.clone());
            let index = json!({"schemaVersion": 2, "manifests": [
                {"digest": digest(b"att"), "size": 3, "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": digest(b"arm"), "size": 3, "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": md, "size": man.len(), "platform": {"os": "linux", "architecture": "amd64"}},
            ]})
            .to_string();
            let id = digest(index.as_bytes());
            self.put("manifests/t", index.clone());
            self.put(&format!("manifests/{id}"), index);
            id
        }
    }

    /// A minimal static x86-64 ELF: one PT_LOAD program header.
    fn elf(p_type: u32) -> Vec<u8> {
        let mut b = vec![0u8; 120];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        b[18] = 62;
        b[32] = 64;
        b[54] = 56;
        b[56] = 1;
        b[64..68].copy_from_slice(&p_type.to_le_bytes());
        b
    }

    /// Options whose `mkfs.erofs` keeps a copy of the tree beside the image (`<d>/seen`).
    fn options(d: &Path, reg: &FakeRegistry, reference: &str) -> Options {
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            // From a child: a script this process held open for writing could not be run (`ETXTBSY`) while another
            // test's fork still holds it too.
            let ok = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '#!/bin/sh\\n%s\\n' \"$1\" >\"$0\" && chmod 755 \"$0\"",
                ])
                .arg(&p)
                .arg(body)
                .status()
                .unwrap()
                .success();
            assert!(ok);
            p
        };
        std::fs::write(d.join("agent"), elf(1)).unwrap();
        Options {
            image: format!("{}/t/img{reference}", reg.addr),
            out_dir: d.join("ws/out"),
            work_dir: d.join("ws/work"),
            allow_insecure_http: true,
            agent: d.join("agent"),
            mkfs: script(
                "mkfs",
                &format!(
                    "[ \"$1\" = --help ] && {{ echo 'compressors are: lz4, lz4hc, zstd'; exit 0; }}\n\
                     echo \"$@\" >{0}/args; for r; do :; done; cp -a \"$r\" {0}/seen; echo image >\"$5\"",
                    d.display()
                ),
            ),
            fsck: script("fsck", "exit 0"),
            ..Default::default()
        }
    }

    fn code(o: &Options) -> &'static str {
        build(o, Credentials::default()).expect_err("built").code
    }

    #[test]
    fn an_image_becomes_a_base() {
        let reg = FakeRegistry::start(Some("tok-123"));
        let d = tempfile::tempdir().unwrap();
        // SAFETY: getuid/getgid without preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let index = reg.image(
            &[
                (
                    layer(&[
                        dir("usr/sbin"),
                        link("sbin", "usr/sbin"),
                        file(
                            "etc/passwd",
                            &format!("root:x:0:0::/root:/x\napp:x:{uid}:{gid}::/home/app:/x\n"),
                        ),
                        file(".dockerenv", ""),
                        file("old", "1"),
                    ]),
                    "+gzip",
                ),
                (layer(&[file("sbin/tool", "t"), file(".wh.old", "")]), "+zstd"),
                (
                    layer(&[
                        link("etc/home-sandbox", "/usr/hs"),
                        file("etc/environment", "HOME=/srv/env\nGH_CONFIG_DIR=/srv/gh\n"),
                        dir("data/cargo/bin"),
                        link("srv/cargo", "../data/cargo"),
                        dir("data/home"),
                        link("srv/env", "/data/home"),
                        link("ws", "/workspace"),
                    ]),
                    "",
                ),
            ],
            json!({"Env": ["PATH=/opt/bin:/bin", "bad", "PYTHON_VERSION=3.13.1", "HOME=/var/app_home",
                "CARGO_HOME=/srv/cargo", "NETRC=/ws/.netrc"],
                "WorkingDir": "/app/", "User": "app"}),
        );
        let m = build(&options(d.path(), &reg, ":t"), Credentials::default()).unwrap();
        assert_eq!((m.source_digest.as_str(), m.layer_count), (index.as_str(), 3));
        assert_eq!((m.compression.as_str(), m.user.as_str()), ("zstd", "app"));
        assert_eq!(m.erofs_sha256, hex(&Sha256::digest(b"image\n")));
        assert_eq!(
            m.homes.as_deref().unwrap(),
            ["/home/app", "/var/app_home", "/srv/env", "/data/home"]
        );
        assert_eq!(
            m.cred_paths.as_deref().unwrap(),
            [
                "/srv/cargo/credentials.toml",
                "/data/cargo/credentials.toml",
                "/srv/cargo/credentials",
                "/data/cargo/credentials",
                // `/workspace` is made by the build.
                "/ws/.netrc",
                "/workspace/.netrc",
                "/srv/gh/hosts.yml",
                "/srv/gh/config.yml"
            ]
        );
        let on_disk: BuildMeta =
            serde_json::from_slice(&std::fs::read(d.path().join("ws/out/meta.json")).unwrap()).unwrap();
        assert_eq!(on_disk, m);
        assert!(!d.path().join("ws/work").exists());
        let args = std::fs::read_to_string(d.path().join("args")).unwrap();
        assert!(
            args.starts_with(&format!("-zzstd,level=6 -T0 -U {} ", erofs_uuid(&index))),
            "{args}"
        );

        // What was packed: a guest, the merged /usr kept, the container's traces gone.
        let r = d.path().join("seen");
        assert_eq!(std::fs::read_link(r.join("sbin")).unwrap(), Path::new("usr/sbin"));
        use std::os::unix::fs::MetadataExt;
        let ino = |p: &str| std::fs::symlink_metadata(r.join(p)).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert_eq!(
            ino("usr/sbin/sbx-init").ino(),
            ino("usr/local/bin/sbx-guest-agent").ino()
        );
        assert_eq!(ino("usr/sbin/sbx-init").mode() & 0o7777, 0o755);
        for p in [
            "dev",
            "proc",
            "sys",
            "run",
            "mnt/rw",
            "mnt/lower",
            "mnt/root",
            "workspace",
            "app",
            "tmp",
        ] {
            assert!(ino(p).is_dir(), "{p}");
        }
        assert!(!r.join(".dockerenv").exists() && !r.join("old").exists());
        // `/etc/home-sandbox` was a link: a real directory of root's now.
        assert!(ino("etc/home-sandbox").is_dir() && !r.join("usr/hs").exists());
        assert_eq!(ino("etc/home-sandbox").mode() & 0o7777, 0o755);
        assert!(r.join("etc/home-sandbox/no-docker-autostart").is_file());
        let rt = OciRuntime::read(&r.join("etc/home-sandbox/oci-runtime.json"))
            .unwrap()
            .unwrap();
        assert_eq!(
            rt.env,
            [
                "PATH=/opt/bin:/bin",
                "PYTHON_VERSION=3.13.1",
                "HOME=/var/app_home",
                "CARGO_HOME=/srv/cargo",
                "NETRC=/ws/.netrc"
            ]
        );
        assert_eq!((rt.working_dir.as_str(), rt.home.as_str()), ("/app", "/home/app"));
        assert_eq!((rt.uid, rt.gid), (uid, gid));
        // The anonymous token was asked for once, for this repository.
        let seen = reg.seen.lock().unwrap();
        let tokens: Vec<_> = seen.iter().filter(|(p, _)| p.starts_with("/token")).collect();
        assert_eq!(tokens.len(), 1, "{seen:?}");
        assert_eq!(
            tokens[0].0,
            "/token?scope=repository%3At%2Fimg%3Apull&service=svc"
        );
    }

    #[test]
    fn homes_are_every_one_a_command_may_get() {
        let rt = |env: &[&str]| OciRuntime {
            home: "/root".into(),
            env: env.iter().map(|e| e.to_string()).collect(),
            ..Default::default()
        };
        let get = |env: &[&str], file: &str| homes(&rt(env), file);
        let some = |l: &[&str]| Some(l.iter().map(|h| h.to_string()).collect::<Vec<_>>());
        assert_eq!(get(&["A=b"], ""), some(&["/root"]));
        assert_eq!(get(&["HOME=/root"], "HOME=\"/x\"\n"), some(&["/root", "/x"]));
        // The last one counts; an empty one is the root.
        assert_eq!(get(&["HOME=/a", "HOME=/b"], ""), some(&["/root", "/b"]));
        assert_eq!(get(&["HOME="], ""), some(&["/root", "/"]));
        for bad in ["HOME=rel", "HOME=~", "HOME=/a\nb", "HOME=./x"] {
            assert_eq!(get(&[bad], ""), None, "{bad:?}");
        }
        assert_eq!(get(&[], "HOME=rel\n"), None);
    }

    /// `HOME=/app` with `/app -> /workspace`: a rebase that keeps `/workspace` leaves the link behind.
    #[test]
    fn homes_are_recorded_where_links_lead_once_the_base_is_whole() {
        let d = tempfile::tempdir().unwrap();
        let mut tree = Tree::open(d.path()).unwrap();
        std::fs::create_dir_all(d.path().join("data/home")).unwrap();
        std::fs::write(d.path().join("data/file"), b"").unwrap();
        for (to, at) in [
            ("/workspace", "app"),
            ("data/home", "h"),
            ("../..", "up"),
            ("b", "a"),
            ("a", "b"),
            ("data/file", "f"),
        ] {
            std::os::unix::fs::symlink(to, d.path().join(at)).unwrap();
        }
        let mut get = |l: &[&str]| with_real(&mut tree, l.iter().map(|h| h.to_string()).collect());
        let some = |l: &[&str]| Some(l.iter().map(|h| h.to_string()).collect::<Vec<_>>());
        assert_eq!(get(&["/app"]), None, "nothing is known of a link to nothing");
        std::fs::create_dir(d.path().join("workspace")).unwrap();
        assert_eq!(get(&["/app"]), some(&["/app", "/workspace"]));
        assert_eq!(
            get(&["/", "/root", "/h/new", "/data/home/new"]),
            some(&["/", "/root", "/h/new", "/data/home/new"]),
            "one that is not there yet is made where it says"
        );
        assert_eq!(get(&["/data/file"]), some(&["/data/file"]));
        for bad in ["/up", "/up/x", "/a", "/f/x", "/data/../h"] {
            assert_eq!(get(&["/root", bad]), None, "{bad}");
        }
    }

    #[test]
    fn sign_ins_an_image_moves_out_of_the_home_are_recorded() {
        let d = tempfile::tempdir().unwrap();
        let mut tree = Tree::open(d.path()).unwrap();
        let mk = |p: &str| std::fs::create_dir_all(d.path().join(p)).unwrap();
        for p in [
            "usr/local/cargo/bin",
            "data/real",
            "kube/dir",
            "opt/x",
            "dev",
            "workspace",
            "xdg",
        ] {
            mk(p);
        }
        for (to, at) in [
            ("/data/real", "cfg"),
            ("cfg", "again"),
            ("loop", "loop"),
            ("/data/none", "gone"),
            ("../../data/real", "out"),
            ("/dev", "devices"),
            ("/usr", "u"),
            ("/data/none", "leaf-gone"),
            ("leaf-loop", "leaf-loop"),
            ("../../etc/shadow", "leaf-out"),
            ("/workspace/netrc", "leaf-there"),
            ("/data/real", "xdg/op"),
        ] {
            std::os::unix::fs::symlink(to, d.path().join(at)).unwrap();
        }
        std::fs::write(d.path().join("workspace/netrc"), b"").unwrap();
        let mut get = |env: &[&str], file: &str| {
            let rt = OciRuntime {
                env: env.iter().map(|e| e.to_string()).collect(),
                ..Default::default()
            };
            cred_paths(&mut tree, &rt, file)
        };
        let some = |l: &[&str]| Some(l.iter().map(|h| h.to_string()).collect::<Vec<_>>());
        assert_eq!(
            get(&["PATH=/bin", "RUSTUP_HOME=/usr/local/rustup"], "A=b\n"),
            some(&[])
        );
        // The official `rust` images.
        assert_eq!(
            get(&["CARGO_HOME=/usr/local/cargo"], ""),
            some(&[
                "/usr/local/cargo/credentials.toml",
                "/usr/local/cargo/credentials"
            ])
        );
        // The image's own file wins over `Env` in a command; both places count. The last value of each is what it says.
        assert_eq!(
            get(
                &["DOCKER_CONFIG=rel", "DOCKER_CONFIG=/a"],
                "export DOCKER_CONFIG=\"/b/\"\n"
            ),
            some(&["/a/config.json", "/b/config.json"])
        );
        // Through links: as it is said, and where that is.
        assert_eq!(
            get(&["DOCKER_CONFIG=/again/sub"], ""),
            some(&["/again/sub/config.json", "/data/real/sub/config.json"])
        );
        assert_eq!(
            get(&["NETRC=/cfg"], ""),
            some(&[]),
            "a directory is no file of theirs"
        );
        // Several files, one of them a directory here, one the system's, one no file at all.
        assert_eq!(
            get(
                &["KUBECONFIG=/kube/dir:/kube/one::/usr/bin:/dev/null:/kube/two"],
                ""
            ),
            some(&["/kube/one", "/kube/two"])
        );
        // A device by another name, and the system's own: neither name is a sign-in.
        assert_eq!(
            get(&["KUBECONFIG=/devices/null:/u/bin:/kube/one"], ""),
            some(&["/kube/one"])
        );
        for bad in [
            // The sign-in is itself a link: to nothing, in a circle, out of the image, to a file that is there, in one of
            // a variable's several places.
            "NETRC=/leaf-gone",
            "NETRC=/leaf-loop",
            "NETRC=/leaf-out",
            "NETRC=/leaf-there",
            "KUBECONFIG=/kube/one:/leaf-gone",
            "XDG_CONFIG_HOME=/xdg",
            // A link that leads nowhere, in a circle, or out of the image.
            "NETRC=/loop/x",
            "CARGO_HOME=/gone",
            "KUBECONFIG=/kube/one:/gone/sub/config",
            "DOCKER_CONFIG=/out/x",
            "CARGO_HOME=rel",
            "KUBECONFIG=/a:b",
            "GNUPGHOME=~/.gnupg",
            "NETRC=/a/../b",
        ] {
            assert_eq!(get(&[bad], ""), None, "{bad}");
            assert_eq!(get(&[], bad), None, "{bad}");
        }
        let many: Vec<String> = (0..300).map(|i| format!("/k/{i}")).collect();
        assert_eq!(get(&[&format!("KUBECONFIG={}", many.join(":"))], ""), None);
    }

    /// An image cannot keep `/etc/home-sandbox` for its own user, and its device nodes never reach the base.
    #[test]
    fn the_runtime_directory_is_roots_and_device_nodes_are_left_out() {
        use std::os::unix::fs::MetadataExt;
        use tar::EntryType as T;
        let reg = FakeRegistry::start(None);
        reg.image(
            &[(
                layer(&[
                    entry(T::Directory, "etc/home-sandbox", "", 0o777, b""),
                    file("etc/home-sandbox/oci-runtime.json", "{}"),
                    dir("dev"),
                    entry(T::Char, "dev/console", "", 0o600, b""),
                    entry(T::Block, "opt/sda", "", 0o660, b""),
                ]),
                "+gzip",
            )],
            json!({"User": "1234"}),
        );
        let d = tempfile::tempdir().unwrap();
        let m = build(&options(d.path(), &reg, ":t"), Credentials::default()).unwrap();
        assert_eq!(m.homes.as_deref().unwrap(), ["/"]);
        let seen = d.path().join("seen");
        let etc = std::fs::symlink_metadata(seen.join("etc/home-sandbox")).unwrap();
        assert_eq!(etc.mode() & 0o7777, 0o755);
        // SAFETY: geteuid has no preconditions.
        assert_eq!(etc.uid(), unsafe { libc::geteuid() });
        let rt = OciRuntime::read(&seen.join("etc/home-sandbox/oci-runtime.json"));
        assert_eq!(rt.unwrap().unwrap().uid, 1234);
        assert!(!seen.join("dev/console").exists() && !seen.join("opt").exists());
    }

    #[test]
    fn credentials_reach_the_token_service_and_no_argument_list() {
        let reg = FakeRegistry::start(Some("tok-123"));
        reg.image(&[(layer(&[file("a", "b")]), "+gzip")], json!({}));
        let d = tempfile::tempdir().unwrap();
        let creds = Credentials::read(&mut &br#"{"username":"u","password":"s3cret"}"#[..]).unwrap();
        build(&options(d.path(), &reg, ":t"), creds).unwrap();
        let seen = reg.seen.lock().unwrap();
        let basic = seen.iter().find(|(p, _)| p.starts_with("/token")).unwrap();
        assert_eq!(basic.1, "Basic dTpzM2NyZXQ=");
        // A token given is used as it is, and a refusal of it is final.
        drop(seen);
        let creds = Credentials::read(&mut &br#"{"token":"wrong"}"#[..]).unwrap();
        let e = build(&options(d.path(), &reg, ":t"), creds).unwrap_err();
        assert_eq!(e.code, "registry_denied");
        assert!(!e.message.contains("wrong"));
    }

    #[test]
    fn digests_are_checked_everywhere() {
        let good = || {
            let reg = FakeRegistry::start(None);
            let id = reg.image(&[(layer(&[file("a", "b")]), "+gzip")], json!({}));
            (reg, id)
        };
        let d = tempfile::tempdir().unwrap();
        let (reg, id) = good();
        build(
            &options(d.path(), &reg, &format!("@{id}")),
            Credentials::default(),
        )
        .unwrap();
        // Same length, other bytes: the index, the manifest, the config and the layer in turn.
        let keys: Vec<String> = reg.paths.lock().unwrap().keys().cloned().collect();
        let mut hit = 0;
        for k in keys.iter().filter(|k| k.contains("sha256:")) {
            let (reg, id) = good();
            {
                let mut p = reg.paths.lock().unwrap();
                let b = p.get_mut(k).unwrap();
                let last = b.len() - 1;
                b[last] ^= 1;
            }
            assert_eq!(
                code(&options(d.path(), &reg, &format!("@{id}"))),
                "digest_mismatch",
                "{k}"
            );
            hit += 1;
        }
        assert_eq!(hit, 4);
    }

    #[test]
    fn a_layer_must_unpack_to_its_diff_id() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("r");
        std::fs::create_dir(&root).unwrap();
        let mut t = Tree::open(&root).unwrap();
        let l = layer(&[file("a", "b")]);
        let lim = Limits {
            max_bytes: 1 << 20,
            max_entries: 9,
        };
        let mut go = |id: &str| apply_layer(&mut t, &l[..], Codec::Tar, id, lim, &mut Tally::default());
        go(&digest(&l)).unwrap();
        assert_eq!(go(&digest(b"x")).unwrap_err().code, "digest_mismatch");
    }

    #[test]
    fn a_decompression_bomb_stops_at_the_cap() {
        for kind in ["+gzip", "+zstd"] {
            let reg = FakeRegistry::start(None);
            let bomb = entry(tar::EntryType::Regular, "zeros", "", 0o644, &vec![0u8; 32 << 20]);
            reg.image(&[(layer(&[bomb]), kind)], json!({}));
            let d = tempfile::tempdir().unwrap();
            let o = Options {
                max_unpacked_bytes: 1 << 20,
                ..options(d.path(), &reg, ":t")
            };
            assert_eq!(code(&o), "layer_too_large", "{kind}");
            let left = std::fs::metadata(o.work_dir.join("rootfs/zeros")).unwrap().len();
            assert!(left <= 1 << 20, "{left} bytes written");
        }
    }

    #[test]
    fn refusals_name_their_reason() {
        let d = tempfile::tempdir().unwrap();
        let reg = FakeRegistry::start(None);
        let l = || vec![(layer(&[file("a", "b")]), "+gzip")];
        assert_eq!(code(&options(d.path(), &reg, ":t")), "not_found");
        for (config, want) in [
            (json!({"User": "nobody-here"}), "invalid_image_config"),
            (json!({"User": "0:nogroup"}), "invalid_image_config"),
            (json!({"User": "4294967295"}), "invalid_image_config"),
            (json!({"WorkingDir": "/a/../../b"}), "invalid_image_config"),
            (json!({"WorkingDir": "relative"}), "invalid_image_config"),
            // `/a` is a file there.
            (json!({"WorkingDir": "/a"}), "invalid_image_config"),
            (
                json!({"Env": ["A=".to_string() + &"x".repeat(300_000)]}),
                "invalid_image_config",
            ),
        ] {
            reg.image(&l(), config.clone());
            assert_eq!(
                code(&options(d.path(), &reg, ":t")),
                want,
                "{}",
                config.to_string().chars().take(60).collect::<String>()
            );
        }
        reg.image(&l(), json!({}));
        let base = || options(d.path(), &reg, ":t");
        let cases = [
            (
                Options {
                    max_entries: 0,
                    ..base()
                },
                "too_many_entries",
            ),
            (
                Options {
                    max_layers: 0,
                    ..base()
                },
                "bad_manifest",
            ),
            (
                Options {
                    max_erofs_bytes: 1,
                    ..base()
                },
                "erofs_too_large",
            ),
            (
                Options {
                    platform: "linux/arm64".into(),
                    ..base()
                },
                "unsupported_platform",
            ),
            (
                Options {
                    mkfs: "/nonexistent/mkfs.erofs".into(),
                    ..base()
                },
                "builder_missing_tool",
            ),
            (
                Options {
                    fsck: "/bin/false".into(),
                    ..base()
                },
                "pack_failed",
            ),
            (
                Options {
                    agent: "/bin/sh".into(),
                    ..base()
                },
                "builder_bad_agent",
            ),
            (
                Options {
                    image: "a b".into(),
                    ..base()
                },
                "bad_reference",
            ),
        ];
        for (o, want) in cases {
            assert_eq!(code(&o), want);
        }
        // No fsck.erofs is no failure.
        build(
            &Options {
                fsck: "/nonexistent/fsck".into(),
                ..base()
            },
            Credentials::default(),
        )
        .unwrap();
    }

    #[test]
    fn manifests_are_one_thing_or_the_other() {
        let good = digest(b"x");
        for bad in [
            json!({}),
            json!({"schemaVersion": 1}),
            json!({"schemaVersion": 2}),
            json!({"schemaVersion": 2, "manifests": [], "layers": []}),
            json!({"schemaVersion": 2, "layers": [{"digest": "sha256:../../x", "size": 1}]}),
            json!({"schemaVersion": 2, "layers": [{"digest": good, "size": -1}]}),
        ] {
            assert_eq!(
                parse_manifest(bad.to_string().as_bytes()).unwrap_err().code,
                "bad_manifest",
                "{bad}"
            );
        }
        for t in [
            "",
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
            "text/plain",
        ] {
            assert_eq!(codec(t).unwrap_err().code, "bad_manifest");
        }
        assert_eq!(
            codec("application/vnd.docker.image.rootfs.diff.tar.gzip"),
            Ok(Codec::Gzip)
        );
    }

    #[test]
    fn users_resolve() {
        let accounts =
            "root:x:0:0:root:/root:/bin/sh\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n\
                      bad:x:y:z\nu1000:x:1000:1001::relative:/x\n";
        let group = "root:x:0:\nnonroot:x:65532:\nextra:x:70:other,nonroot\nmore:x:71:nonroot\nstaff:x:50:\n";
        let get = |u: &str| resolve_user(u, accounts, group);
        let acc = |uid, gid, groups: &[u32], home: &str| {
            Ok(Account {
                uid,
                gid,
                groups: groups.to_vec(),
                home: home.into(),
            })
        };
        assert_eq!(get(""), acc(0, 0, &[], "/root"));
        assert_eq!(
            get("nonroot"),
            acc(65532, 65532, &[65532, 70, 71], "/home/nonroot")
        );
        assert_eq!(get("65532"), acc(65532, 65532, &[65532, 70, 71], "/home/nonroot"));
        assert_eq!(get("nonroot:staff"), acc(65532, 50, &[50], "/home/nonroot"));
        assert_eq!(get("1000:2000"), acc(1000, 2000, &[2000], "/"));
        assert_eq!(get("4242"), acc(4242, 0, &[0], "/"));
        assert_eq!(get("0:5"), acc(0, 5, &[5], "/root"));
        for bad in [
            "ghost",
            "nonroot:ghost",
            ":",
            "bad",
            "4294967295",
            "4294967296",
            "0:4294967295",
            "a\nb",
        ] {
            assert_eq!(get(bad).unwrap_err().code, "invalid_image_config", "{bad:?}");
        }
        let many: String = (100..300).map(|g| format!("g{g}:x:{g}:nonroot\n")).collect();
        let a = resolve_user("nonroot", accounts, &many).unwrap();
        assert_eq!((a.groups.len(), a.groups[0]), (oci_runtime::MAX_GROUPS, 65532));
    }

    #[test]
    fn only_a_static_agent_is_injected() {
        assert!(check_static(&elf(1)).is_ok());
        assert!(check_static(&elf(3)).is_err(), "PT_INTERP");
        let mut arm = elf(1);
        arm[18] = 183;
        for bad in [&arm[..], b"", b"#!/bin/sh\n", &elf(1)[..60]] {
            assert_eq!(check_static(bad).unwrap_err().code, "builder_bad_agent");
        }
        let mut far = elf(1);
        far[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(check_static(&far).is_err());
    }

    #[test]
    fn compression_and_uuid() {
        assert_eq!(
            compression("available compressors: lz4, lz4hc, lzma, zstd"),
            Ok("zstd,level=6")
        );
        // erofs-utils 1.7.1 (Ubuntu 24.04).
        assert_eq!(
            compression("Available compressors are: lz4, lz4hc, lzma, deflate, libdeflate"),
            Ok("lz4hc")
        );
        assert_eq!(compression("lz4").unwrap_err().code, "builder_missing_tool");
        let u = erofs_uuid("sha256:x");
        assert_eq!((u.len(), &u[14..15]), (36, "5"));
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(u, erofs_uuid("sha256:x"));
        assert_ne!(u, erofs_uuid("sha256:y"));
    }

    #[test]
    fn arguments_parse() {
        let p = |s: &str| Options::parse(s.split_whitespace().map(str::to_string));
        let o = p("--image a --max-layers 3 --allow-insecure-http --max-entries 7").unwrap();
        assert_eq!((o.max_layers, o.max_entries, o.allow_insecure_http), (3, 7, true));
        for bad in [
            "",
            "--image",
            "--image a --max-layers x",
            "--image a --password p",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
