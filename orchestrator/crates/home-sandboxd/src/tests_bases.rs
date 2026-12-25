//! OSS Phase 2 tests of the base store listing and GC, `export` (running: the guest's sync stream recompressed;
//! stopped: the upper read by the userspace ext4 reader, also from a repaired clone) and `rebase` (`in_place`,
//! `workspace_only` with its rollback), against the mock backend and real `mkfs.ext4 -d` images.

use crate::db::{now, Row};
use crate::storage;
use crate::tests::*;
use crate::upperfs;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn err(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap_or("")
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A program on `PATH` or in the sbin dirs (`mkfs.ext4`, `e2fsck` live there and may be off a user's `PATH`).
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn mkfs() -> PathBuf {
    which("mkfs.ext4").expect("mkfs.ext4 is needed by these tests")
}

fn sha_of(p: &Path) -> String {
    storage::sha256_file(p).unwrap()
}

/// A stopped sandbox row put straight into the state DB, with `img` (if any) as its upper (`0600`).
fn put_stopped(e: &Env, n: u64, persistent: bool, needs_fsck: bool, img: Option<&Path>) -> String {
    let id = format!("sbx_{n:016x}");
    let base_sha = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let r = Row {
        id: id.clone(),
        thread: "thr_bases".into(),
        project: None,
        image: "smoke-docker".into(),
        state: "stopped".into(),
        vcpu: 1,
        mem_mib: 512,
        disk_gib: 1,
        ip: None,
        cid: None,
        tap: None,
        pid: None,
        created_at: now(),
        // It booted once (a row whose first boot never finished is another reconcile path).
        started_at: Some(now()),
        error: None,
        base: None,
        base_sha256: Some(base_sha),
        ttl_s: None,
        inbound: "home-only".into(),
        isolated: false,
        expired_at: None,
        upper_alloc_bytes: Some(4096),
        persistent,
        needs_fsck,
        name: None,
        labels: BTreeMap::new(),
        scrub_targets: String::new(),
    };
    e.mgr.db().insert(&r).unwrap();
    let dir = e.cfg.vms_dir.join(&id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let upper = dir.join("upper.ext4");
    match img {
        Some(i) => {
            std::fs::copy(i, &upper).unwrap();
        }
        None => std::fs::write(&upper, b"not an ext4 image").unwrap(),
    }
    std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o600)).unwrap();
    id
}

/// What the test upper holds under `/upper/workspace` (and around it).
struct Fixture {
    _dir: tempfile::TempDir,
    img: PathBuf,
    /// A whiteout (`c 0,0`) was made (root only, where a filesystem takes one: [`fixture_src`]).
    whiteout: bool,
}

/// An OverlayFS whiteout at `path`: a character device 0:0.
fn mknod_whiteout(path: &Path) -> std::io::Result<()> {
    let p = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a NUL-terminated path.
    match unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR, 0) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// An empty directory to build a fixture's source tree in, and whether a whiteout can be made there. An overlayfs
/// refuses `mknod` of a 0:0 character device with `EPERM`, even to root, so where the temp dir is on one (a
/// root-in-overlayfs CI microVM) the tree goes on the tmpfs at `/dev/shm`. Only root can make one at all.
fn fixture_src() -> (tempfile::TempDir, bool) {
    if !is_root() {
        eprintln!(
            "not root: no whiteout (c 0,0) in the fixture; FIFOs and sockets still cover the skip rule"
        );
        return (tempfile::tempdir().unwrap(), false);
    }
    for d in [tempfile::tempdir(), tempfile::tempdir_in("/dev/shm")] {
        // No usable `/dev/shm`; an unusable temp dir fails below.
        let Ok(d) = d else { continue };
        let probe = d.path().join("probe");
        match mknod_whiteout(&probe) {
            Ok(()) => {
                std::fs::remove_file(&probe).unwrap();
                return (d, true);
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EINVAL)) => {
                eprintln!("no whiteout (c 0,0) can be made in {}: {e}", d.path().display());
            }
            Err(e) => panic!("mknod c 0,0 in {}: {e}", d.path().display()),
        }
    }
    eprintln!("no whiteout (c 0,0) in the fixture; FIFOs and sockets still cover the skip rule");
    (tempfile::tempdir().unwrap(), false)
}

/// A 64 MiB journaled ext4 image built with `mkfs.ext4 -d` from a guest-like upper: `upper/workspace` with files,
/// nested dirs, an empty dir, symlinks (relative, absolute, dangling), a FIFO, a socket and (as root, see
/// [`fixture_src`]) an OverlayFS whiteout; plus files outside `/workspace` (`upper/etc/secret`, `docker/layer`) that
/// must never come out. With `workspace: false` the upper has no `/upper/workspace` at all.
fn fixture(workspace: bool) -> Fixture {
    let d = tempfile::tempdir().unwrap();
    let (s, can_whiteout) = fixture_src();
    let src = s.path().join("src");
    let ws = src.join("upper/workspace");
    std::fs::create_dir_all(src.join("upper/etc")).unwrap();
    std::fs::create_dir_all(src.join("work")).unwrap();
    std::fs::create_dir_all(src.join("docker")).unwrap();
    std::fs::write(src.join("upper/etc/secret"), b"outside the workspace").unwrap();
    std::fs::write(src.join("docker/layer"), b"docker data").unwrap();
    if workspace {
        std::fs::create_dir_all(ws.join("dir/nested/deeper")).unwrap();
        std::fs::create_dir_all(ws.join("empty")).unwrap();
        std::fs::write(ws.join("a.txt"), b"hello workspace\n").unwrap();
        std::fs::set_permissions(ws.join("a.txt"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(ws.join("dir/nested/deep.txt"), b"deep").unwrap();
        std::fs::write(ws.join("dir/nested/deeper/run.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        std::fs::set_permissions(
            ws.join("dir/nested/deeper/run.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(ws.join("big.bin"), vec![7u8; 300_000]).unwrap();
        std::os::unix::fs::symlink("a.txt", ws.join("link")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", ws.join("abs-link")).unwrap();
        std::os::unix::fs::symlink("../../nowhere", ws.join("dir/dangling")).unwrap();
        let fifo = std::ffi::CString::new(ws.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        drop(std::os::unix::net::UnixListener::bind(ws.join("sock")).unwrap());
        if can_whiteout {
            mknod_whiteout(&ws.join("gone")).unwrap();
        }
        // A fixed mtime to check it is kept.
        let f = std::fs::File::options()
            .write(true)
            .open(ws.join("a.txt"))
            .unwrap();
        f.set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000)),
        )
        .unwrap();
    }
    let img = d.path().join("upper.img");
    image_from(&src, &img, 64 << 20);
    Fixture {
        _dir: d,
        img,
        whiteout: workspace && can_whiteout,
    }
}

/// A journaled ext4 image of `len` bytes at `img`, made by `mkfs.ext4 -d` from the tree `src`.
fn image_from(src: &Path, img: &Path, len: u64) {
    std::fs::File::create(img).unwrap().set_len(len).unwrap();
    let out = std::process::Command::new(mkfs())
        .args([
            "-q",
            "-F",
            "-O",
            "has_journal",
            "-J",
            "size=4",
            "-L",
            "sbx-upper",
            "-d",
        ])
        .arg(src)
        .arg(img)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mkfs.ext4 -d: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An upper whose `/upper/workspace` is built by `make` (given the workspace dir) instead of the standard tree.
fn custom_fixture(len: u64, make: impl FnOnce(&Path)) -> Fixture {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    let ws = src.join("upper/workspace");
    std::fs::create_dir_all(&ws).unwrap();
    make(&ws);
    let img = d.path().join("upper.img");
    image_from(&src, &img, len);
    Fixture {
        _dir: d,
        img,
        whiteout: false,
    }
}

/// `n` bytes no compressor shrinks (xorshift64).
fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

#[derive(Debug)]
struct Ent {
    kind: tar::EntryType,
    data: Vec<u8>,
    link: Option<String>,
    mode: u32,
    mtime: u64,
}

/// A `tar.zst` decoded: entries by path (`./` and trailing `/` stripped; the root `.` left out).
fn untar(zst: &[u8]) -> BTreeMap<String, Ent> {
    use std::io::Read;
    let raw = zstd::stream::decode_all(zst).expect("a valid zstd stream");
    let mut a = tar::Archive::new(&raw[..]);
    let mut m = BTreeMap::new();
    for ent in a.entries().expect("a valid tar") {
        let mut ent = ent.unwrap();
        let path = ent.path().unwrap().to_string_lossy().into_owned();
        let path = path.trim_start_matches("./").trim_end_matches('/').to_string();
        if path.is_empty() || path == "." {
            continue;
        }
        let h = ent.header().clone();
        let link = ent.link_name().unwrap().map(|l| l.to_string_lossy().into_owned());
        let mut data = vec![];
        ent.read_to_end(&mut data).unwrap();
        m.insert(
            path,
            Ent {
                kind: h.entry_type(),
                data,
                link,
                mode: h.mode().unwrap(),
                mtime: h.mtime().unwrap(),
            },
        );
    }
    m
}

async fn export(e: &Env, id: &str, body: Option<Value>) -> (StatusCode, Vec<u8>, axum::http::HeaderMap) {
    call_raw(
        &e.app,
        "POST",
        &format!("/v1/sandboxes/{id}/export"),
        body,
        Some(&format!("Bearer {TOKEN}")),
    )
    .await
}

fn json_of(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

fn spool_leftovers(e: &Env) -> Vec<String> {
    std::fs::read_dir(&e.cfg.spool_dir)
        .map(|rd| {
            rd.flatten()
                .map(|f| f.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

// ---- GET /v1/bases, DELETE /v1/bases/gc ----

/// Every existing key of a `bases[]` entry stays; `pinned_by` lists the persistent sandboxes on it; `pinned_store`
/// lists every `.store` entry with its aliases and pins (an unpinned, unaliased one too).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bases_listing_adds_pins_and_the_store() {
    let e = env();
    let smoke = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "persistent": true, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let p = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &p, "running").await;
    let eph = create_running(&e).await;
    let orphan = "f".repeat(64);
    std::fs::write(
        storage::store_dir(&e.cfg).join(format!("{orphan}.erofs")),
        b"old build",
    )
    .unwrap();
    let (s, v) = call(&e.app, "GET", "/v1/bases", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let b = &v["bases"][0];
    assert_eq!(v["bases"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(b["name"], "smoke-docker");
    assert_eq!(b["bytes"], 5);
    assert_eq!(b["sha256"], smoke.as_str());
    assert_eq!(b["pinned_by"], json!([p]), "only persistent sandboxes pin: {v}");
    assert_eq!(
        v["pinned_store"],
        json!([
            {"sha256": smoke, "size_bytes": 5, "aliases": ["smoke-docker"], "pinned_by": [p]},
            {"sha256": orphan, "size_bytes": 9, "aliases": [], "pinned_by": []},
        ]),
        "{v}"
    );
    assert_ne!(eph, p);
}

/// The GC removes exactly the `.store` entries no alias, no non-destroyed row and no warm manifest references; it
/// never touches temporary copies or symlinks in `.store`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_keeps_alias_row_and_warm_references() {
    let e = env();
    let store = storage::store_dir(&e.cfg);
    std::fs::create_dir_all(&store).unwrap();
    let smoke = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let (aliased, by_row, unref) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    for (sha, body) in [
        (&aliased, &b"alias"[..]),
        (&by_row, b"row-pinned"),
        (&unref, b"nobody-needs-me"),
        (&smoke, b"erofs"),
    ] {
        std::fs::write(store.join(format!("{sha}.erofs")), body).unwrap();
    }
    std::os::unix::fs::symlink(
        format!(".store/{aliased}.erofs"),
        e.cfg.bases_dir.join("dev.erofs"),
    )
    .unwrap();
    let tmp = store.join(format!(".tmp-{unref}-1234"));
    std::fs::write(&tmp, b"in flight").unwrap();
    let linked = "d".repeat(64);
    std::os::unix::fs::symlink("/etc/hostname", store.join(format!("{linked}.erofs"))).unwrap();
    // A stopped ephemeral row on `by_row` (any non-destroyed row counts).
    let id = put_stopped(&e, 0xb0, false, false, None);
    e.mgr.db().set_base_sha256(&id, &by_row).unwrap();
    // A warm base saved from a sandbox on smoke-docker; the sandbox is gone afterwards.
    let src = create_running(&e).await;
    let (s, v) = save(&e, "w-gc", &src).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, _) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{src}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["removed"], json!([unref]), "{v}");
    assert_eq!(v["freed_bytes"], 15, "{v}");
    assert_eq!(v["kept"], 3, "{v}");
    for sha in [&aliased, &by_row, &smoke] {
        assert!(store.join(format!("{sha}.erofs")).is_file(), "{sha} kept");
    }
    assert!(!store.join(format!("{unref}.erofs")).exists());
    assert!(tmp.is_file(), "temporary copies are not the GC's");
    assert!(std::fs::symlink_metadata(store.join(format!("{linked}.erofs"))).is_ok());
    // Each reference gone frees its entry at the next GC.
    let (s, _) = call(&e.app, "DELETE", "/v1/warm-bases/w-gc", None).await;
    assert_eq!(s, StatusCode::OK);
    std::fs::remove_file(e.cfg.bases_dir.join("dev.erofs")).unwrap();
    let (s, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let removed: BTreeSet<String> = serde_json::from_value(v["removed"].clone()).unwrap();
    assert_eq!(removed, BTreeSet::from([aliased.clone(), smoke.clone()]), "{v}");
    assert_eq!(v["kept"], 1, "{v}");
    assert!(store.join(format!("{by_row}.erofs")).is_file());
    // Nothing left to remove: idempotent.
    let (_, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(
        (v["removed"].clone(), v["freed_bytes"].clone()),
        (json!([]), json!(0)),
        "{v}"
    );
}

// ---- POST /v1/sandboxes/{id}/export ----

fn assert_workspace_tree(m: &BTreeMap<String, Ent>, whiteout: bool) {
    use tar::EntryType as T;
    let names: BTreeSet<&str> = m.keys().map(String::as_str).collect();
    let want: BTreeSet<&str> = [
        "a.txt",
        "abs-link",
        "big.bin",
        "dir",
        "dir/dangling",
        "dir/nested",
        "dir/nested/deep.txt",
        "dir/nested/deeper",
        "dir/nested/deeper/run.sh",
        "empty",
        "link",
    ]
    .into();
    assert_eq!(
        names, want,
        "devices (whiteouts), FIFOs and sockets are skipped; nothing outside /workspace"
    );
    assert_eq!(m["a.txt"].kind, T::Regular);
    assert_eq!(m["a.txt"].data, b"hello workspace\n");
    assert_eq!(m["a.txt"].mode, 0o640);
    assert_eq!(m["a.txt"].mtime, 1_600_000_000);
    assert_eq!(m["big.bin"].data, vec![7u8; 300_000]);
    assert_eq!(m["dir/nested/deep.txt"].data, b"deep");
    assert_eq!(m["dir/nested/deeper/run.sh"].mode, 0o755);
    assert_eq!(m["dir"].kind, T::Directory);
    assert_eq!(m["empty"].kind, T::Directory);
    for (l, t) in [
        ("link", "a.txt"),
        ("abs-link", "/etc/passwd"),
        ("dir/dangling", "../../nowhere"),
    ] {
        assert_eq!(m[l].kind, T::Symlink, "{l}");
        assert_eq!(
            m[l].link.as_deref(),
            Some(t),
            "{l}: links verbatim, never followed"
        );
        assert!(m[l].data.is_empty());
    }
    if !whiteout {
        eprintln!("(whiteout assertion skipped: none in the fixture)");
    }
}

/// A stopped sandbox's export reads its upper with the userspace reader: `/workspace` only, files with their modes
/// and mtimes, nested dirs, symlinks as links, devices / FIFOs / sockets skipped; a sub-path; the right headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_of_a_stopped_sandbox_reads_its_upper() {
    let e = env();
    let fx = fixture(true);
    let id = put_stopped(&e, 0xe1, true, false, Some(&fx.img));
    let before = sha_of(&upper_of(&e, &id));
    let (s, b, h) = export(&e, &id, None).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(h["content-type"], "application/zstd");
    assert_eq!(
        h["content-disposition"],
        format!("attachment; filename=\"{id}-export.tar.zst\"").as_str()
    );
    assert_eq!(h["x-export-format"], "tar.zst");
    assert_workspace_tree(&untar(&b), fx.whiteout);
    // The same through an explicit format and an empty path.
    let (s, b2, _) = export(&e, &id, Some(json!({"format": "tar.zst", "path": ""}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(untar(&b2).len(), untar(&b).len());
    // A sub-directory, named relative to itself; a single file by its own name.
    let (s, b, _) = export(&e, &id, Some(json!({"path": "dir/nested"}))).await;
    assert_eq!(s, StatusCode::OK);
    let m = untar(&b);
    assert_eq!(
        m.keys().map(String::as_str).collect::<Vec<_>>(),
        ["deep.txt", "deeper", "deeper/run.sh"]
    );
    let (s, b, _) = export(&e, &id, Some(json!({"path": "./dir//nested/deep.txt"}))).await;
    assert_eq!(s, StatusCode::OK);
    let m = untar(&b);
    assert_eq!((m.len(), m["deep.txt"].data.as_slice()), (1, &b"deep"[..]));
    // Bad paths and formats are 400 invalid_input (a symlink is never followed, even inside the workspace).
    for (body, why) in [
        (json!({"path": "../etc"}), "dotdot"),
        (json!({"path": "dir/../../etc"}), "dotdot inside"),
        (json!({"path": "/etc"}), "absolute"),
        (json!({"path": "a\u{0}b"}), "NUL"),
        (json!({"path": "link"}), "symlink"),
        (json!({"path": "missing"}), "missing"),
        (json!({"path": "fifo"}), "fifo"),
        (json!({"format": "zip"}), "format"),
    ] {
        let (s, b, _) = export(&e, &id, Some(body)).await;
        let v = json_of(&b);
        assert_eq!(
            (s, err(&v)),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{why}: {v}"
        );
    }
    let (s, _, _) = export(&e, &id, Some(json!({"nope": 1}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Read-only: the upper is byte-identical, the row as it was, nothing spooled.
    assert_eq!(sha_of(&upper_of(&e, &id)), before);
    assert_eq!(e.mgr.get(&id).unwrap().state, "stopped");
    assert!(spool_leftovers(&e).is_empty(), "{:?}", spool_leftovers(&e));
    assert_eq!(
        e.mgr.syncs.available_permits(),
        e.cfg.max_concurrent_syncs as usize
    );
}

/// `needs_fsck`: the export reads a private clone the (stand-in) `e2fsck` repaired, removed afterwards; a clone it
/// cannot repair is `409 upper_corrupt` and the upper is untouched (flag kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_with_needs_fsck_reads_a_repaired_clone() {
    let (_sd, stub) = fsck_stub();
    let e = env_with(|c| {
        c.e2fsck_bin = stub.clone();
        c.fsck_timeout_s = 2;
    });
    let fx = fixture(true);
    let id = put_stopped(&e, 0xe2, true, true, Some(&fx.img));
    let before = sha_of(&upper_of(&e, &id));
    set_stub(&stub, "exit 1");
    let (s, b, _) = export(&e, &id, None).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_workspace_tree(&untar(&b), fx.whiteout);
    assert!(
        spool_leftovers(&e).is_empty(),
        "the clone is gone: {:?}",
        spool_leftovers(&e)
    );
    for bad in ["echo 'UNEXPECTED INCONSISTENCY'; exit 4", "exit 8"] {
        set_stub(&stub, bad);
        let (s, b, _) = export(&e, &id, None).await;
        let v = json_of(&b);
        assert_eq!(
            (s, err(&v)),
            (StatusCode::CONFLICT, "upper_corrupt"),
            "{bad}: {v}"
        );
        assert!(spool_leftovers(&e).is_empty());
    }
    assert_eq!(sha_of(&upper_of(&e, &id)), before);
    assert!(
        e.mgr.get(&id).unwrap().needs_fsck,
        "an export never clears the flag"
    );
    // Errors the guest's kernel recorded are enough, without the flag.
    let marked = put_stopped(&e, 0xe5, true, false, Some(&fx.img));
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(upper_of(&e, &marked))
            .unwrap();
        f.write_all_at(&3u16.to_le_bytes(), 1024 + 0x3A).unwrap();
    }
    let (s, b, _) = export(&e, &marked, None).await;
    assert_eq!((s, err(&json_of(&b))), (StatusCode::CONFLICT, "upper_corrupt"));
    // Not an ext4 image at all: refused as corrupt, nothing written.
    let junk = put_stopped(&e, 0xe3, true, false, None);
    let (s, b, _) = export(&e, &junk, None).await;
    assert_eq!((s, err(&json_of(&b))), (StatusCode::CONFLICT, "upper_corrupt"));
    assert_eq!(std::fs::read(upper_of(&e, &junk)).unwrap(), b"not an ext4 image");
}

/// An upper with no `/upper/workspace` exports a valid, empty archive; a sandbox in another state is `409
/// not_exportable`; unknown is `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_of_an_empty_workspace_and_of_other_states() {
    let e = env();
    let fx = fixture(false);
    let id = put_stopped(&e, 0xe4, false, false, Some(&fx.img));
    let (s, b, _) = export(&e, &id, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(untar(&b).is_empty());
    for st in ["failed", "starting", "stopping"] {
        e.mgr.db().set_state(&id, st).unwrap();
        let (s, b, _) = export(&e, &id, None).await;
        assert_eq!(
            (s, err(&json_of(&b))),
            (StatusCode::CONFLICT, "not_exportable"),
            "{st}"
        );
    }
    let (s, _, _) = export(&e, "sbx_00000000000000ff", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A running sandbox's export is the guest's sync stream recompressed (by name too); the sync cap holds for both
/// paths (`413 sync_too_large`), the entry cap for the reader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_of_a_running_sandbox_and_the_caps() {
    let e = env();
    let id = create_running(&e).await;
    let (s, v) = call(
        &e.app,
        "PATCH",
        &format!("/v1/sandboxes/{id}"),
        Some(json!({"name": "exp"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, b, h) = export(&e, "exp", Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(
        h["content-disposition"],
        format!("attachment; filename=\"{id}-export.tar.zst\"").as_str()
    );
    let m = untar(&b);
    assert_eq!(m["src/main.rs"].data, b"fn main() {}\n", "{:?}", m.keys());
    let (s, b, _) = export(&e, &id, Some(json!({"path": "src"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(untar(&b)["main.rs"].data, b"fn main() {}\n");
    let (s, b, _) = export(&e, &id, Some(json!({"path": "nope"}))).await;
    assert_eq!((s, err(&json_of(&b))), (StatusCode::BAD_REQUEST, "invalid_input"));
    assert_eq!(
        e.mgr.syncs.available_permits(),
        e.cfg.max_concurrent_syncs as usize
    );

    let e = env_with(|c| c.sync_max_bytes = 64);
    let id = create_running(&e).await;
    let (s, b, _) = export(&e, &id, None).await;
    assert_eq!(
        (s, err(&json_of(&b))),
        (StatusCode::PAYLOAD_TOO_LARGE, "sync_too_large")
    );
    let fx = fixture(true);
    let st = put_stopped(&e, 0xe5, true, false, Some(&fx.img));
    let (s, b, _) = export(&e, &st, None).await;
    assert_eq!(
        (s, err(&json_of(&b))),
        (StatusCode::PAYLOAD_TOO_LARGE, "sync_too_large")
    );
    // A sub-path under the cap still exports.
    let (s, b, _) = export(&e, &st, Some(json!({"path": "dir/nested/deep.txt"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(untar(&b)["deep.txt"].data, b"deep");
    // The entry cap, on the reader itself.
    let f = upperfs::open_image(&fx.img).unwrap();
    let fs = upperfs::load(f).unwrap();
    let start = upperfs::resolve(&fs, upperfs::WORKSPACE, &[]).unwrap();
    let lim = |n| upperfs::Limits {
        max_bytes: u64::MAX,
        max_entries: n,
        deadline: None,
    };
    let t = upperfs::walk(&fs, &start, lim(upperfs::MAX_ENTRIES), &mut |_, _| Ok(())).unwrap();
    assert_eq!((t.files, t.dirs, t.symlinks), (4, 4, 3), "{t:?}");
    assert_eq!(t.skipped, if fx.whiteout { 3 } else { 2 }, "{t:?}");
    assert!(matches!(
        upperfs::walk(&fs, &start, lim(5), &mut |_, _| Ok(())),
        Err(upperfs::WalkError::TooLarge(_))
    ));
    // `O_NOFOLLOW`: an upper that is a symlink is never opened.
    let l = fx._dir.path().join("link.img");
    std::os::unix::fs::symlink(&fx.img, &l).unwrap();
    assert!(upperfs::open_image(&l).is_err());
}

/// No host mount of a guest disk anywhere in the daemon (spec §3.1): no `mount`/`umount`/`losetup` command or
/// `mount(2)` call in its source (comments aside).
#[test]
fn the_daemon_never_mounts_or_loop_attaches_anything() {
    let q = '"';
    let m = ["mo", "unt"].concat();
    let needles = [
        format!("{q}{m}{q}"),
        format!("{q}u{m}{q}"),
        format!("/{m}{q}"),
        format!("{q}lo{}{q}", "setup"),
        format!("/lo{}{q}", "setup"),
        format!("libc::{m}("),
        format!("libc::u{m}("),
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for ent in std::fs::read_dir(&dir).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        checked += 1;
        for (n, line) in std::fs::read_to_string(&p).unwrap().lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for needle in &needles {
                assert!(
                    !code.contains(needle.as_str()),
                    "{}:{}: {line}",
                    p.display(),
                    n + 1
                );
            }
        }
    }
    assert!(checked > 10);
}

// ---- POST /v1/sandboxes/{id}/rebase ----

/// A second installed base to rebase onto.
fn install_dev(e: &Env) -> String {
    let p = e.cfg.bases_dir.join("dev.erofs");
    std::fs::write(&p, b"erofs dev build").unwrap();
    sha_of(&p)
}

async fn rebase(e: &Env, id: &str, body: Value) -> (StatusCode, Value) {
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/rebase"), Some(body)).await
}

/// Rebase refuses a running, an ephemeral or an unknown-base request (nothing changes), and bad bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_preconditions() {
    let e = env();
    install_dev(&e);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "smoke-docker", "persistent": true, "disk_gib": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let running = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &running, "running").await;
    let (s, v) = rebase(&e, &running, json!({"target_base": "dev"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "must_be_stopped"), "{v}");
    let eph = put_stopped(&e, 0xa1, false, false, None);
    let (s, v) = rebase(&e, &eph, json!({"target_base": "dev", "mode": "in_place"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "not_persistent"), "{v}");
    let p = put_stopped(&e, 0xa2, true, false, None);
    let (s, v) = rebase(&e, &p, json!({"target_base": "nope"})).await;
    assert_eq!((s, err(&v)), (StatusCode::NOT_FOUND, "base_not_found"), "{v}");
    for (body, code) in [
        (json!({"target_base": "dev", "mode": "sideways"}), "invalid_input"),
        (json!({"target_base": "../dev"}), "invalid_input"),
        (json!({"target_base": "dev", "extra": 1}), "bad_request"),
        (json!({"mode": "in_place"}), "bad_request"),
    ] {
        let (s, v) = rebase(&e, &p, body.clone()).await;
        assert_eq!((s, err(&v)), (StatusCode::BAD_REQUEST, code), "{body}: {v}");
    }
    let (s, _) = rebase(&e, "sbx_00000000000000ff", json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let r = e.mgr.get(&p).unwrap();
    assert_eq!((r.base_image(), r.state.as_str()), ("smoke-docker", "stopped"));
    assert_eq!(std::fs::read(upper_of(&e, &p)).unwrap(), b"not an ext4 image");
}

/// `in_place`: the row moves to the target (pinned into `.store`), its upper untouched; one that needs it is
/// repaired first, and one that cannot be is `409 upper_corrupt` with nothing changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_in_place_repoints_the_row() {
    let (_sd, stub) = fsck_stub();
    let e = env_with(|c| {
        c.e2fsck_bin = stub.clone();
        c.fsck_timeout_s = 2;
    });
    let dev = install_dev(&e);
    let smoke = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let id = put_stopped(&e, 0xa3, true, true, None);
    set_stub(&stub, "exit 4");
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev", "mode": "in_place"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "upper_corrupt"), "{v}");
    let r = e.mgr.get(&id).unwrap();
    assert_eq!((r.base_image(), r.needs_fsck), ("smoke-docker", true));
    assert_eq!(std::fs::read(upper_of(&e, &id)).unwrap(), b"not an ext4 image");
    set_stub(&stub, "exit 0");
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev", "mode": "in_place"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rebased"], true);
    assert_eq!(v["mode"], "in_place");
    assert_eq!(v["previous_base"], "smoke-docker");
    assert_eq!(v["previous_base_sha256"], smoke.as_str());
    assert_eq!(v["base"], "dev");
    assert_eq!(v["base_sha256"], dev.as_str());
    assert_eq!(
        (v["id"].as_str(), v["state"].as_str()),
        (Some(id.as_str()), Some("stopped"))
    );
    assert_eq!(v["needs_fsck"], false, "repaired first");
    let r = e.mgr.get(&id).unwrap();
    assert_eq!(
        (r.base_image(), r.base_sha256.as_deref()),
        ("dev", Some(dev.as_str()))
    );
    assert!(
        storage::store_base_path(&e.cfg, &dev).is_some(),
        "the target is pinned"
    );
    assert_eq!(e.mgr.rootfs_for(&r), storage::store_base_path(&e.cfg, &dev));
    assert_eq!(std::fs::read(upper_of(&e, &id)).unwrap(), b"not an ext4 image");
    let (_, l) = call(&e.app, "GET", "/v1/bases", None).await;
    let dev_entry = l["bases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["name"] == "dev")
        .cloned()
        .unwrap();
    assert_eq!(dev_entry["pinned_by"], json!([id]), "{l}");
}

/// The new upper of a `workspace_only` rebase, read back with the userspace reader.
fn read_tree(img: &Path, root: &str) -> BTreeMap<String, Ent> {
    let fs = upperfs::load(upperfs::open_image(img).unwrap()).unwrap();
    let start = upperfs::resolve(&fs, root, &[]).unwrap();
    let mut buf = vec![];
    let (enc, _) = upperfs::write_tar(
        &fs,
        &start,
        upperfs::Limits::new(u64::MAX, None),
        zstd::stream::write::Encoder::new(&mut buf, 1).unwrap(),
    )
    .unwrap();
    enc.finish().unwrap();
    untar(&buf)
}

/// `workspace_only`: a fresh journaled upper (`mkfs.ext4 -d`) holding only `/workspace` (symlinks kept as links,
/// whiteouts and special files left out, modes and mtimes kept), swapped in with no `.new` / `.bak` / staging left;
/// the row is on the target with `needs_fsck` cleared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_workspace_only_copies_only_the_workspace() {
    let e = env_with(|c| {
        if let Some(f) = which("e2fsck") {
            c.e2fsck_bin = f; // the new upper must pass a real e2fsck -p -f
        }
    });
    e.runner
        .real
        .lock()
        .unwrap()
        .push(("mkfs.ext4".into(), mkfs().to_string_lossy().into_owned()));
    let dev = install_dev(&e);
    let fx = fixture(true);
    let id = put_stopped(&e, 0xa4, true, false, Some(&fx.img));
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["mode"].as_str(), v["base"].as_str()),
        (Some("workspace_only"), Some("dev"))
    );
    let mkfs_calls: Vec<String> = e
        .runner
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("mkfs.ext4 "))
        .collect();
    assert_eq!(mkfs_calls.len(), 1, "{mkfs_calls:?}");
    assert!(
        mkfs_calls[0].starts_with("mkfs.ext4 -q -F -m 0 -O has_journal -J size=16 -L sbx-upper -d ")
            && mkfs_calls[0].ends_with("upper.ext4.new"),
        "{mkfs_calls:?}"
    );
    let upper = upper_of(&e, &id);
    let m = std::fs::metadata(&upper).unwrap();
    assert_eq!((m.len(), m.permissions().mode() & 0o777), (1 << 30, 0o600));
    let dir = e.cfg.vms_dir.join(&id);
    assert!(!dir.join("upper.ext4.new").exists() && !dir.join("upper.ext4.bak").exists());
    assert!(
        !dir.join(crate::bases::REBASE_MARKER).exists(),
        "the marker goes with the commit"
    );
    assert!(spool_leftovers(&e).is_empty(), "{:?}", spool_leftovers(&e));
    assert_workspace_tree(&read_tree(&upper, upperfs::WORKSPACE), fx.whiteout);
    // Nothing else of the old upper came along; the guest's layout is there, empty.
    let all = read_tree(&upper, "/");
    let top: BTreeSet<&str> = all
        .keys()
        .filter(|k| !k.contains('/'))
        .map(String::as_str)
        .collect();
    assert_eq!(
        top,
        BTreeSet::from(["containerd", "docker", "lost+found", "upper", "work"])
    );
    assert!(!all.contains_key("upper/etc/secret") && !all.contains_key("docker/layer"));
    let r = e.mgr.get(&id).unwrap();
    assert_eq!(
        (r.base_image(), r.base_sha256.as_deref()),
        ("dev", Some(dev.as_str()))
    );
    assert!(!r.needs_fsck);
    assert!(r.upper_alloc_bytes.is_some_and(|a| a > 0));
    // Rebasing again (from the new upper) works the same.
    let (s, v) = rebase(
        &e,
        &id,
        json!({"target_base": "smoke-docker", "mode": "workspace_only"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["previous_base"], "dev");
    assert_workspace_tree(&read_tree(&upper, upperfs::WORKSPACE), fx.whiteout);
}

/// A `workspace_only` rebase that fails (mkfs, after the swap before the commit, or an upper `e2fsck` cannot
/// repair) leaves the original upper byte-identical and the row as it was, with nothing left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_workspace_only_rolls_back() {
    let (_sd, stub) = fsck_stub();
    let e = env_with(|c| {
        c.e2fsck_bin = stub.clone();
        c.fsck_timeout_s = 2;
    });
    e.runner
        .real
        .lock()
        .unwrap()
        .push(("mkfs.ext4".into(), mkfs().to_string_lossy().into_owned()));
    install_dev(&e);
    let fx = fixture(true);
    let id = put_stopped(&e, 0xa5, true, false, Some(&fx.img));
    let upper = upper_of(&e, &id);
    let dir = e.cfg.vms_dir.join(&id);
    let before = sha_of(&upper);
    let check = |what: &str| {
        assert_eq!(
            sha_of(&upper),
            before,
            "{what}: the original upper is back, byte for byte"
        );
        assert!(!dir.join("upper.ext4.new").exists(), "{what}");
        assert!(!dir.join("upper.ext4.bak").exists(), "{what}");
        assert!(!dir.join(crate::bases::REBASE_MARKER).exists(), "{what}");
        assert!(
            spool_leftovers(&e).is_empty(),
            "{what}: {:?}",
            spool_leftovers(&e)
        );
        let r = e.mgr.get(&id).unwrap();
        assert_eq!(
            (r.base_image(), r.state.as_str()),
            ("smoke-docker", "stopped"),
            "{what}"
        );
    };
    // mkfs fails.
    *e.runner.fail_on.lock().unwrap() = Some("upper.ext4.new".into());
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    check("mkfs");
    *e.runner.fail_on.lock().unwrap() = None;
    // The new upper fails its e2fsck.
    set_stub(&stub, "exit 4");
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    check("new upper e2fsck");
    set_stub(&stub, "exit 0");
    // After the swap, before the row is committed.
    crate::bases::FAIL_AFTER_SWAP.lock().unwrap().push(id.clone());
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    crate::bases::FAIL_AFTER_SWAP.lock().unwrap().retain(|x| x != &id);
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    check("after the swap");
    // An upper that needs e2fsck and cannot be repaired: 409 upper_corrupt before anything is made.
    e.mgr.db().set_needs_fsck(&id, true).unwrap();
    set_stub(&stub, "echo 'UNEXPECTED INCONSISTENCY'; exit 4");
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "upper_corrupt"), "{v}");
    check("upper_corrupt");
    assert!(e.mgr.get(&id).unwrap().needs_fsck);
    // Repairable: the rebase goes through from the repaired clone and clears the flag.
    set_stub(&stub, "exit 1");
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["needs_fsck"], false);
    assert_workspace_tree(&read_tree(&upper, upperfs::WORKSPACE), fx.whiteout);
}

/// A stand-in `e2fsck` in a dir every uid can traverse (a root test run drops it to the fsck uid).
fn fsck_stub() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = d.path().join("e2fsck-stub");
    set_stub(&p, "exit 0");
    (d, p)
}

fn set_stub(p: &Path, body: &str) {
    let tmp = p.with_extension("new");
    write_script(&tmp, body);
    std::fs::rename(&tmp, p).unwrap();
}

// ---- Step 4 fixes: P2-4 (export / reaper), P2-5 (pending pins, depth, deadline), M1 (rebase marker) ----

/// The whole body of an export, and how many error frames cut it.
async fn drain(mut rx: crate::bases::ExportBody) -> (Vec<u8>, usize) {
    let (mut body, mut errs) = (vec![], 0);
    while let Some(c) = rx.recv().await {
        match c {
            Ok(b) => body.extend_from_slice(&b),
            Err(_) => errs += 1,
        }
    }
    (body, errs)
}

/// P2-4: on a pool that reflinks, a stopped export reads a private clone and lets go of the sandbox lock before its
/// client reads a byte. Where it reads the upper in place (under the lock), a client that never reads is cut at the
/// total deadline (`SBX_SYNC_TIMEOUT_S`), long before the per-frame send timeout, and the lock and slot are freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_export_frees_the_sandbox_and_has_a_total_deadline() {
    const NOISE: usize = 8 << 20; // ~32 frames: far more than the body channel holds
    let fx = custom_fixture(64 << 20, |ws| {
        std::fs::write(ws.join("noise.bin"), noise(NOISE)).unwrap()
    });

    let e = env();
    storage::force_pool_reflink(&e.cfg, true);
    let id = put_stopped(&e, 0xd1, true, false, Some(&fx.img));
    let before = sha_of(&upper_of(&e, &id));
    let rx = e.mgr.export(&id, None, None).await.unwrap();
    assert!(
        e.mgr.lock_for(&id).try_lock().is_ok(),
        "a reflink clone is read: the sandbox lock is free while the body waits"
    );
    assert!(
        spool_leftovers(&e).is_empty(),
        "the clone is unlinked once open: {:?}",
        spool_leftovers(&e)
    );
    let (body, errs) = drain(rx).await;
    assert_eq!(errs, 0);
    assert_eq!(untar(&body)["noise.bin"].data, noise(NOISE));
    assert_eq!(sha_of(&upper_of(&e, &id)), before);

    let e = env_with(|c| {
        c.sync_timeout_s = 2;
        c.client_send_timeout_s = 120;
    });
    storage::force_pool_reflink(&e.cfg, false);
    let id = put_stopped(&e, 0xd2, true, false, Some(&fx.img));
    let t0 = std::time::Instant::now();
    let rx = e.mgr.export(&id, None, None).await.unwrap();
    assert!(
        e.mgr.lock_for(&id).try_lock().is_err(),
        "no reflink: the upper is read in place, under the lock"
    );
    while e.mgr.lock_for(&id).try_lock().is_err() {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(30),
            "the deadline, not the 120 s send timeout, frees the lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mut waited = 0;
    while e.mgr.syncs.available_permits() != e.cfg.max_concurrent_syncs as usize {
        waited += 1;
        assert!(waited < 100, "the sync slot is freed with the lock");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (body, errs) = drain(rx).await;
    assert_eq!(
        errs, 1,
        "the body is cut with an error, never a valid-looking archive"
    );
    assert!(body.len() < NOISE, "{}", body.len());
}

/// P2-4: the watchdog's reap never waits for a sandbox someone holds (a stopped export streaming, a resume): it is
/// skipped for that tick, the others are reaped, and the next tick reaps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watchdog_reap_skips_a_busy_sandbox() {
    let e = env();
    let busy = put_stopped(&e, 0xd3, false, false, None);
    let idle = put_stopped(&e, 0xd4, false, false, None);
    for id in [&busy, &idle] {
        e.mgr
            .db()
            .set_updated_at(id, now() - e.cfg.stopped_ttl_s as i64 - 5)
            .unwrap();
    }
    let held = e.mgr.lock_for(&busy).lock_owned().await;
    tokio::time::timeout(std::time::Duration::from_secs(20), e.mgr.watchdog_tick())
        .await
        .expect("a tick never waits for a busy sandbox's lock");
    let state = |id: &str| e.mgr.db().get(id).unwrap().unwrap().state;
    assert_eq!(state(&busy), "stopped", "skipped while busy");
    assert_eq!(state(&idle), "destroyed");
    drop(held);
    e.mgr.watchdog_tick().await;
    assert_eq!(state(&busy), "destroyed", "reaped at the next tick");
}

/// An `in_place` rebase whose `e2fsck` the host killed is no verdict on the disk: `503`, the row still on its old base
/// and flagged, and the same rebase goes through once `e2fsck` works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_in_place_is_retryable_when_the_host_failed_its_e2fsck() {
    let (_sd, stub) = fsck_stub();
    let e = env_with(|c| c.e2fsck_bin = stub.clone());
    install_dev(&e);
    let id = put_stopped(&e, 0xa7, true, true, None);
    let uri = format!("/v1/sandboxes/{id}/rebase");
    let body = || Some(json!({"target_base": "dev", "mode": "in_place"}));
    set_stub(&stub, "kill -9 $$");
    let (s, v) = call(&e.app, "POST", &uri, body()).await;
    assert_eq!(
        (s, err(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, "capacity_exhausted"),
        "{v}"
    );
    let r = e.mgr.get(&id).unwrap();
    assert_eq!(
        (r.state.as_str(), r.base_image(), r.needs_fsck),
        ("stopped", "smoke-docker", true)
    );
    set_stub(&stub, "exit 1");
    let (s, v) = call(&e.app, "POST", &uri, body()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = e.mgr.get(&id).unwrap();
    assert_eq!((r.base_image(), r.needs_fsck), ("dev", false));
}

/// P2-5: `base_lock` is not held across a rebase's repair / copy: a GC runs (and finishes) while one is in flight,
/// and keeps the target's `.store` pin, which no row records yet, because it is a pending pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_during_an_in_flight_rebase_keeps_its_target() {
    let (_sd, stub) = fsck_stub();
    let e = env_with(|c| {
        c.e2fsck_bin = stub.clone();
        c.fsck_timeout_s = 60;
    });
    let dev = install_dev(&e);
    // needs_fsck: an `in_place` rebase repairs it first, with the (slow) stand-in e2fsck.
    let id = put_stopped(&e, 0xa6, true, true, None);
    set_stub(&stub, "sleep 4; exit 0");
    let app = e.app.clone();
    let uri = format!("/v1/sandboxes/{id}/rebase");
    let rb = tokio::spawn(async move {
        call(
            &app,
            "POST",
            &uri,
            Some(json!({"target_base": "dev", "mode": "in_place"})),
        )
        .await
    });
    let pinned = storage::store_dir(&e.cfg).join(format!("{dev}.erofs"));
    let t0 = std::time::Instant::now();
    while !pinned.is_file() || e.mgr.pending_base_pins.lock().unwrap().is_empty() {
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(20),
            "the rebase pins its target"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (s, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        !rb.is_finished(),
        "the GC ran while the rebase was in its e2fsck: base_lock is not held across it"
    );
    assert_eq!(v["removed"], json!([]), "{v}");
    assert!(pinned.is_file(), "a pending pin is kept");
    let (s, v) = rb.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["base_sha256"], dev.as_str());
    assert!(
        e.mgr.pending_base_pins.lock().unwrap().is_empty(),
        "released with the rebase"
    );
    // The row keeps it from now on.
    let (_, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(v["removed"], json!([]), "{v}");
    assert!(pinned.is_file());
    // A pending pin released without a commit (a failed rebase) leaves its entry to the GC again.
    let other = "e".repeat(64);
    std::fs::write(storage::store_dir(&e.cfg).join(format!("{other}.erofs")), b"x").unwrap();
    let held = e.mgr.hold_pending_pin(&other);
    let held2 = e.mgr.hold_pending_pin(&other);
    let (_, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(v["removed"], json!([]), "{v}");
    drop(held);
    let (_, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(v["removed"], json!([]), "still held once: {v}");
    drop(held2);
    let (_, v) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(v["removed"], json!([other]), "{v}");
}

/// P2-5: a tree nested deeper than `MAX_DEPTH` below where a traversal starts is refused (export: `413`, from a
/// shallower sub-path it exports; rebase `workspace_only`: `409` with nothing changed); a caller's path has at most
/// `MAX_DEPTH` components; a traversal past its deadline stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_too_deep_tree_is_refused_and_traversals_have_a_deadline() {
    // workspace/a/d/d/.../d/f: `f` is at depth 1 + (MAX_DEPTH - 1) + 1 below the workspace, MAX_DEPTH below `a`.
    let chain = upperfs::MAX_DEPTH - 1;
    let fx = custom_fixture(64 << 20, |ws| {
        let mut p = ws.join("a");
        for _ in 0..chain {
            p.push("d");
        }
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("f"), b"bottom").unwrap();
    });
    let fs = upperfs::load(upperfs::open_image(&fx.img).unwrap()).unwrap();
    let all = upperfs::Limits::new(u64::MAX, None);
    let ws = upperfs::resolve(&fs, upperfs::WORKSPACE, &[]).unwrap();
    assert!(
        matches!(
            upperfs::walk(&fs, &ws, all, &mut |_, _| Ok(())),
            Err(upperfs::WalkError::TooDeep(_))
        ),
        "an entry MAX_DEPTH + 1 deep"
    );
    let a = upperfs::resolve(&fs, upperfs::WORKSPACE, &[b"a".to_vec()]).unwrap();
    let t = upperfs::walk(&fs, &a, all, &mut |_, _| Ok(())).unwrap();
    assert_eq!(
        (t.dirs, t.files),
        (chain as u64, 1),
        "exactly MAX_DEPTH deep is fine"
    );
    // A deadline already past: nothing is visited.
    let past = upperfs::Limits::new(u64::MAX, Some(std::time::Instant::now()));
    assert!(matches!(
        upperfs::walk(&fs, &a, past, &mut |_, _| Ok(())),
        Err(upperfs::WalkError::TimedOut(_))
    ));
    drop(fs);
    // A caller's path: at most MAX_DEPTH components.
    let deep_path = vec!["d"; upperfs::MAX_DEPTH].join("/");
    assert_eq!(
        upperfs::rel_components(Some(&deep_path)).unwrap().len(),
        upperfs::MAX_DEPTH
    );
    assert!(upperfs::rel_components(Some(&format!("{deep_path}/d"))).is_err());

    let e = env();
    let id = put_stopped(&e, 0xd5, true, false, Some(&fx.img));
    let before = sha_of(&upper_of(&e, &id));
    let (s, b, _) = export(&e, &id, None).await;
    let v = json_of(&b);
    assert_eq!(
        (s, err(&v)),
        (StatusCode::PAYLOAD_TOO_LARGE, "sync_too_large"),
        "{v}"
    );
    let (s, b, _) = export(&e, &id, Some(json!({"path": "a"}))).await;
    assert_eq!(s, StatusCode::OK);
    let m = untar(&b);
    let f = format!("{}/f", vec!["d"; chain].join("/"));
    assert_eq!(m[&f].data, b"bottom");
    let (s, b, _) = export(&e, &id, Some(json!({"path": format!("{deep_path}/d")}))).await;
    assert_eq!((s, err(&json_of(&b))), (StatusCode::BAD_REQUEST, "invalid_input"));
    install_dev(&e);
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!((s, err(&v)), (StatusCode::CONFLICT, "conflict"), "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("in_place"),
        "{v}"
    );
    assert_eq!(sha_of(&upper_of(&e, &id)), before);
    assert_eq!(e.mgr.get(&id).unwrap().base_image(), "smoke-docker");
    let dir = e.cfg.vms_dir.join(&id);
    for left in ["upper.ext4.new", "upper.ext4.bak", crate::bases::REBASE_MARKER] {
        assert!(!dir.join(left).exists(), "{left}");
    }
    assert!(spool_leftovers(&e).is_empty(), "{:?}", spool_leftovers(&e));
    assert!(e.mgr.pending_base_pins.lock().unwrap().is_empty());
}

/// M1: a `workspace_only` rebase that dies between its swap and its commit leaves its marker; the startup reconcile
/// puts the old upper back byte for byte. Each other window is settled too: the upper moved aside but the new one not
/// yet in, the row committed but the marker not yet gone (the new upper kept), and a rebase onto the base it was on
/// (the old upper back, flagged for an e2fsck since the commit cannot be ruled out).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_settles_a_rebase_cut_around_its_commit() {
    use crate::bases::{RebaseMarker, REBASE_MARKER};
    let e = env_with(|c| {
        if let Some(f) = which("e2fsck") {
            c.e2fsck_bin = f;
        }
    });
    e.runner
        .real
        .lock()
        .unwrap()
        .push(("mkfs.ext4".into(), mkfs().to_string_lossy().into_owned()));
    let dev = install_dev(&e);
    let smoke = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let fx = fixture(true);
    let vd = |id: &str| e.cfg.vms_dir.join(id);
    let reconcile = || crate::reconcile::reconcile(&e.cfg, &e.mgr.db(), &*e.runner).unwrap();

    // The real thing: died right after the swap.
    let cut = put_stopped(&e, 0xb1, true, false, Some(&fx.img));
    let before = sha_of(&upper_of(&e, &cut));
    crate::bases::CRASH_AFTER_SWAP.lock().unwrap().push(cut.clone());
    let (s, v) = rebase(&e, &cut, json!({"target_base": "dev"})).await;
    crate::bases::CRASH_AFTER_SWAP
        .lock()
        .unwrap()
        .retain(|x| x != &cut);
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(
        vd(&cut).join(REBASE_MARKER).is_file(),
        "the marker is on disk before the swap"
    );
    assert!(vd(&cut).join("upper.ext4.bak").is_file());
    assert_ne!(sha_of(&upper_of(&e, &cut)), before, "the new upper is in");

    let marker = |prev: (&str, &str), target: (&str, &str)| RebaseMarker {
        previous_base: prev.0.into(),
        previous_base_sha256: Some(prev.1.into()),
        target_base: target.0.into(),
        target_base_sha256: target.1.into(),
    };
    let put_marker = |id: &str, m: &RebaseMarker| {
        std::fs::write(vd(id).join(REBASE_MARKER), serde_json::to_vec(m).unwrap()).unwrap()
    };
    // Cut between moving the upper aside and moving the new one in.
    let half = put_stopped(&e, 0xb2, true, false, None);
    std::fs::rename(upper_of(&e, &half), vd(&half).join("upper.ext4.bak")).unwrap();
    std::fs::write(vd(&half).join("upper.ext4.new"), b"new").unwrap();
    put_marker(&half, &marker(("smoke-docker", &smoke), ("dev", &dev)));
    // Committed, the marker not removed yet.
    let done = put_stopped(&e, 0xb3, true, false, None);
    std::fs::write(vd(&done).join("upper.ext4.bak"), b"old").unwrap();
    std::fs::write(upper_of(&e, &done), b"new").unwrap();
    assert!(e.mgr.db().rebase(&done, "dev", &dev, "", true, None).unwrap());
    put_marker(&done, &marker(("smoke-docker", &smoke), ("dev", &dev)));
    // Onto the base it was on: cannot tell, the old upper comes back and gets an e2fsck.
    let same = put_stopped(&e, 0xb4, true, false, None);
    std::fs::write(vd(&same).join("upper.ext4.bak"), b"old").unwrap();
    std::fs::write(upper_of(&e, &same), b"new").unwrap();
    put_marker(&same, &marker(("smoke-docker", &smoke), ("smoke-docker", &smoke)));
    // An unreadable marker counts as not committed.
    let junk = put_stopped(&e, 0xb5, true, false, None);
    std::fs::write(vd(&junk).join("upper.ext4.bak"), b"old").unwrap();
    std::fs::write(upper_of(&e, &junk), b"new").unwrap();
    std::fs::write(vd(&junk).join(REBASE_MARKER), b"{not json").unwrap();

    let rep = reconcile();
    assert_eq!(rep.preserved_persistent, 5, "{rep:?}");
    for id in [&cut, &half, &done, &same, &junk] {
        for left in ["upper.ext4.new", "upper.ext4.bak", REBASE_MARKER] {
            assert!(!vd(id).join(left).exists(), "{id}: {left}");
        }
    }
    assert_eq!(
        sha_of(&upper_of(&e, &cut)),
        before,
        "the old upper is back, byte for byte"
    );
    let r = e.mgr.get(&cut).unwrap();
    assert_eq!((r.base_image(), r.needs_fsck), ("smoke-docker", false));
    assert_eq!(std::fs::read(upper_of(&e, &half)).unwrap(), b"not an ext4 image");
    assert_eq!(
        std::fs::read(upper_of(&e, &done)).unwrap(),
        b"new",
        "committed: kept"
    );
    assert_eq!(e.mgr.get(&done).unwrap().base_image(), "dev");
    for id in [&same, &junk] {
        assert_eq!(std::fs::read(upper_of(&e, id)).unwrap(), b"old", "{id}");
        assert!(e.mgr.get(id).unwrap().needs_fsck, "{id}: flagged for an e2fsck");
    }
    // The restored sandbox rebases for real afterwards.
    let (s, v) = rebase(&e, &cut, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!vd(&cut).join(REBASE_MARKER).exists());
    assert_workspace_tree(&read_tree(&upper_of(&e, &cut), upperfs::WORKSPACE), fx.whiteout);
}

/// Step 4 round 2 M1: a `workspace_only` rebase removes a `.bak` an older rebase left behind before it writes its
/// marker, so a crash between the marker and the swap leaves the marker and no `.bak`: the startup reconcile keeps the
/// current upper byte for byte (never an older upper put back), drops the marker and leaves the row on its base. A
/// `.bak` the rebase cannot remove refuses it before the marker, with nothing changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_marker_without_a_swap_keeps_the_current_upper() {
    use crate::bases::REBASE_MARKER;
    let e = env_with(|c| {
        if let Some(f) = which("e2fsck") {
            c.e2fsck_bin = f;
        }
    });
    e.runner
        .real
        .lock()
        .unwrap()
        .push(("mkfs.ext4".into(), mkfs().to_string_lossy().into_owned()));
    install_dev(&e);
    let smoke = sha_of(&e.cfg.bases_dir.join("smoke-docker.erofs"));
    let fx = fixture(true);
    let id = put_stopped(&e, 0xb6, true, false, Some(&fx.img));
    let dir = e.cfg.vms_dir.join(&id);
    let upper = upper_of(&e, &id);
    let bak = dir.join("upper.ext4.bak");
    let before = sha_of(&upper);
    let unchanged = |what: &str| {
        assert_eq!(sha_of(&upper), before, "{what}: the current upper, byte for byte");
        assert!(!dir.join("upper.ext4.new").exists(), "{what}");
        let r = e.mgr.get(&id).unwrap();
        assert_eq!(
            (
                r.base_image(),
                r.base_sha256.as_deref(),
                r.state.as_str(),
                r.needs_fsck
            ),
            ("smoke-docker", Some(smoke.as_str()), "stopped", false),
            "{what}"
        );
    };

    // A `.bak` that cannot be removed (a directory): refused before the marker.
    std::fs::create_dir(&bak).unwrap();
    std::fs::write(bak.join("x"), b"x").unwrap();
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(!dir.join(REBASE_MARKER).exists(), "no marker");
    assert!(bak.join("x").is_file(), "left as it was");
    unchanged("an unremovable .bak");
    std::fs::remove_dir_all(&bak).unwrap();

    // An older rebase's `.bak`, then the daemon dies right after the marker, before the upper is moved aside.
    std::fs::write(&bak, b"an older upper").unwrap();
    crate::bases::CRASH_BEFORE_SWAP.lock().unwrap().push(id.clone());
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    crate::bases::CRASH_BEFORE_SWAP
        .lock()
        .unwrap()
        .retain(|x| x != &id);
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(dir.join(REBASE_MARKER).is_file(), "the marker is on disk");
    assert!(
        std::fs::symlink_metadata(&bak).is_err(),
        "the stale .bak went before the marker was written"
    );
    unchanged("marker, no swap");
    let rep = crate::reconcile::reconcile(&e.cfg, &e.mgr.db(), &*e.runner).unwrap();
    assert_eq!(rep.preserved_persistent, 1, "{rep:?}");
    for left in ["upper.ext4.new", "upper.ext4.bak", REBASE_MARKER] {
        assert!(!dir.join(left).exists(), "{left}");
    }
    unchanged("after the reconcile");

    // It rebases for real afterwards.
    let (s, v) = rebase(&e, &id, json!({"target_base": "dev"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(e.mgr.get(&id).unwrap().base_image(), "dev");
    assert_workspace_tree(&read_tree(&upper, upperfs::WORKSPACE), fx.whiteout);
}
