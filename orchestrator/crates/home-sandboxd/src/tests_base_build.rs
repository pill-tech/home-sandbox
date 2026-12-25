//! `POST /v1/bases/build` against the mock backend: the "VM" is the real guest agent behind an emulated vsock socket,
//! and its `build-oci` a script that leaves what a test wants in `/workspace/out`. What the daemon makes of an answer it
//! cannot trust, that no builder and no file is left behind, and what `GET /v1/bases` and the GC do with a built base.
//! (The builder itself is tested in `sbx-guest-agent`; both together, on KVM, by the live gate.)

use crate::base_build::{meta_path, sweep_temps};
use crate::config::{Config, MIB};
use crate::storage;
use crate::tests::*;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// `n` bytes with an EROFS superblock's magic, different for every `seed`.
fn erofs(n: usize, seed: u64) -> Vec<u8> {
    let mut b = noise(n, seed);
    b[1024..1028].copy_from_slice(&[0xe2, 0xe1, 0xf5, 0xe0]);
    b
}

fn sha(b: &[u8]) -> String {
    storage::sha256_reader(b).unwrap()
}

fn meta(image: &[u8]) -> Value {
    json!({"schema_version": 1, "source_ref": "whatever the guest says", "source_digest": DIGEST,
        "platform": "linux/amd64", "erofs_sha256": sha(image), "erofs_bytes": image.len(), "unpacked_bytes": 9000,
        "entries": 3, "layer_count": 2, "compression": "zstd", "working_dir": "/app", "user": "nonroot",
        "homes": ["/home/nonroot", "/var/app_home"],
        "cred_paths": ["/usr/local/cargo/credentials.toml", "/usr/local/cargo/credentials"],
        "cred_table_version": sbx_proto::cred_env::CRED_TABLE_VERSION})
}

/// A daemon with the bases `smoke-docker` and `base`, whose builder's `build-oci` is `script` (`$OUT`: the empty
/// output directory, `$MADE`: [`made`]).
fn env_build(script: &str, tweak: impl FnOnce(&mut Config)) -> Env {
    let e = env_with(|c| {
        let p = c.pool_root.clone();
        c.guest_agent_path = p.join("agent");
        std::fs::create_dir_all(p.join("made")).unwrap();
        write_script(
            &c.guest_agent_path,
            &format!(
                "OUT={0}/workspace/out MADE={0}/made\nrm -rf $OUT; mkdir -p $OUT\necho \"$@\" >{0}/args\ncat >{0}/stdin\n{script}",
                p.display()
            ),
        );
        tweak(c);
    });
    std::fs::write(e.cfg.bases_dir.join("base.erofs"), b"the builder base").unwrap();
    e
}

fn made(e: &Env) -> PathBuf {
    e.cfg.pool_root.join("made")
}

const GIVE: &str = "cp -a $MADE/. $OUT/";

fn give(e: &Env, image: &[u8], meta: &Value) {
    std::fs::write(made(e).join("base.erofs"), image).unwrap();
    std::fs::write(made(e).join("meta.json"), meta.to_string()).unwrap();
}

async fn build(e: &Env, body: Value) -> (StatusCode, Value) {
    call(&e.app, "POST", "/v1/bases/build", Some(body)).await
}

fn req(name: &str) -> Value {
    json!({"name": name, "from_image": "python:3.13-slim"})
}

fn is(r: &(StatusCode, Value), status: u16, code: &str) {
    assert_eq!(
        (r.0.as_u16(), r.1["error"]["code"].as_str()),
        (status, Some(code)),
        "{}",
        r.1
    );
}

fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// No builder VM is left, and nothing of a build in the store or beside the bases.
fn nothing_left(e: &Env) {
    assert_eq!(e.backend.live(), 0, "a builder VM is left");
    assert!(e.mgr.db().not_destroyed().unwrap().is_empty());
    assert_eq!(e.mgr.base_builds.available_permits(), 1, "a build slot is held");
    let store = names(&storage::store_dir(&e.cfg));
    assert!(store.is_empty(), "{store:?}");
    let mut bases = names(&e.cfg.bases_dir);
    bases.retain(|n| n != storage::STORE_DIR);
    assert_eq!(bases, ["base.erofs", "kernel", "smoke-docker.erofs"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_is_built_installed_listed_and_collected() {
    let e = env_build(GIVE, |_| {});
    let image = erofs(300_000, 1);
    give(&e, &image, &meta(&image));
    let r = build(&e, req("python-3.13")).await;
    assert_eq!(r.0, StatusCode::CREATED, "{}", r.1);
    let v = r.1;
    let s = sha(&image);
    assert_eq!(
        (v["name"].as_str(), v["sha256"].as_str()),
        (Some("python-3.13"), Some(&s[..]))
    );
    assert_eq!(
        (v["bytes"].as_u64(), v["unpacked_bytes"].as_u64()),
        (Some(300_000), Some(9000))
    );
    assert_eq!(v["replaced"], false);
    let src = &v["source"];
    // The reference is the request's, not what the guest says it was.
    assert_eq!(src["oci_ref"], "python:3.13-slim");
    assert_eq!(
        (src["oci_digest"].as_str(), src["layer_count"].as_u64()),
        (Some(DIGEST), Some(2))
    );
    assert_eq!(
        (src["working_dir"].as_str(), src["user"].as_str()),
        (Some("/app"), Some("nonroot"))
    );
    assert!(src["built_at"].as_str().unwrap().ends_with('Z'));

    // The builder: an ordinary closed VM on `base`, gone again.
    let spec = e.backend.launched.lock().unwrap()[0].clone();
    assert!(spec.rootfs.ends_with("base.erofs"), "{:?}", spec.rootfs);
    assert_eq!((spec.vcpu, spec.mem_mib), (2, 2048));
    assert_eq!(e.backend.live(), 0);
    let args = std::fs::read_to_string(e.cfg.pool_root.join("args")).unwrap();
    assert_eq!(
        args.trim(),
        "build-oci --image python:3.13-slim --out-dir /workspace/out --work-dir /workspace/work --platform linux/amd64 \
         --max-unpacked-bytes 8589934592 --max-erofs-bytes 4294967296 --max-entries 500000 --max-layers 128"
    );
    assert_eq!(std::fs::read(e.cfg.pool_root.join("stdin")).unwrap(), b"");

    // On disk: a safe alias into the store, and what it was built from.
    let alias = e.cfg.bases_dir.join("python-3.13.erofs");
    assert_eq!(
        std::fs::read_link(&alias).unwrap(),
        PathBuf::from(format!(".store/{s}.erofs"))
    );
    assert_eq!(std::fs::read(&alias).unwrap(), image);
    assert_eq!(
        names(&storage::store_dir(&e.cfg)),
        [format!("{s}.erofs"), format!("{s}.meta.json")]
    );
    let (_, l) = call(&e.app, "GET", "/v1/bases", None).await;
    let by_name = |n: &str| {
        l["bases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(by_name("python-3.13")["source"], *src);
    assert!(by_name("base").get("source").is_none());
    assert_eq!(l["pinned_store"][0]["source"], *src);

    // A sandbox boots from it.
    let (st, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "python-3.13", "disk_gib": 4})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &id, "running").await;

    // The GC keeps both while the alias is there, and removes both after.
    let (_, g) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!((g["removed"].clone(), g["kept"].as_u64()), (json!([]), Some(1)));
    assert!(meta_path(&e.cfg, &s).is_file());
    call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    std::fs::remove_file(&alias).unwrap();
    let (_, g) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(g["removed"], json!([s]));
    nothing_left(&e);
}

/// The contract: request, answer, listing and an error as `api/openapi.yaml` has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_match_the_openapi_schemas() {
    use crate::tests_openapi::{check_request, check_response, doc};
    let d = doc();
    let e = env_build(GIVE, |_| {});
    let image = erofs(4096, 1);
    give(&e, &image, &meta(&image));
    let full = json!({"name": "py", "from_image": "gcr.io/x/y:t", "replace": true, "builder_base": "base",
        "platform": "linux/amd64", "vcpu": 1, "mem_mib": 512, "disk_gib": 4, "timeout_s": 60,
        "registry_auth": {"token": "abc"}});
    for r in [req("py"), full] {
        check_request(&d, "POST", "/v1/bases/build", &r);
        let (s, v) = build(&e, r).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        check_response(&d, "POST", "/v1/bases/build", s, &v, &[]);
    }
    let (s, v) = build(&e, req("py")).await;
    check_response(&d, "POST", "/v1/bases/build", s, &v, &[]);
    let (s, v) = call(&e.app, "GET", "/v1/bases", None).await;
    assert!(v["bases"][1]["source"].is_object(), "{v}");
    check_response(&d, "GET", "/v1/bases", s, &v, &[]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_moves_the_alias_and_leaves_the_old_image() {
    let e = env_build(GIVE, |_| {});
    let (one, two) = (erofs(4096, 1), erofs(4096, 2));
    give(&e, &one, &meta(&one));
    assert_eq!(build(&e, req("py")).await.0, StatusCode::CREATED);
    // A persistent sandbox pinned to the first image.
    let (st, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "py", "disk_gib": 4, "persistent": true})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &id, "running").await;

    let launched = e.backend.launched.lock().unwrap().len();
    is(&build(&e, req("py")).await, 409, "base_exists");
    assert_eq!(
        e.backend.launched.lock().unwrap().len(),
        launched,
        "refused before any VM"
    );
    give(&e, &two, &meta(&two));
    let mut r = req("py");
    r["replace"] = json!(true);
    let (st, v) = build(&e, r.clone()).await;
    assert_eq!((st, &v["replaced"]), (StatusCode::CREATED, &json!(true)), "{v}");
    let row = e.mgr.get(&id).unwrap();
    assert_eq!(row.base_sha256.as_deref(), Some(&sha(&one)[..]));
    assert!(e
        .mgr
        .rootfs_for(&row)
        .unwrap()
        .ends_with(format!("{}.erofs", sha(&one))));
    let (_, g) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    assert_eq!(g["removed"], json!([]), "both are in use");
    // The same image again: the store's file is the one that was there.
    use std::os::unix::fs::MetadataExt;
    let ino = |b: &[u8]| {
        std::fs::metadata(storage::store_base_path(&e.cfg, &sha(b)).unwrap())
            .unwrap()
            .ino()
    };
    let before = ino(&two);
    assert_eq!(build(&e, r.clone()).await.0, StatusCode::CREATED);
    assert_eq!(ino(&two), before);
    // A base installed as a plain file gives way too.
    r["name"] = json!("smoke-docker");
    assert_eq!(build(&e, r).await.0, StatusCode::CREATED);
    assert!(e.cfg.bases_dir.join("smoke-docker.erofs").is_symlink());
    let left = names(&storage::store_dir(&e.cfg));
    assert!(left.iter().all(|n| !n.starts_with('.')), "{left:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_requests_start_no_builder() {
    let e = env_build(GIVE, |_| {});
    let with = |k: &str, v: Value| {
        let mut r = req("x");
        r[k] = v;
        r
    };
    for bad in [
        with("name", json!("../x")),
        with("name", json!("Upper")),
        with("from_image", json!("")),
        with("from_image", json!("a b")),
        with("from_image", json!("http://evil/x")),
        with("from_image", json!("--config=/etc/shadow")),
        with("from_image", json!(format!("a{}", "b".repeat(600)))),
        with("platform", json!("linux/arm64")),
        with("vcpu", json!(99)),
        with("mem_mib", json!(1)),
        with("disk_gib", json!(1000)),
        with("builder_base", json!("../x")),
        with("registry_auth", json!({"username": "u"})),
    ] {
        is(&build(&e, bad.clone()).await, 400, "invalid_input");
    }
    is(&build(&e, json!({"name": "x"})).await, 400, "bad_request");
    is(&build(&e, with("surprise", json!(1))).await, 400, "bad_request");
    let secret = "hunter2-very-secret";
    for a in [
        json!(secret),
        json!({"username": "u", "password": secret, "x": 1}),
    ] {
        let r = build(&e, with("registry_auth", a)).await;
        is(&r, 400, "invalid_input");
        assert!(!r.1.to_string().contains(secret), "{}", r.1);
    }
    is(&build(&e, req("base")).await, 409, "base_exists");
    is(
        &build(&e, with("builder_base", json!("nope"))).await,
        404,
        "base_not_found",
    );
    std::fs::write(&e.cfg.pause_file, b"").unwrap();
    is(&build(&e, req("x")).await, 503, "provider_paused");
    std::fs::remove_file(&e.cfg.pause_file).unwrap();
    e.probe.disk.store(500, Ordering::SeqCst); // 5 % free, under the 10 % floor
    is(&build(&e, req("x")).await, 507, "insufficient_storage");
    assert!(e.backend.launched.lock().unwrap().is_empty());
    nothing_left(&e);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_builder_base_is_found_or_named() {
    let e = env_build(GIVE, |_| {});
    let image = erofs(4096, 1);
    give(&e, &image, &meta(&image));
    let used = |e: &Env| {
        let l = e.backend.launched.lock().unwrap();
        l.last()
            .unwrap()
            .rootfs
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    };
    let mut r = req("a");
    r["builder_base"] = json!("smoke-docker");
    assert_eq!(build(&e, r).await.0, StatusCode::CREATED);
    assert_eq!(used(&e), "smoke-docker.erofs");
    // Neither named nor one of the usual ones, and several to choose from.
    std::fs::remove_file(e.cfg.bases_dir.join("base.erofs")).unwrap();
    is(&build(&e, req("b")).await, 404, "base_not_found");
    std::fs::remove_file(e.cfg.bases_dir.join("a.erofs")).unwrap();
    assert_eq!(
        build(&e, req("b")).await.0,
        StatusCode::CREATED,
        "the only one there"
    );
    assert_eq!(used(&e), "smoke-docker.erofs");

    let e = env_build(GIVE, |c| c.base_builder_image = Some("smoke-docker".into()));
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("a")).await.0, StatusCode::CREATED);
    assert_eq!(used(&e), "smoke-docker.erofs");
}

/// What a compromised builder may answer: refused, with nothing kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_answer_installs_nothing() {
    let image = erofs(4096, 7);
    let good = meta(&image);
    let but = |k: &str, v: Value| {
        let mut m = good.clone();
        m[k] = v;
        m
    };
    let mut no_magic = image.clone();
    no_magic[1024] = 0;
    let small = erofs(1500, 1);
    let cases: Vec<(&str, &[u8], Value, &str)> = vec![
        ("not an EROFS image", &no_magic, meta(&no_magic), GIVE),
        ("too small", &small, meta(&small), GIVE),
        (
            "another SHA-256",
            &image,
            but("erofs_sha256", json!("0".repeat(64))),
            GIVE,
        ),
        (
            "a bad digest",
            &image,
            but("source_digest", json!("sha256:../../x")),
            GIVE,
        ),
        (
            "another platform",
            &image,
            but("platform", json!("linux/arm64")),
            GIVE,
        ),
        (
            "control characters",
            &image,
            but("user", json!("a\u{1b}[31m")),
            GIVE,
        ),
        ("a relative home", &image, but("homes", json!(["/x", "x"])), GIVE),
        (
            "a home of two lines",
            &image,
            but("homes", json!(["/x\n/y"])),
            GIVE,
        ),
        ("no home at all", &image, but("homes", json!([])), GIVE),
        (
            "a sign-in that is the system",
            &image,
            but("cred_paths", json!(["/x/y", "/usr"])),
            GIVE,
        ),
        (
            "a sign-in with dots",
            &image,
            but("cred_paths", json!(["/x/../usr/bin/sh"])),
            GIVE,
        ),
        (
            "too many sign-ins",
            &image,
            but("cred_paths", (0..300).map(|i| json!(format!("/x/{i}"))).collect()),
            GIVE,
        ),
        (
            "a missing field",
            &image,
            json!({"platform": "linux/amd64"}),
            GIVE,
        ),
        ("not an object", &image, json!("x"), GIVE),
        ("no meta", &image, good.clone(), "cp $MADE/base.erofs $OUT/"),
        ("no image", &image, good.clone(), "cp $MADE/meta.json $OUT/"),
        ("nothing", &image, good.clone(), ""),
        ("no directory", &image, good.clone(), "rm -rf $OUT"),
        (
            "one file more",
            &image,
            good.clone(),
            "cp $MADE/* $OUT/; echo x >$OUT/extra",
        ),
        (
            "a directory more",
            &image,
            good.clone(),
            "cp $MADE/* $OUT/; mkdir $OUT/d",
        ),
        (
            "a long name",
            &image,
            good.clone(),
            "cp $MADE/* $OUT/; echo x >$OUT/$(printf 'n%.0s' $(seq 200))",
        ),
        (
            "a symlinked image",
            &image,
            good.clone(),
            "cp $MADE/meta.json $OUT/; ln -s /etc/passwd $OUT/base.erofs",
        ),
        (
            "a symlinked meta",
            &image,
            good.clone(),
            "cp $MADE/base.erofs $OUT/; ln -s $MADE/meta.json $OUT/meta.json",
        ),
        (
            "a FIFO",
            &image,
            good.clone(),
            "cp $MADE/base.erofs $OUT/; mkfifo $OUT/meta.json",
        ),
        (
            "a huge meta",
            &image,
            but("pad", json!("x".repeat(300_000))),
            GIVE,
        ),
    ];
    for (what, image, meta, script) in cases {
        let e = env_build(script, |_| {});
        give(&e, image, &meta);
        let r = build(&e, req("evil")).await;
        assert_eq!(
            (r.0.as_u16(), r.1["error"]["code"].as_str()),
            (422, Some("base_build_failed")),
            "{what}: {}",
            r.1
        );
        nothing_left(&e);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_over_the_cap_is_413() {
    let e = env_build(GIVE, |c| c.base_build_max_bytes = MIB);
    let image = erofs(MIB as usize + 1, 1);
    give(&e, &image, &meta(&image));
    is(&build(&e, req("big")).await, 413, "base_too_large");
    nothing_left(&e);
    // The builder's own verdict (its exit code 3).
    let e = env_build(
        "echo 'sbx-guest-agent: build-oci: layer_too_large: the image unpacks to more than 5 bytes' >&2; exit 3",
        |_| {},
    );
    let r = build(&e, req("bomb")).await;
    is(&r, 413, "base_too_large");
    assert_eq!(
        r.1["error"]["message"],
        "python:3.13-slim: layer_too_large: the image unpacks to more than 5 bytes"
    );
    nothing_left(&e);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builder_failures_say_why_and_never_repeat_a_secret() {
    let e = env_build(
        "head -c 20000 /dev/zero | tr '\\0' x >&2; echo >&2\n\
         echo \"sbx-guest-agent: build-oci: registry_denied: got $(cat ${OUT%/workspace/out}/stdin)\" >&2; exit 1",
        |_| {},
    );
    let mut r = req("x");
    r["registry_auth"] = json!({"username": "me", "password": "hunter2-very-secret"});
    let got = build(&e, r).await;
    is(&got, 422, "base_build_failed");
    let m = got.1["error"]["message"].as_str().unwrap();
    assert!(m.contains("registry_denied") && m.contains("***"), "{m}");
    assert!(!m.contains("hunter2") && m.len() < 5000, "{m}");
    // It did reach the builder, on stdin and nowhere else.
    let at = |f: &str| std::fs::read_to_string(e.cfg.pool_root.join(f)).unwrap();
    assert_eq!(
        at("stdin"),
        r#"{"password":"hunter2-very-secret","username":"me"}"#
    );
    assert!(!at("args").contains("hunter2"));
    nothing_left(&e);

    let e = env_build("exit 2", |_| {});
    let r = build(&e, req("x")).await;
    is(&r, 422, "base_build_failed");
    assert!(r.1["error"]["message"]
        .as_str()
        .unwrap()
        .contains("newer builder base"));

    let e = env_build(GIVE, |_| {});
    *e.backend.fail_launch.lock().unwrap() = true;
    let r = build(&e, req("x")).await;
    is(&r, 422, "base_build_failed");
    assert!(r.1["error"]["message"]
        .as_str()
        .unwrap()
        .contains("did not start"));
    assert_eq!(e.backend.live(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_ends_at_its_timeout() {
    let e = env_build("sleep 60", |c| c.base_build_timeout_s = 1);
    // (Below the 30 s a real config must have: the ceiling wins.)
    let t = std::time::Instant::now();
    is(&build(&e, req("slow")).await, 504, "base_build_timeout");
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    nothing_left(&e);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_build_at_a_time_and_a_client_that_leaves_leaves_nothing() {
    let e = env_build(
        "while [ ! -e $MADE/go ]; do sleep 0.05; done; rm $MADE/go; cp $MADE/* $OUT/",
        |_| {},
    );
    let image = erofs(4096, 3);
    give(&e, &image, &meta(&image));
    let app = e.app.clone();
    let first = tokio::spawn(async move { call(&app, "POST", "/v1/bases/build", Some(req("one"))).await });
    for _ in 0..200 {
        if e.backend.live() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    is(&build(&e, req("two")).await, 503, "capacity_exhausted");
    // The client hangs up: the build goes on and cleans up after itself.
    first.abort();
    let _ = first.await;
    std::fs::write(made(&e).join("go"), b"").unwrap();
    for _ in 0..400 {
        if e.mgr.base_builds.available_permits() == 1 && storage::base_path(&e.cfg, "one").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(storage::base_path(&e.cfg, "one").is_some());
    assert_eq!(e.backend.live(), 0);
}

/// Another build (or an operator) took the name while this one ran: decided again under the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_taken_meanwhile_is_kept() {
    let e = env_build(
        "cp $MADE/* $OUT/; echo theirs >${OUT%/workspace/out}/bases/raced.erofs",
        |_| {},
    );
    let image = erofs(4096, 3);
    give(&e, &image, &meta(&image));
    is(&build(&e, req("raced")).await, 409, "base_exists");
    let p = e.cfg.bases_dir.join("raced.erofs");
    assert_eq!(std::fs::read(&p).unwrap(), b"theirs\n");
    std::fs::remove_file(p).unwrap();
    nothing_left(&e);
}

#[test]
fn startup_sweeps_only_what_a_cut_build_left() {
    let e = env();
    let store = storage::ensure_store_dir(&e.cfg).unwrap();
    let keep = ["a".repeat(64) + ".erofs", ".tmp-0123-abc".into()];
    for n in keep
        .iter()
        .map(String::as_str)
        .chain([".tmp-build-1.erofs", ".tmp-build-2.json"])
    {
        std::fs::write(store.join(n), b"x").unwrap();
    }
    std::os::unix::fs::symlink(".store/x", e.cfg.bases_dir.join(".py.erofs.tmp-12")).unwrap();
    std::fs::write(e.cfg.bases_dir.join(".other.erofs.tmp-12"), b"an operator's").unwrap();
    assert_eq!(sweep_temps(&e.cfg), 3);
    assert_eq!(names(&store), [&keep[1][..], &keep[0][..]]);
    assert_eq!(
        names(&e.cfg.bases_dir),
        [".other.erofs.tmp-12", ".store", "kernel", "smoke-docker.erofs"]
    );
}

async fn post(e: &Env, path: &str, body: Value) -> (StatusCode, Value) {
    call(&e.app, "POST", path, Some(body)).await
}

async fn running_on(e: &Env, image: &str) -> String {
    let (s, v) = post(e, "/v1/sandboxes", json!({"image": image, "disk_gib": 4})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(e, &id, "running").await;
    id
}

/// `--replace` strands no sandbox: a stopped ephemeral one resumes on the image it booted, whether that base came from
/// the store or was a plain file, and the GC keeps that image for as long as the sandbox is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_ephemeral_sandbox_resumes_after_replace() {
    let e = env_build(GIVE, |_| {});
    let (one, two) = (erofs(4096, 1), erofs(4096, 2));
    give(&e, &one, &meta(&one));
    assert_eq!(build(&e, req("py")).await.0, StatusCode::CREATED);
    let plain = sha(&std::fs::read(e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap());
    let mut stopped = vec![];
    for (base, image) in [("py", sha(&one)), ("smoke-docker", plain)] {
        let id = running_on(&e, base).await;
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
        assert!(s.is_success(), "{v}");
        wait_state(&e, &id, "stopped").await;
        stopped.push((base, id, image));
    }
    give(&e, &two, &meta(&two));
    for (base, id, image) in &stopped {
        let mut r = req(base);
        r["replace"] = json!(true);
        let (s, v) = build(&e, r).await;
        assert_eq!((s, &v["replaced"]), (StatusCode::CREATED, &json!(true)), "{v}");
        let (_, g) = call(&e.app, "DELETE", "/v1/bases/gc", None).await;
        let removed = g["removed"].as_array().unwrap();
        assert!(!removed.contains(&json!(image)), "{base}: its image is in use");
        let row = e.mgr.get(id).unwrap();
        assert!(!row.persistent);
        assert_eq!(row.base_sha256.as_ref(), Some(image));
        let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{base}: {v}");
        wait_state(&e, id, "running").await;
        let booted = e.backend.launched.lock().unwrap().last().unwrap().rootfs.clone();
        assert!(booted.ends_with(format!(".store/{image}.erofs")), "{booted:?}");
        // A new one gets the new image.
        let new = running_on(&e, base).await;
        assert_eq!(e.mgr.get(&new).unwrap().base_sha256, Some(sha(&two)));
        for id in [id, &new] {
            call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
        }
    }
    call(&e.app, "DELETE", "/v1/bases/gc", None).await;
    let two = sha(&two);
    assert_eq!(
        names(&storage::store_dir(&e.cfg)),
        [format!("{two}.erofs"), format!("{two}.meta.json")],
        "the old images go with the sandboxes on them"
    );
}

/// P1 of the Rung 7 review: the homes an image gives its commands, taken from the daemon's record of the base, are
/// scrubbed in an `isolated` create from a warm base; a base whose homes are not known is refused, never half scrubbed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_create_scrubs_the_homes_of_an_oci_base() {
    let guest = tempfile::tempdir().unwrap();
    let g = guest.path().to_path_buf();
    let e = env_build(GIVE, move |c| c.isolate_root = g);
    let image = erofs(4096, 1);
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("app")).await.0, StatusCode::CREATED);
    let id = running_on(&e, "app").await;
    let (s, v) = save(&e, "signed-in", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let homes = ["root", "home/nonroot", "var/app_home"];
    let files = [
        ".ssh/id_rsa",
        ".netrc",
        ".codex/auth.json",
        ".claude.json",
        ".config/gh/hosts.yml",
    ];
    let plant = || {
        std::fs::create_dir_all(guest.path().join("etc")).unwrap();
        for f in homes.iter().flat_map(|h| files.map(|f| format!("{h}/{f}"))) {
            let p = guest.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"secret").unwrap();
        }
        std::fs::write(guest.path().join("var/app_home/work.txt"), b"work").unwrap();
        // The official `rust` images: `CARGO_HOME` is where `cargo` itself is.
        std::fs::create_dir_all(guest.path().join("usr/local/cargo/bin")).unwrap();
        std::fs::write(guest.path().join("usr/local/cargo/bin/cargo"), b"cargo").unwrap();
        std::fs::write(guest.path().join("usr/local/cargo/credentials.toml"), b"secret").unwrap();
        // What a sandbox writes about its homes is not asked.
        let own = guest.path().join("etc/home-sandbox/oci-runtime.json");
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(own, br#"{"home": "/elsewhere"}"#).unwrap();
        let lower = guest.path().join("mnt/lower/etc/home-sandbox");
        std::fs::create_dir_all(&lower).unwrap();
        std::fs::write(lower.join("oci-runtime.json"), b"{}").unwrap();
    };
    let left = || {
        let all = homes.iter().flat_map(|h| files.map(|f| format!("{h}/{f}")));
        all.chain(["usr/local/cargo/credentials.toml".to_string()])
            .filter(|f| guest.path().join(f).exists())
            .collect::<Vec<_>>()
    };
    let isolated = || json!({"image": "signed-in", "isolated": true});
    plant();
    let (s, v) = post(&e, "/v1/sandboxes", isolated()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    wait_state(&e, v["id"].as_str().unwrap(), "running").await;
    assert_eq!(left(), Vec::<String>::new());
    assert!(guest.path().join("var/app_home/work.txt").exists());
    assert!(guest.path().join("usr/local/cargo/bin/cargo").exists());

    // The record says nothing of the homes or the moved sign-ins (an older builder), describes another image or cannot be read: 409, nothing
    // boots. A create that is not isolated does not ask.
    let record = meta_path(&e.cfg, &sha(&image));
    let good: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(good["homes"], json!(["/home/nonroot", "/var/app_home"]));
    let but = |k: &str, v: Value| {
        let mut m = good.clone();
        m[k] = v;
        m.to_string()
    };
    let launched = || e.backend.launched.lock().unwrap().len();
    let before = launched();
    plant();
    assert_eq!(
        good["cred_table_version"],
        json!(sbx_proto::cred_env::CRED_TABLE_VERSION)
    );
    for bad in [
        but("cred_table_version", json!(0)),
        but("homes", Value::Null),
        but("homes", json!([])),
        but("homes", json!(["x"])),
        but("cred_paths", Value::Null),
        but("cred_paths", json!(["/usr"])),
        but("cred_paths", json!(["/a/../b"])),
        but("erofs_sha256", json!("0".repeat(64))),
        "{".into(),
    ] {
        std::fs::write(&record, &bad).unwrap();
        let (s, v) = post(&e, "/v1/sandboxes", isolated()).await;
        assert_eq!(s, StatusCode::CONFLICT, "{bad}: {v}");
    }
    assert_eq!(launched(), before);
    let (s, v) = post(&e, "/v1/sandboxes", json!({"image": "signed-in"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    wait_state(&e, v["id"].as_str().unwrap(), "running").await;
    assert_eq!(left().len(), homes.len() * files.len() + 1);
    // No record at all, as for a base file copied from another host: the base itself says what it is, and the pass fails.
    std::fs::remove_file(&record).unwrap();
    let (s, v) = post(&e, "/v1/sandboxes", isolated()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap();
    wait_state(&e, id, "failed").await;
    let why = e.mgr.db().get(id).unwrap().unwrap().error.unwrap_or_default();
    assert!(why.contains("not on record"), "{why}");
}

/// P2-B of the second Rung 7 review: a rebase keeps files of the base left behind, so what that base had scrubbed goes
/// with the sandbox, its warm bases and whatever is made from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_carries_what_the_base_left_behind_had_scrubbed() {
    let guest = tempfile::tempdir().unwrap();
    let g = guest.path().to_path_buf();
    let e = env_build(GIVE, move |c| c.isolate_root = g);
    // `workspace_only` reads the old disk and formats a new one.
    e.runner.real.lock().unwrap().push(("mkfs.ext4".into(), mkfs()));
    for (name, seed, homes, creds) in [
        (
            "a",
            1,
            json!(["/var/app_home", "/workspace/home"]),
            json!(["/usr/local/cargo/credentials.toml", "/workspace/kube.yaml"]),
        ),
        ("b", 2, json!(["/srv/b_home"]), json!(["/srv/docker/config.json"])),
    ] {
        let image = erofs(4096, seed);
        let mut m = meta(&image);
        m["homes"] = homes;
        m["cred_paths"] = creds;
        give(&e, &image, &m);
        assert_eq!(build(&e, req(name)).await.0, StatusCode::CREATED);
    }
    let of_a = [
        "var/app_home/.netrc",
        "var/app_home/.ssh/id_rsa",
        "workspace/home/.netrc",
        "workspace/kube.yaml",
        "usr/local/cargo/credentials.toml",
    ];
    let of_b = ["srv/b_home/.netrc", "srv/docker/config.json"];
    let work = [
        "var/app_home/work.txt",
        "workspace/home/work.txt",
        "usr/local/cargo/bin/cargo",
    ];
    let lower = guest.path().join("mnt/lower/etc/home-sandbox");
    // Everything planted again, then an isolated create from `warm` (on `b` or on the stock base): what is left.
    let isolated = |warm: &str, on_b: bool| {
        for f in of_a.iter().chain(&of_b).chain(&work) {
            let p = guest.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        }
        let _ = std::fs::remove_dir_all(&lower);
        std::fs::create_dir_all(&lower).unwrap();
        if on_b {
            std::fs::write(lower.join("oci-runtime.json"), b"{}").unwrap();
        }
        let (e, guest, warm) = (&e, &guest, warm.to_string());
        async move {
            let (s, v) = post(e, "/v1/sandboxes", json!({"image": warm, "isolated": true})).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let id = v["id"].as_str().unwrap();
            wait_state(e, id, "running").await;
            call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
            for f in work {
                assert!(guest.path().join(f).exists(), "{warm}: {f} is gone");
            }
            of_a.iter()
                .chain(&of_b)
                .copied()
                .filter(|f| guest.path().join(f).exists())
                .collect::<Vec<_>>()
        }
    };
    let stopped_on = |image: &str| {
        let (e, body) = (&e, json!({"image": image, "persistent": true, "disk_gib": 4}));
        async move {
            let (s, v) = post(e, "/v1/sandboxes", body).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let id = v["id"].as_str().unwrap().to_string();
            wait_state(e, &id, "running").await;
            let (s, v) = call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            id
        }
    };
    let rebase = |id: &str, to: &str, mode: &str| {
        let (e, uri) = (&e, format!("/v1/sandboxes/{id}/rebase"));
        let body = json!({"target_base": to, "mode": mode});
        async move { post(e, &uri, body).await }
    };
    let carried = |id: &str| {
        let t = e.mgr.get(id).unwrap().scrub_targets;
        crate::base_build::carried_from_row(&t).unwrap()
    };

    for (n, (to, mode)) in [
        ("smoke-docker", "in_place"),
        ("b", "in_place"),
        ("smoke-docker", "workspace_only"),
        ("b", "workspace_only"),
    ]
    .into_iter()
    .enumerate()
    {
        let what = format!("{mode} onto {to}");
        let id = stopped_on("a").await;
        assert!(carried(&id).is_empty(), "nothing yet: its base is looked up");
        let (s, v) = rebase(&id, to, mode).await;
        assert_eq!(s, StatusCode::OK, "{what}: {v}");
        let c = carried(&id);
        assert_eq!(
            c.cred_table_version,
            sbx_proto::cred_env::CRED_TABLE_VERSION,
            "{what}"
        );
        assert_eq!(c.homes, ["/var/app_home", "/workspace/home"], "{what}");
        assert_eq!(
            c.cred_paths,
            ["/usr/local/cargo/credentials.toml", "/workspace/kube.yaml"],
            "{what}"
        );
        let warm = format!("warm-{n}");
        let (s, v) = save(&e, &warm, &id).await;
        assert_eq!(s, StatusCode::CREATED, "{what}: {v}");
        let kept = e.mgr.store.read_manifest(&warm).unwrap().scrub_targets;
        assert_eq!(kept.homes.len(), if to == "b" { 3 } else { 2 }, "{what}");
        let left = isolated(&warm, to == "b").await;
        let want: &[&str] = if to == "b" { &[] } else { &of_b };
        assert_eq!(left, want, "{what}");

        // One more sandbox, from that warm base, moved on once more: nothing is forgotten on the way.
        let next = stopped_on(&warm).await;
        assert_eq!(carried(&next), kept, "{what}: it came with the disk");
        let (s, v) = rebase(&next, "smoke-docker", "in_place").await;
        assert_eq!(s, StatusCode::OK, "{what}: {v}");
        let (s, v) = save(&e, &format!("next-{n}"), &next).await;
        assert_eq!(s, StatusCode::CREATED, "{what}: {v}");
        assert_eq!(isolated(&format!("next-{n}"), false).await, want, "{what}, again");
        for id in [id, next] {
            let (s, v) = call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}?force=true"), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    }
    // Between bases that were not built from an image, there is nothing to carry.
    let id = stopped_on("smoke-docker").await;
    assert_eq!(rebase(&id, "base", "in_place").await.0, StatusCode::OK);
    assert_eq!(e.mgr.get(&id).unwrap().scrub_targets, "");
}

/// A later release knows more places. What a disk carries was looked for with the older table, and that stays so after a
/// rebase, a save and another save: no isolated sandbox starts on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_table_refuses_a_rebased_warm_base_of_an_older_one() {
    let guest = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(guest.path().join("etc")).unwrap();
    let g = guest.path().to_path_buf();
    let e = env_build(GIVE, move |c| c.isolate_root = g);
    let image = erofs(4096, 1);
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("oci")).await.0, StatusCode::CREATED);
    let mut ids = vec![];
    for (base, warm) in [("oci", "still"), ("smoke-docker", "stock")] {
        let body = json!({"image": base, "persistent": true, "disk_gib": 4});
        let (s, v) = post(&e, "/v1/sandboxes", body).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        wait_state(&e, &id, "running").await;
        call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
        assert_eq!(save(&e, warm, &id).await.0, StatusCode::CREATED);
        ids.push(id);
    }
    let to_stock = json!({"target_base": "smoke-docker", "mode": "in_place"});
    let (s, v) = post(&e, &format!("/v1/sandboxes/{}/rebase", ids[0]), to_stock).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(save(&e, "moved", &ids[0]).await.0, StatusCode::CREATED);
    let isolated = |warm: &str| Some(json!({"image": warm, "isolated": true}));
    let told = |r: &(StatusCode, Value), warm: &str| {
        is(r, 409, "conflict");
        let why = r.1["error"]["message"].as_str().unwrap();
        assert!(why.contains("built by an older release"), "{warm}: {why}");
    };

    // This release: all of them start.
    for warm in ["still", "stock", "moved"] {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", isolated(warm)).await;
        assert_eq!(s, StatusCode::CREATED, "{warm}: {v}");
        let id = v["id"].as_str().unwrap();
        wait_state(&e, id, "running").await;
        call(&e.app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    }

    // The next one, on the same host, its store as this one left it.
    let (app, mgr, _) = restarted_with(&e, |c| {
        c.cred_table_version += 1;
        let cp = std::process::Command::new("cp")
            .arg("-a")
            .args([&e.cfg.snapshots_dir, &c.snapshots_dir])
            .status();
        assert!(cp.unwrap().success());
    });
    let body = Some(json!({"name": "again", "sandbox_id": ids[0]}));
    let (s, v) = call(&app, "POST", "/v1/warm-bases", body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let rows = || mgr.db().list(None, 500).unwrap().len();
    let before = rows();
    for warm in ["still", "moved", "again"] {
        told(&call(&app, "POST", "/v1/sandboxes", isolated(warm)).await, warm);
    }
    assert_eq!(rows(), before);
    // One that carries nothing, and one that is not isolated, start as before.
    let up = |body: Option<Value>| {
        let (app, mgr) = (&app, &mgr);
        async move {
            let (s, v) = call(app, "POST", "/v1/sandboxes", body).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let id = v["id"].as_str().unwrap().to_string();
            for _ in 0..400 {
                if mgr.get(&id).unwrap().state != "starting" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let row = mgr.get(&id).unwrap();
            assert_eq!(row.state, "running", "{:?}", row.error);
            call(app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
            row
        }
    };
    up(isolated("stock")).await;
    let row = up(Some(json!({"image": "moved"}))).await;

    // The warm base may be another by the time the sandbox boots, so the boot asks again.
    let id = "sbx_00000000000000ab".to_string();
    let row = crate::db::Row {
        tap: Some(crate::net::tap_name(&id)),
        id: id.clone(),
        state: "starting".into(),
        isolated: true,
        base_sha256: None,
        scrub_targets: String::new(),
        ..row
    };
    mgr.db().insert(&row).unwrap();
    mgr.boot_now(&id, false).await;
    let row = mgr.db().get(&id).unwrap().unwrap();
    let why = row.error.unwrap_or_default();
    assert_eq!(row.state, "failed", "{why}");
    assert!(
        why.contains("warm base moved") && why.contains("built by an older release"),
        "{why}"
    );
}

/// A warm base saved before what it carries had a version: no table can be told, so it is as old as can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warm_base_that_carries_no_version_is_never_isolated() {
    let e = env_build(GIVE, |_| {});
    let image = erofs(4096, 1);
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("oci")).await.0, StatusCode::CREATED);
    let id = running_on(&e, "oci").await;
    assert_eq!(save(&e, "w", &id).await.0, StatusCode::CREATED);
    let manifest = e.cfg.snapshots_dir.join("manifests/w.json");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let version = format!(
        ",\"cred_table_version\":{}",
        sbx_proto::cred_env::CRED_TABLE_VERSION
    );
    assert!(text.contains(&version), "{text}");
    std::fs::write(&manifest, text.replace(&version, "")).unwrap();
    let r = post(&e, "/v1/sandboxes", json!({"image": "w", "isolated": true})).await;
    is(&r, 409, "conflict");
    let why = r.1["error"]["message"].as_str().unwrap();
    assert!(why.contains("save a new warm base"), "{why}");
    let (s, v) = post(&e, "/v1/sandboxes", json!({"image": "w"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

/// What the base left behind was is asked of its own file, never of another one that has its name now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_never_takes_another_file_for_the_base_it_leaves() {
    let e = env_build(GIVE, |_| {});
    let mut image = erofs(4096, 1);
    image[1072..1078].copy_from_slice(b"hsboci");
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("oci")).await.0, StatusCode::CREATED);
    let stock = std::fs::read(e.cfg.bases_dir.join("smoke-docker.erofs")).unwrap();
    let on = |base: &'static str| {
        let e = &e;
        async move {
            let body = json!({"image": base, "persistent": true, "disk_gib": 4});
            let (s, v) = post(e, "/v1/sandboxes", body).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let id = v["id"].as_str().unwrap().to_string();
            wait_state(e, &id, "running").await;
            call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
            id
        }
    };
    let rebase = |id: &str| {
        let (e, uri) = (&e, format!("/v1/sandboxes/{id}/rebase"));
        async move { post(e, &uri, json!({"target_base": "base", "mode": "in_place"})).await }
    };
    let store = |b: &[u8]| storage::store_dir(&e.cfg).join(format!("{}.erofs", sha(b)));
    let install = |name: &str, b: &[u8]| {
        let p = e.cfg.bases_dir.join(format!("{name}.erofs"));
        // Never written through an alias or a link of the store's.
        let _ = std::fs::remove_file(&p);
        std::fs::write(p, b).unwrap();
    };
    for (base, own) in [("oci", &image), ("smoke-docker", &stock)] {
        let id = on(base).await;
        let before = e.mgr.get(&id).unwrap();
        assert_eq!(before.base_sha256, Some(sha(own)));
        // Its image is lost, and with it (by the GC) any record; a stock base takes the name.
        std::fs::remove_file(store(own)).unwrap();
        call(&e.app, "DELETE", "/v1/bases/gc", None).await;
        assert!(!meta_path(&e.cfg, &sha(own)).exists());
        for other in [Some(&b"another stock base"[..]), None] {
            match other {
                Some(b) => install(base, b),
                None => std::fs::remove_file(e.cfg.bases_dir.join(format!("{base}.erofs"))).unwrap(),
            }
            let (s, v) = rebase(&id).await;
            assert_eq!(s, StatusCode::CONFLICT, "{base} {other:?}: {v}");
            let m = v["error"]["message"].as_str().unwrap();
            assert!(m.contains("is gone"), "{m}");
            assert_eq!(e.mgr.get(&id).unwrap(), before, "{base} {other:?}");
        }
        // The very same image under the name again: it says what it is.
        install(base, own);
        let (s, v) = rebase(&id).await;
        if base == "oci" {
            assert_eq!(s, StatusCode::CONFLICT, "{v}");
            let m = v["error"]["message"].as_str().unwrap();
            assert!(m.contains("not on record (build that base again)"), "{m}");
        } else {
            assert_eq!(s, StatusCode::OK, "{v}");
            assert_eq!(e.mgr.get(&id).unwrap().scrub_targets, "");
        }
    }
    // A stock base whose name went to another image: its own file in the store is the one asked.
    let id = on("smoke-docker").await;
    install("smoke-docker", &image);
    let (s, v) = rebase(&id).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(e.mgr.get(&id).unwrap().scrub_targets, "");
}

/// A rebase that would forget what it cannot read is refused, and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_off_a_base_whose_record_is_unreadable_is_refused() {
    let e = env_build(GIVE, |_| {});
    // With the UUID the real builder gives: without any record, that still says what it is.
    let mut image = erofs(4096, 1);
    image[1072..1078].copy_from_slice(b"hsboci");
    give(&e, &image, &meta(&image));
    assert_eq!(build(&e, req("a")).await.0, StatusCode::CREATED);
    let (s, v) = post(
        &e,
        "/v1/sandboxes",
        json!({"image": "a", "persistent": true, "disk_gib": 4}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    wait_state(&e, &id, "running").await;
    call(&e.app, "POST", &format!("/v1/sandboxes/{id}/stop"), None).await;
    let before = e.mgr.get(&id).unwrap();
    assert_eq!((before.state.as_str(), before.base_image()), ("stopped", "a"));

    let record = meta_path(&e.cfg, &sha(&image));
    let good = std::fs::read(&record).unwrap();
    let but = |k: &str, v: Value| {
        let mut m: Value = serde_json::from_slice(&good).unwrap();
        m[k] = v;
        m.to_string()
    };
    let without = |k: &str| {
        let mut m: Value = serde_json::from_slice(&good).unwrap();
        m.as_object_mut().unwrap().remove(k).unwrap();
        m.to_string()
    };
    let (s, v) = save(&e, "signed-in", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for bad in [
        "{".to_string(),
        but("homes", Value::Null),
        but("cred_paths", Value::Null),
        but("cred_paths", json!(["/etc"])),
        but("erofs_sha256", json!("0".repeat(64))),
        // A key that is not there is no `null`.
        without("homes"),
        without("cred_paths"),
        without("cred_table_version"),
        but("cred_table_version", json!(0)),
        "none".into(),
    ] {
        match bad.as_str() {
            "none" => std::fs::remove_file(&record).unwrap(),
            _ => std::fs::write(&record, &bad).unwrap(),
        }
        // What to do about it: the same image built again says `null` again.
        let null = bad.contains(":null");
        let version = serde_json::from_str::<Value>(&bad).unwrap_or_default()["cred_table_version"].clone();
        let old = bad.starts_with("{\"") && version != json!(sbx_proto::cred_env::CRED_TABLE_VERSION);
        let told = |v: &Value| {
            let m = v["error"]["message"].as_str().unwrap();
            assert_eq!(m.contains("built by an older release"), old, "{bad}: {m}");
            assert_eq!(m.contains("again does not help"), null, "{bad}: {m}");
            assert_eq!(m.contains("a relative path, has `..`"), null, "{bad}: {m}");
            assert!(!null || !m.contains("build that base again"), "{bad}: {m}");
        };
        let body = json!({"image": "signed-in", "isolated": true});
        let (s, v) = post(&e, "/v1/sandboxes", body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{bad}: {v}");
        told(&v);
        for mode in ["in_place", "workspace_only"] {
            let body = json!({"target_base": "smoke-docker", "mode": mode});
            let (s, v) = post(&e, &format!("/v1/sandboxes/{id}/rebase"), body).await;
            assert_eq!(s, StatusCode::CONFLICT, "{mode} {bad}: {v}");
            told(&v);
            assert_eq!(e.mgr.get(&id).unwrap(), before, "{mode} {bad}");
        }
    }
    std::fs::write(&record, &good).unwrap();
    let body = json!({"target_base": "smoke-docker", "mode": "in_place"});
    let (s, v) = post(&e, &format!("/v1/sandboxes/{id}/rebase"), body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // The same for what the row itself carries.
    let mut row = e.mgr.get(&id).unwrap();
    row.id = "sbx_00000000000000aa".into();
    row.scrub_targets = r#"{"homes": ["rel"]}"#.into();
    e.mgr.db().insert(&row).unwrap();
    for (path, body) in [
        ("/v1/sandboxes/sbx_00000000000000aa/rebase", body),
        (
            "/v1/warm-bases",
            json!({"name": "w", "sandbox_id": "sbx_00000000000000aa"}),
        ),
    ] {
        let (s, v) = post(&e, path, body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{path}: {v}");
    }
    assert!(e.mgr.store.get("w").unwrap().is_none());
}

fn mkfs() -> String {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .map(|d| format!("{d}/mkfs.ext4"))
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("mkfs.ext4 is needed by these tests")
}

/// A build and a warm save of one name at the same time: whoever commits first keeps it, the other gets `409`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_and_a_warm_save_never_share_a_name() {
    let e = env_build(
        "while [ ! -e $MADE/go ]; do sleep 0.05; done; rm $MADE/go; cp $MADE/* $OUT/",
        |_| {},
    );
    let image = erofs(4096, 3);
    give(&e, &image, &meta(&image));
    let id = running_on(&e, "smoke-docker").await;
    let go = || std::fs::write(made(&e).join("go"), b"").unwrap();

    // The warm base is saved while the image is built.
    let app = e.app.clone();
    let mut r = req("one");
    r["replace"] = json!(true);
    let building = tokio::spawn(async move { call(&app, "POST", "/v1/bases/build", Some(r)).await });
    for _ in 0..400 {
        if e.backend.live() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(e.backend.live(), 2, "the builder is not up");
    let (s, v) = save(&e, "one", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    go();
    is(&building.await.unwrap(), 409, "base_exists");
    assert!(storage::base_path(&e.cfg, "one").is_none());
    assert_eq!(names(&storage::store_dir(&e.cfg)), Vec::<String>::new());

    // The image is built while the warm base is saved: held between its checks and its commit.
    let gate = e.mgr.save_gate.write().await;
    let (app, body) = (e.app.clone(), json!({"name": "two", "sandbox_id": id}));
    let saving = tokio::spawn(async move { call(&app, "POST", "/v1/warm-bases", Some(body)).await });
    for _ in 0..400 {
        if !names(&e.cfg.spool_dir).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!names(&e.cfg.spool_dir).is_empty(), "the save is not under way");
    go();
    let r = build(&e, req("two")).await;
    assert_eq!(r.0, StatusCode::CREATED, "{}", r.1);
    drop(gate);
    let (s, v) = saving.await.unwrap();
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(e.mgr.store.get("two").unwrap().is_none());
    assert!(storage::base_path(&e.cfg, "two").is_some());
}

/// `POST /v1/bases/build` with a scoped token: `bases`, and never one bound to a sandbox or to labels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_unrestricted_bases_token_builds() {
    use crate::tests_tokens::{mint, with};
    let e = env_build(GIVE, |_| {});
    let image = erofs(4096, 9);
    give(&e, &image, &meta(&image));
    let id = running_on(&e, "smoke-docker").await;
    let launched = || e.backend.launched.lock().unwrap().len();
    let before = launched();
    let build = Some(req("py"));
    for bound in [
        json!({"sandbox_id": id}),
        json!({"label_selector": {"env": "ci"}}),
        // Not even one that names the builders.
        json!({"label_selector": {"home-sandbox/role": "base-builder"}}),
    ] {
        let (_, tok) = mint(&e, &["bases", "lifecycle"], bound).await;
        let r = with(&e, &tok, "POST", "/v1/bases/build", build.clone()).await;
        is(&r, 403, "forbidden");
    }
    let (_, tok) = mint(&e, &["exec", "files", "lifecycle", "ports", "read"], json!({})).await;
    is(
        &with(&e, &tok, "POST", "/v1/bases/build", build.clone()).await,
        403,
        "forbidden",
    );
    assert_eq!(launched(), before, "no builder was started");
    assert!(!e.cfg.bases_dir.join("py.erofs").exists());

    let (_, tok) = mint(&e, &["bases"], json!({})).await;
    let (s, v) = with(&e, &tok, "POST", "/v1/bases/build", build).await;
    assert_eq!((s, &v["name"]), (StatusCode::CREATED, &json!("py")), "{v}");
    assert_eq!(launched(), before + 1);
    // Root builds as before.
    assert_eq!(self::build(&e, req("py2")).await.0, StatusCode::CREATED);
}

/// An `isolated` create is refused for what is wrong with the base it was saved on, not with the one that has its name now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_create_is_told_of_its_own_base() {
    let guest = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(guest.path().join("etc")).unwrap();
    let g = guest.path().to_path_buf();
    let e = env_build(GIVE, move |c| c.isolate_root = g);
    let id = running_on(&e, "smoke-docker").await;
    let (s, v) = save(&e, "signed-in", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let isolated = || json!({"image": "signed-in", "isolated": true});
    let stock = e.cfg.bases_dir.join("smoke-docker.erofs");
    let was = std::fs::read(&stock).unwrap();
    let launched = || e.backend.launched.lock().unwrap().len();
    let before = launched();
    // An OCI image without a record, by its UUID, has the name now: to build that again would not help.
    let mut oci = erofs(4096, 1);
    oci[1072..1078].copy_from_slice(b"hsboci");
    std::fs::remove_file(&stock).unwrap();
    std::fs::write(&stock, &oci).unwrap();
    let (s, v) = post(&e, "/v1/sandboxes", isolated()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let why = v["error"]["message"].as_str().unwrap();
    assert!(
        why.contains("put that base back") && !why.contains("build that base again"),
        "{why}"
    );
    assert_eq!(launched(), before);
    // Its own base back.
    std::fs::remove_file(&stock).unwrap();
    std::fs::write(&stock, &was).unwrap();
    let (s, v) = post(&e, "/v1/sandboxes", isolated()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    wait_state(&e, v["id"].as_str().unwrap(), "running").await;
}

/// The base is in the builder's `/workspace` while it is built, and the registry's credentials in its memory: a token
/// without `bases` that reaches every sandbox does not reach this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_scoped_token_reaches_a_builder() {
    use crate::tests_tokens::{mint, with};
    let e = env_build(
        "while [ ! -e $MADE/go ]; do sleep 0.05; done; rm $MADE/go; cp $MADE/* $OUT/",
        |_| {},
    );
    let image = erofs(4096, 3);
    give(&e, &image, &meta(&image));
    let app = e.app.clone();
    let building = tokio::spawn(async move { call(&app, "POST", "/v1/bases/build", Some(req("py"))).await });
    let label = json!({"home-sandbox/role": "base-builder"});
    let mut id = String::new();
    for _ in 0..200 {
        let (_, v) = call(&e.app, "GET", "/v1/sandboxes?state=running", None).await;
        if let Some(r) = v["sandboxes"].get(0) {
            assert_eq!(r["labels"], label);
            id = r["id"].as_str().unwrap().into();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let all = ["bases", "exec", "files", "lifecycle", "ports", "read"];
    for bound in [
        json!({}),
        json!({"label_selector": label}),
        json!({"sandbox_id": id}),
    ] {
        let (_, tok) = mint(&e, &all, bound.clone()).await;
        let at = |tail: &str| format!("/v1/sandboxes/{id}{tail}");
        for (m, uri, body) in [
            ("GET", at(""), None),
            ("POST", at("/exec"), Some(json!({"cmd": ["id"]}))),
            ("POST", at("/processes"), Some(json!({"cmd": ["id"]}))),
            ("GET", at("/files/content?path=out/base.erofs"), None),
            ("PUT", at("/files/content?path=out/base.erofs"), Some(json!({}))),
            ("POST", at("/sync"), Some(json!({}))),
            ("POST", at("/stop"), None),
            ("PATCH", at(""), Some(json!({"labels": {}}))),
            ("DELETE", at(""), None),
            (
                "POST",
                "/v1/warm-bases".into(),
                Some(json!({"name": "w", "sandbox_id": id})),
            ),
        ] {
            let r = with(&e, &tok, m, &uri, body).await;
            is(&r, 403, "forbidden");
        }
        let kill = Some(json!({"labels": label}));
        let (s, v) = with(&e, &tok, "POST", "/v1/sandboxes/bulk-kill", kill).await;
        assert_eq!((s, &v["matched"]), (StatusCode::OK, &json!(0)), "{bound}: {v}");
    }
    // The root token does, and the build ends as if nothing had been.
    assert_eq!(
        call(&e.app, "GET", &format!("/v1/sandboxes/{id}"), None).await.0,
        StatusCode::OK
    );
    std::fs::write(made(&e).join("go"), b"").unwrap();
    let (s, v) = building.await.unwrap();
    assert_eq!(s, StatusCode::CREATED, "{v}");
}
