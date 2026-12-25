//! OSS Phase 2: generic `isolated` scrubbing. The create's `isolate_scrub_extra` / `isolate_preserve` lists (strict
//! validation, `400 invalid_input`), and [`crate::manager::ISOLATE_SCRIPT`] run for real with `sh` against a temp root
//! (`<root>` is not `/`: no mount, no trim) on what those lists name: links never followed, siblings (dotfiles
//! included) removed at every level of a preserved path, only real preserved dirs kept, the lists passed as data.

use crate::storage::{valid_isolate_rel_path, validate_isolate_lists};
use crate::tests::*;
use axum::http::StatusCode;
use sbx_snapstore::ScrubTargets;
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::path::Path;

fn strings(l: &[&str]) -> Vec<String> {
    l.iter().map(|s| s.to_string()).collect()
}

/// Runs the isolation pass on `root` exactly as the guest does (the argv [`crate::manager::isolate_argv`] builds).
fn run_isolate(root: &Path, extra: &[&str], preserve: &[&str]) -> std::process::Output {
    run_isolate_homes(root, extra, preserve, &[])
}

/// [`run_isolate`] for a base built from an OCI image, whose commands have their home in one of `homes`.
fn run_isolate_homes(root: &Path, extra: &[&str], preserve: &[&str], homes: &[&str]) -> std::process::Output {
    let base = ScrubTargets {
        homes: strings(homes),
        cred_paths: vec![],
        ..Default::default()
    };
    run_isolate_targets(root, extra, preserve, &base, &ScrubTargets::default())
}

/// [`run_isolate`] on the `base` and with what the disk `carried` from others.
fn run_isolate_targets(
    root: &Path,
    extra: &[&str],
    preserve: &[&str],
    base: &ScrubTargets,
    carried: &ScrubTargets,
) -> std::process::Output {
    let argv = crate::manager::isolate_argv(
        &root.to_string_lossy(),
        &strings(extra),
        &strings(preserve),
        base,
        carried,
    );
    std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .unwrap()
}

fn write(root: &Path, p: &str, b: &[u8]) {
    let p = root.join(p);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b).unwrap();
}

fn ls(root: &Path, p: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root.join(p))
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn gone(root: &Path, p: &str) -> bool {
    std::fs::symlink_metadata(root.join(p)).is_err()
}

#[test]
fn isolate_rel_paths_are_strictly_validated() {
    let longest = "a".repeat(128);
    for good in [
        ".tool",
        ".tool/bin",
        "a",
        "-rf",
        "...",
        ".config/some-app/v1.2_x",
        longest.as_str(),
    ] {
        assert!(valid_isolate_rel_path(good), "{good:?} refused");
    }
    let long = "a".repeat(129);
    for bad in [
        "",
        "/etc",
        "/",
        ".",
        "..",
        "./x",
        "x/.",
        "x/..",
        "../x",
        "x/../y",
        "x//y",
        "x/",
        "a b",
        "a\tb",
        "a\nb",
        "a\0b",
        "a\\b",
        "a\u{7f}",
        "a\u{1b}b",
        "$(id)",
        "`id`",
        "a;b",
        "a|b",
        "a&b",
        "a>b",
        "a*",
        "a?",
        "[a]",
        "a'b",
        "a\"b",
        "~/x",
        "a=b",
        "caf\u{e9}",
        long.as_str(),
    ] {
        assert!(!valid_isolate_rel_path(bad), "{bad:?} accepted");
    }
}

#[test]
fn isolate_lists_are_capped_and_preserves_must_lie_inside_a_scrubbed_dir() {
    let ok = |x: &[&str], p: &[&str]| validate_isolate_lists(&strings(x), &strings(p));
    assert_eq!(ok(&[], &[]), Ok(()));
    assert_eq!(ok(&[".tool"], &[]), Ok(()));
    assert_eq!(
        ok(&[".tool", ".cache/x"], &[".tool/bin", ".tool/a/b", ".cache/x/y"]),
        Ok(())
    );
    let max: Vec<String> = (0..32).map(|i| format!(".d{i}")).collect();
    let under: Vec<String> = (0..32).map(|i| format!(".d{i}/keep")).collect();
    assert_eq!(validate_isolate_lists(&max, &under), Ok(()));
    // Over 32 entries in either list.
    let over: Vec<String> = (0..33).map(|i| format!(".d{i}")).collect();
    let e = validate_isolate_lists(&over, &[]).unwrap_err();
    assert!(e.contains("isolate_scrub_extra") && e.contains("32"), "{e}");
    let mut x = max.clone();
    x.truncate(1);
    let over_p: Vec<String> = (0..33).map(|i| format!(".d0/k{i}")).collect();
    let e = validate_isolate_lists(&x, &over_p).unwrap_err();
    assert!(e.contains("isolate_preserve") && e.contains("32"), "{e}");
    // A bad entry is named by list and index, never echoed.
    let e = ok(&[".ok", "a\nb"], &[]).unwrap_err();
    assert!(e.contains("isolate_scrub_extra[1]") && !e.contains('\n'), "{e}");
    let e = ok(&[".tool"], &["/abs"]).unwrap_err();
    assert!(e.contains("isolate_preserve[0]"), "{e}");
    // Preserves outside every scrubbed dir, the scrubbed dir itself, or a mere string prefix of it are refused.
    for (x, p) in [
        (&[][..], &[".tool/bin"][..]),
        (&[".tool"][..], &[".tool"][..]),
        (&[".tool"][..], &[".toolx/bin"][..]),
        (&[".tool"][..], &[".other/bin"][..]),
        (&[".tool/bin"][..], &[".tool"][..]),
        (&[".tool"][..], &[".tool/bin", ".nope/x"][..]),
    ] {
        let e = ok(x, p).unwrap_err();
        assert!(e.contains("strictly inside"), "{x:?} {p:?}: {e}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_refuses_bad_isolate_lists_with_invalid_input() {
    let e = env();
    let base =
        || json!({"image": "smoke-docker", "thread": "t", "vcpu": 1, "mem_mib": 512, "isolated": true});
    let with = |k: &str, v: Value| {
        let mut b = base();
        b[k] = v;
        b
    };
    let many: Vec<String> = (0..33).map(|i| format!(".d{i}")).collect();
    for (what, body) in [
        ("absolute", with("isolate_scrub_extra", json!(["/root/.tool"]))),
        ("dotdot", with("isolate_scrub_extra", json!(["../etc"]))),
        ("dot", with("isolate_scrub_extra", json!(["./x"]))),
        ("metachar", with("isolate_scrub_extra", json!([".tool;rm -rf /"]))),
        ("subst", with("isolate_scrub_extra", json!(["$(id)"]))),
        ("whitespace", with("isolate_scrub_extra", json!([".to ol"]))),
        ("nul", with("isolate_scrub_extra", json!([".to\u{0}ol"]))),
        ("backslash", with("isolate_scrub_extra", json!([".to\\ol"]))),
        ("too long", with("isolate_scrub_extra", json!(["a".repeat(129)]))),
        ("too many", with("isolate_scrub_extra", json!(many))),
        ("preserve outside", {
            let mut b = with("isolate_scrub_extra", json!([".tool"]));
            b["isolate_preserve"] = json!([".other/bin"]);
            b
        }),
        (
            "preserve without extra",
            with("isolate_preserve", json!([".tool/bin"])),
        ),
        ("not isolated", {
            let mut b = with("isolate_scrub_extra", json!([".tool"]));
            b["isolated"] = json!(false);
            b
        }),
        ("isolated left out", {
            let mut b = with("isolate_scrub_extra", json!([".tool"]));
            b.as_object_mut().unwrap().remove("isolated");
            b
        }),
    ] {
        let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_input")),
            "{what}: {v}"
        );
    }
    // Wrong JSON types are the body parser's 400.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/sandboxes",
        Some(with("isolate_scrub_extra", json!(".tool"))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(e.mgr.db().count_active().unwrap(), 0);
    // Valid lists are accepted (they only act on a warm base's first boot).
    let mut ok = with("isolate_scrub_extra", json!([".tool"]));
    ok["isolate_preserve"] = json!([".tool/bin"]);
    let (s, v) = call(&e.app, "POST", "/v1/sandboxes", Some(ok)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    wait_state(&e, v["id"].as_str().unwrap(), "running").await;
    assert!(
        e.mgr.isolate_lists.lock().unwrap().is_empty(),
        "a booted sandbox's scrub lists outlived its boot"
    );
}

/// End to end through the API on a warm base: with no lists only [`crate::manager::ISOLATE_HOME_PATHS`] go (nothing
/// client-specific is hardcoded); with lists exactly what they name, nested extras included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_create_scrubs_only_what_its_lists_name() {
    let guest = tempfile::tempdir().unwrap();
    let groot = guest.path().to_path_buf();
    let e = env_with(move |c| c.isolate_root = groot);
    let id = create_running(&e).await;
    let (s, v) = save(&e, "iso-generic", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let g = guest.path();
    let plant = || {
        write(g, "root/.tool/secret", b"s");
        write(g, "root/.tool/bin/tool", b"bin");
        write(g, "home/alice/.config/app/token", b"s");
        write(g, "home/alice/.config/app/keep/cache", b"k");
        write(g, "home/alice/.config/other/settings", b"k");
    };
    let create = |extra: Value, preserve: Value| {
        let app = e.app.clone();
        async move {
            let (s, v) = call(
                &app,
                "POST",
                "/v1/sandboxes",
                Some(
                    json!({"image": "iso-generic", "thread": "t", "vcpu": 1, "mem_mib": 512, "isolated": true,
                            "isolate_scrub_extra": extra, "isolate_preserve": preserve}),
                ),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["id"].as_str().unwrap().to_string()
        }
    };
    plant();
    wait_state(&e, &create(json!([]), json!([])).await, "running").await;
    for p in [
        "root/.tool/secret",
        "root/.tool/bin/tool",
        "home/alice/.config/app/token",
    ] {
        assert!(g.join(p).exists(), "{p} scrubbed without being named");
    }
    plant();
    let iso = create(
        json!([".tool", ".config/app"]),
        json!([".tool/bin", ".config/app/keep"]),
    )
    .await;
    wait_state(&e, &iso, "running").await;
    assert_eq!(ls(g, "root/.tool"), ["bin"]);
    assert_eq!(ls(g, "home/alice/.config/app"), ["keep"]);
    assert!(g.join("home/alice/.config/app/keep/cache").exists());
    assert!(g.join("home/alice/.config/other/settings").exists());
    assert!(e.mgr.isolate_lists.lock().unwrap().is_empty());
}

#[test]
fn a_symlinked_extra_or_ancestor_is_removed_never_followed() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let (r, o) = (root.path(), outside.path());
    write(o, "target/tool/secret", b"not the guest's");
    write(o, "target/bin/x", b"not the guest's");
    // root: `.tool` a link to a dir outside. alice: `.config` (an ancestor of the extra) a link. bob: `.config/app` a
    // dangling link. carol: `.config` a file (nothing below it).
    std::fs::create_dir_all(r.join("root")).unwrap();
    symlink(o.join("target/tool"), r.join("root/.tool")).unwrap();
    std::fs::create_dir_all(r.join("home/alice")).unwrap();
    symlink(o.join("target"), r.join("home/alice/.config")).unwrap();
    std::fs::create_dir_all(r.join("home/bob/.config")).unwrap();
    symlink(r.join("nowhere"), r.join("home/bob/.config/app")).unwrap();
    write(r, "home/carol/.config", b"a file");
    let out = run_isolate(r, &[".tool", ".config/app", ".config/bin"], &[".tool/bin"]);
    assert!(out.status.success(), "{out:?}");
    assert!(gone(r, "root/.tool"), "a symlinked extra survived");
    assert!(gone(r, "home/alice/.config"), "a symlinked ancestor survived");
    assert!(gone(r, "home/bob/.config/app"), "a dangling link survived");
    assert!(r.join("home/bob/.config").is_dir());
    assert_eq!(std::fs::read(r.join("home/carol/.config")).unwrap(), b"a file");
    for f in ["target/tool/secret", "target/bin/x"] {
        assert!(o.join(f).exists(), "a link was followed: {f} is gone");
    }
}

#[test]
fn a_symlink_along_a_preserved_path_is_removed_never_entered() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let (r, o) = (root.path(), outside.path());
    write(o, "b/c/kept-outside", b"not the guest's");
    write(o, "c/kept-outside", b"not the guest's");
    // root: `.tool/a/b` a link (the preserve is `.tool/a/b/c`). alice: the preserved leaf `c` itself a link. bob: `b` a
    // file. carol: a real chain, with a sibling at every level.
    write(r, "root/.tool/a/secret", b"s");
    symlink(o.join("b"), r.join("root/.tool/a/b")).unwrap();
    write(r, "home/alice/.tool/a/b/secret", b"s");
    symlink(o.join("c"), r.join("home/alice/.tool/a/b/c")).unwrap();
    write(r, "home/bob/.tool/a/b", b"a file");
    write(r, "home/carol/.tool/a/b/c/kept", b"k");
    write(r, "home/carol/.tool/a/b/sib", b"s");
    let out = run_isolate(r, &[".tool"], &[".tool/a/b/c"]);
    assert!(out.status.success(), "{out:?}");
    // Nothing real preserved: the whole `.tool` goes, the link targets stay.
    for h in ["root", "home/alice", "home/bob"] {
        assert!(gone(r, &format!("{h}/.tool")), "{h}/.tool survived");
    }
    assert!(o.join("b/c/kept-outside").exists());
    assert!(o.join("c/kept-outside").exists());
    assert_eq!(ls(r, "home/carol/.tool"), ["a"]);
    assert_eq!(ls(r, "home/carol/.tool/a"), ["b"]);
    assert_eq!(ls(r, "home/carol/.tool/a/b"), ["c"]);
    assert_eq!(ls(r, "home/carol/.tool/a/b/c"), ["kept"]);
}

#[test]
fn siblings_and_dotfiles_go_at_every_level_and_preserved_dirs_stay_whole() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    for p in [
        ".tool/a/b/keep/file",
        ".tool/a/b/keep/.hidden",
        ".tool/a/b/keep/sub/deep",
        ".tool/a/b/.dot",
        ".tool/a/b/..dots",
        ".tool/a/b/sib/x",
        ".tool/a/.dot",
        ".tool/a/..x",
        ".tool/a/bb/x",
        ".tool/a/b.old/x",
        ".tool/.secret",
        ".tool/-rf",
        ".tool/a b",
        ".tool/*",
        ".tool/b?",
        ".tool/other/keep2/x",
        ".tool/lib/so",
        ".tool/z/x",
    ] {
        write(r, &format!("root/{p}"), b"x");
    }
    // Names that look like a preserved entry to a sloppy matcher: a dir named `bin\nlib`, `lib*`, `li?`.
    for d in ["bin\nlib", "lib*", "li?"] {
        write(r, &format!("root/.tool/{d}/x"), b"x");
    }
    let out = run_isolate(
        r,
        &[".tool"],
        &[".tool/a/b/keep", ".tool/bin", ".tool/lib", ".tool/other/keep2"],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(ls(r, "root/.tool"), ["a", "lib", "other"]);
    assert_eq!(ls(r, "root/.tool/a"), ["b"]);
    assert_eq!(ls(r, "root/.tool/a/b"), ["keep"]);
    assert_eq!(ls(r, "root/.tool/a/b/keep"), [".hidden", "file", "sub"]);
    assert!(r.join("root/.tool/a/b/keep/sub/deep").exists());
    assert_eq!(ls(r, "root/.tool/lib"), ["so"]);
    assert_eq!(ls(r, "root/.tool/other"), ["keep2"]);
}

#[test]
fn an_extra_without_a_preserve_goes_whole_and_others_are_untouched() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    write(r, "root/.tool/bin/x", b"x");
    write(r, "root/.tool/.secret", b"x");
    write(r, "root/.cache/app/blob", b"x");
    write(r, "root/.cache/keep", b"x");
    write(r, "home/alice/.tool", b"a file");
    write(r, "root/.keep/x", b"x");
    // A preserve below one extra protects nothing below another.
    let out = run_isolate(r, &[".tool", ".cache/app", ".absent"], &[".cache/app/none"]);
    assert!(out.status.success(), "{out:?}");
    assert!(gone(r, "root/.tool"));
    assert!(gone(r, "home/alice/.tool"));
    assert!(
        gone(r, "root/.cache/app"),
        "nothing real preserved: the extra goes whole"
    );
    assert!(r.join("root/.cache/keep").exists());
    assert!(r.join("root/.keep/x").exists());
    // No lists at all: only the home paths go.
    write(r, "root/.tool/x", b"x");
    let out = run_isolate(r, &[], &[]);
    assert!(out.status.success(), "{out:?}");
    assert!(r.join("root/.tool/x").exists());
}

/// Defence in depth: entries that reach the script without the API's validation fail the pass before anything is
/// removed, and are never run as code.
#[test]
fn the_script_refuses_unvalidated_entries_and_never_runs_them() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let marker = r.join("pwned");
    let m = marker.to_string_lossy();
    let subst = format!("$(touch {m})");
    let tick = format!("`touch {m}`");
    let semi = format!("x;touch {m}");
    for (extra, preserve) in [
        (vec!["../root"], vec![]),
        (vec!["/root"], vec![]),
        (vec!["./x"], vec![]),
        (vec!["x/.."], vec![]),
        (vec!["x//y"], vec![]),
        (vec!["a b"], vec![]),
        (vec!["*"], vec![]),
        (vec![subst.as_str()], vec![]),
        (vec![tick.as_str()], vec![]),
        (vec![semi.as_str()], vec![]),
        (vec![".tool"], vec!["../../etc"]),
    ] {
        write(r, "root/.ssh/id", b"x");
        write(r, "root/.tool/x", b"x");
        let out = run_isolate(r, &extra, &preserve);
        assert!(!out.status.success(), "{extra:?} {preserve:?} accepted");
        assert!(!marker.exists(), "{extra:?} was run as code");
        assert!(
            r.join("root/.ssh/id").exists() && r.join("root/.tool/x").exists(),
            "{extra:?}: removed something before refusing"
        );
    }
}

/// P1-3: `SBX_ISOLATE_SCRUB_EXTRA` / `SBX_ISOLATE_PRESERVE` (here `.tool` / `.tool/bin`) are what an isolated create
/// that sends no lists gets, so a client that predates the lists is scrubbed all the same; a request that sends a
/// list uses its own instead, and a non-isolated create is never scrubbed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_default_isolate_lists_apply_only_to_isolated_creates_without_lists() {
    let guest = tempfile::tempdir().unwrap();
    let groot = guest.path().to_path_buf();
    let e = env_with(move |c| {
        c.isolate_root = groot;
        c.isolate_scrub_extra = strings(&[".tool"]);
        c.isolate_preserve = strings(&[".tool/bin"]);
    });
    e.cfg.validate().unwrap();
    let id = create_running(&e).await;
    let (s, v) = save(&e, "iso-defaults", &id).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let g = guest.path();
    let plant = || {
        write(g, "root/.tool/secret", b"s");
        write(g, "root/.tool/bin/tool", b"bin");
        write(g, "home/alice/.tool/token", b"s");
        write(g, "home/alice/.config/app/token", b"s");
    };
    let create = |extra: Option<Value>, isolated: bool| {
        let app = e.app.clone();
        async move {
            let mut b = json!({"image": "iso-defaults", "thread": "t", "vcpu": 1, "mem_mib": 512,
                               "isolated": isolated});
            if let Some(x) = extra {
                b["isolate_scrub_extra"] = x;
            }
            let (s, v) = call(&app, "POST", "/v1/sandboxes", Some(b)).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["id"].as_str().unwrap().to_string()
        }
    };
    // Isolated, no lists (an older client): the daemon's lists.
    plant();
    wait_state(&e, &create(None, true).await, "running").await;
    assert_eq!(ls(g, "root/.tool"), ["bin"]);
    assert!(g.join("root/.tool/bin/tool").exists());
    assert!(
        gone(g, "home/alice/.tool"),
        "no preserve below it: the whole dir goes"
    );
    assert!(g.join("home/alice/.config/app/token").exists());
    // Explicit empty lists are the same as none.
    plant();
    wait_state(&e, &create(Some(json!([])), true).await, "running").await;
    assert_eq!(ls(g, "root/.tool"), ["bin"]);
    // A request list wins, whole: the daemon's `.tool` (and its preserve) do not apply.
    plant();
    wait_state(&e, &create(Some(json!([".config/app"])), true).await, "running").await;
    assert!(g.join("root/.tool/secret").exists() && g.join("home/alice/.tool/token").exists());
    assert!(gone(g, "home/alice/.config/app"));
    // Not isolated: nothing is scrubbed.
    plant();
    wait_state(&e, &create(None, false).await, "running").await;
    for p in [
        "root/.tool/secret",
        "home/alice/.tool/token",
        "home/alice/.config/app/token",
    ] {
        assert!(g.join(p).exists(), "{p} scrubbed in a non-isolated sandbox");
    }
    assert!(e.mgr.isolate_lists.lock().unwrap().is_empty());
}

/// The sign-ins planted in a home by the tests below.
const SIGN_INS: [&str; 13] = [
    ".local/share/gem/credentials",
    ".ssh/id_ed25519",
    ".netrc",
    ".codex/auth.json",
    ".claude.json",
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".config/git/credentials",
    ".config/op/config",
    ".bundle/config",
    ".composer/auth.json",
    ".config/composer/auth.json",
    ".tool/secret",
];

/// Files next to them that are none.
const BESIDE: [&str; 6] = [
    ".local/share/gem/specs/x",
    ".profile",
    ".config/git/config",
    ".bundle/plugin/index",
    ".composer/config.json",
    ".config/composer/composer.json",
];

/// P1 of the Rung 7 review: an image's home may be anywhere. What is scrubbed there is what is scrubbed in `/root`, and
/// only that; no other directory is looked into.
#[test]
fn the_homes_of_an_oci_base_are_scrubbed_wherever_they_are() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let homes = [
        "/var/jenkins_home",
        "/var/lib/postgresql/",
        "/app",
        "/home",
        "/srv/a b",
        "/data/link",
        "/nonexistent",
    ];
    // A home through a symlink is where the link leads.
    std::fs::create_dir_all(r.join("data/real")).unwrap();
    symlink("real", r.join("data/link")).unwrap();
    let real = [
        "root",
        "home/alice",
        "var/jenkins_home",
        "var/lib/postgresql",
        "app",
        "home",
        "srv/a b",
        "data/real",
    ];
    for h in real {
        for c in SIGN_INS {
            write(r, &format!("{h}/{c}"), b"secret");
        }
        write(r, &format!("{h}/.tool/bin/tool"), b"staged");
        write(r, &format!("{h}/deep/work/.ssh/kept"), b"work");
        for k in BESIDE {
            write(r, &format!("{h}/{k}"), b"kept");
        }
    }
    write(r, "opt/other/.ssh/id_rsa", b"no home");
    let out = run_isolate_homes(r, &[".tool"], &[".tool/bin"], &homes);
    assert!(out.status.success(), "{out:?}");
    for h in real {
        for c in SIGN_INS {
            assert!(gone(r, &format!("{h}/{c}")), "{h}/{c} survived");
        }
        for kept in [".tool/bin/tool", "deep/work/.ssh/kept"].iter().chain(&BESIDE) {
            assert!(!gone(r, &format!("{h}/{kept}")), "{h}/{kept} is gone");
        }
    }
    assert!(!gone(r, "opt/other/.ssh/id_rsa"));
    assert!(!gone(r, "data/link"), "the link to a home stays");
    assert!(gone(r, "nonexistent"), "no home is made");
}

#[test]
fn a_home_that_is_the_root_loses_its_sign_ins_and_nothing_else() {
    for home in ["/", "//", "/app/.."] {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        for c in SIGN_INS {
            write(r, c, b"secret");
        }
        for k in ["usr/bin/sh", "etc/passwd", "lib/x", "app/f", ".dockerignore"] {
            write(r, k, b"kept");
        }
        let out = run_isolate_homes(r, &[".tool"], &[], &[home]);
        assert!(out.status.success(), "{home}: {out:?}");
        for c in SIGN_INS {
            assert!(gone(r, c), "{home}: /{c} survived");
        }
        for k in ["usr/bin/sh", "etc/passwd", "lib/x", "app/f", ".dockerignore"] {
            assert!(!gone(r, k), "{home}: /{k} is gone");
        }
        // An extra that could name the system's own directory there is refused, not followed and not skipped.
        for extra in [&["lib"][..], &[".tool", "usr/bin"]] {
            let out = run_isolate_homes(r, extra, &[], &[home]);
            assert_eq!(out.status.code(), Some(1), "{home} {extra:?}: {out:?}");
            assert!(!gone(r, "lib/x") && !gone(r, "usr/bin/sh"));
        }
    }
}

/// The base itself (its read-only copy, `<root>/mnt/lower`) says it was built from an image: without its homes the pass
/// fails, whatever the sandbox's own copy says. A home that is no path fails it too.
#[test]
fn an_oci_base_without_known_homes_fails_the_pass() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    std::fs::create_dir_all(r.join("etc")).unwrap();
    write(
        r,
        "etc/home-sandbox/oci-runtime.json",
        b"the sandbox's own copy counts for nothing",
    );
    assert!(run_isolate(r, &[], &[]).status.success());
    write(r, "mnt/lower/etc/home-sandbox/oci-runtime.json", b"{}");
    let out = run_isolate(r, &[], &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not on record"),
        "{out:?}"
    );
    assert!(run_isolate_homes(r, &[], &[], &["/app"]).status.success());
    for bad in ["app", "../x"] {
        assert_eq!(
            run_isolate_homes(r, &[], &[], &[bad]).status.code(),
            Some(1),
            "{bad}"
        );
    }
}

/// P2-A of the second Rung 7 review: what a variable puts outside a home goes, by its exact path, and nothing beside it.
#[test]
fn sign_ins_moved_out_of_the_home_are_scrubbed_by_exact_path() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let secrets = [
        "usr/local/cargo/credentials.toml",
        "usr/local/cargo/credentials",
        "srv/docker/config.json",
        "xdg dir/gcloud/legacy_credentials/x",
        "gnupg/private-keys-v1.d/key",
        "config.json",
        "old/kube.yaml",
    ];
    let kept = [
        "usr/local/cargo/bin/cargo",
        "usr/local/cargo/config.toml",
        "srv/docker/daemon.json",
        "xdg dir/nvim/init.lua",
        "gnupg/gpg.conf",
        "old/notes",
        "elsewhere/target",
    ];
    for f in secrets.iter().chain(&kept) {
        write(r, f, b"x");
    }
    // A link goes itself, even one to a directory of the system; what it leads to stays.
    symlink("../elsewhere/target", r.join("srv/link")).unwrap();
    symlink("../usr", r.join("srv/usr")).unwrap();
    let base = ScrubTargets {
        homes: strings(&["/app"]),
        cred_paths: strings(&[
            "/usr/local/cargo/credentials.toml",
            "/usr/local/cargo/credentials",
            "/srv/docker/config.json",
            "/srv/link",
            "/srv/usr",
            "/nowhere/config.json",
        ]),
        ..Default::default()
    };
    let carried = ScrubTargets {
        homes: vec![],
        cred_paths: strings(&[
            "/xdg dir/gcloud",
            "/gnupg/private-keys-v1.d",
            "/config.json",
            "/old/kube.yaml",
        ]),
        ..Default::default()
    };
    let out = run_isolate_targets(r, &[], &[], &base, &carried);
    assert!(out.status.success(), "{out:?}");
    for f in secrets.iter().chain(&["srv/link", "srv/usr"]) {
        assert!(gone(r, f), "{f} survived");
    }
    for f in kept {
        assert!(!gone(r, f), "{f} is gone");
    }
    assert!(gone(r, "nowhere"));
}

#[test]
fn a_path_that_is_no_sign_in_fails_the_pass_and_removes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    for f in ["usr/bin/sh", "etc/passwd", "usr/local/bin/x"] {
        write(r, f, b"kept");
    }
    symlink("usr/bin", r.join("bin")).unwrap();
    // Not one the daemon lets into its record: the pass checks again, also where a path leads.
    symlink(r, r.join("top")).unwrap();
    for bad in [
        "",
        "/",
        "//",
        "rel",
        "/usr",
        "/etc",
        "/usr/bin",
        "/usr/local/bin",
        "/usr/",
        "/x/../usr",
        "/./usr",
        "/top/usr",
        "/top/usr/local/bin",
    ] {
        let base = ScrubTargets {
            homes: strings(&["/app"]),
            cred_paths: strings(&[bad]),
            ..Default::default()
        };
        for (base, carried) in [
            (&base, &ScrubTargets::default()),
            (&ScrubTargets::default(), &base),
        ] {
            let out = run_isolate_targets(r, &[], &[], base, carried);
            assert_eq!(out.status.code(), Some(1), "{bad:?}: {out:?}");
        }
        for f in ["usr/bin/sh", "etc/passwd", "usr/local/bin/x"] {
            assert!(!gone(r, f), "{bad:?}: {f} is gone");
        }
    }
}

/// The pass and [`sbx_proto::cred_env`] know the same directories of the system: what the record may not name, the pass
/// does not remove either where a link leads to it.
#[test]
fn the_pass_and_the_record_know_the_same_system_directories() {
    use sbx_proto::cred_env::{valid_path, SYSTEM_DIRS, SYSTEM_VAR_DIRS};
    let words = crate::manager::ISOLATE_SCRIPT.replace('\\', " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    for list in [
        format!("for n in '' {}; do no_system", SYSTEM_DIRS.join(" ")),
        format!("for n in {}; do no_system", SYSTEM_VAR_DIRS.join(" ")),
    ] {
        assert!(words.contains(&list), "the script has not exactly: {list}");
    }
    let mut all: Vec<String> = ["", "/usr", "/usr/local"]
        .iter()
        .flat_map(|d| SYSTEM_DIRS.map(|n| format!("{d}/{n}")))
        .collect();
    all.extend(SYSTEM_VAR_DIRS.map(|n| format!("/var/{n}")));
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    symlink(r, r.join("top")).unwrap();
    for d in &all {
        assert!(!valid_path(d), "{d}");
        write(r, &format!("{}/x", &d[1..]), b"kept");
    }
    let pass = |p: String| {
        let base = ScrubTargets {
            homes: strings(&["/app"]),
            cred_paths: vec![p],
            ..Default::default()
        };
        run_isolate_targets(r, &[], &[], &base, &ScrubTargets::default())
    };
    for d in &all {
        // Plain as text; only where it leads says that it is `d`.
        let out = pass(format!("/top{d}"));
        assert_eq!(out.status.code(), Some(1), "{d}: {out:?}");
        let why = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(why.contains(&format!("{d} is no sign-in")), "{d}: {why}");
        assert!(!gone(r, &format!("{}/x", &d[1..])), "{d} is gone");
    }
    // A directory that is none of them goes, through the same link.
    write(r, "srv/gcloud/x", b"x");
    let out = pass("/top/srv/gcloud".into());
    assert!(out.status.success(), "{out:?}");
    assert!(gone(r, "srv/gcloud") && !gone(r, "srv/x"));
}

/// P2-B: homes of earlier bases are scrubbed like the present one's, and do not stand in for them: an image's base whose
/// own homes are not known still fails.
#[test]
fn carried_homes_are_scrubbed_and_never_count_as_the_bases_own() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let plant = || {
        for h in ["var/app_home", "srv/new_home"] {
            write(r, &format!("{h}/.netrc"), b"secret");
            write(r, &format!("{h}/.tool/x"), b"secret");
        }
    };
    plant();
    let targets = |h: &[&str]| ScrubTargets {
        homes: strings(h),
        cred_paths: vec![],
        ..Default::default()
    };
    let (new, old, none) = (
        targets(&["/srv/new_home"]),
        targets(&["/var/app_home"]),
        targets(&[]),
    );
    let out = run_isolate_targets(r, &[".tool"], &[], &new, &old);
    assert!(out.status.success(), "{out:?}");
    // A base that was not built from an image has none of its own.
    write(r, "var/app_home/.netrc", b"secret");
    let out = run_isolate_targets(r, &[".tool"], &[], &none, &old);
    assert!(out.status.success(), "{out:?}");
    for h in ["var/app_home", "srv/new_home"] {
        assert!(
            gone(r, &format!("{h}/.netrc")) && gone(r, &format!("{h}/.tool")),
            "{h}"
        );
    }
    write(r, "mnt/lower/etc/home-sandbox/oci-runtime.json", b"{}");
    let out = run_isolate_targets(r, &[], &[], &none, &old);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(run_isolate_targets(r, &[], &[], &new, &old).status.success());
}

/// What `~/.config/*` loses without `XDG_CONFIG_HOME` is what `$XDG_CONFIG_HOME/*` loses with it, and every variable
/// stands for something the pass removes from a home.
#[test]
fn the_variables_match_the_home_list() {
    use sbx_proto::cred_env::{Names, CRED_VARS};
    let list = crate::manager::ISOLATE_HOME_PATHS;
    let mut config: Vec<&str> = list.iter().filter_map(|p| p.strip_prefix(".config/")).collect();
    let xdg = CRED_VARS.iter().find(|v| v.name == "XDG_CONFIG_HOME").unwrap();
    let Names::Dir(names) = xdg.names else {
        panic!("{xdg:?}")
    };
    let mut names = names.to_vec();
    config.sort_unstable();
    names.sort_unstable();
    assert_eq!(names, config);
    for v in CRED_VARS {
        assert!(!v.moves.is_empty(), "{}", v.name);
        for m in v.moves {
            assert!(list.contains(m), "{}: {m}", v.name);
        }
    }
}
