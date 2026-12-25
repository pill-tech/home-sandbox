//! `Fs*` requests over a socket pair, as the host sends them.

use crate::testutil::{ask, code, connect, eventually};
use crate::AgentConfig;
use sbx_proto::*;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

struct T {
    dir: tempfile::TempDir,
    cfg: AgentConfig,
}

/// A workspace `ws`, next to things outside it: `secret` and `outside/`.
fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir(&ws).unwrap();
    fs::write(dir.path().join("secret"), "secret").unwrap();
    fs::create_dir(dir.path().join("outside")).unwrap();
    fs::write(dir.path().join("outside/f"), "outside").unwrap();
    T {
        cfg: AgentConfig::simulated(&ws),
        dir,
    }
}

impl T {
    fn at(&self, p: &str) -> std::path::PathBuf {
        self.dir.path().join("ws").join(p)
    }

    fn put(&self, p: &str, body: &str) {
        fs::create_dir_all(self.at(p).parent().unwrap()).unwrap();
        fs::write(self.at(p), body).unwrap();
    }

    fn stat(&self, path: &str, follow_symlinks: bool) -> Message {
        ask(
            &self.cfg,
            &Message::FsStat(FsStatReq {
                path: path.into(),
                follow_symlinks,
            }),
        )
    }

    fn list(&self, r: FsListReq) -> FsListResult {
        match ask(&self.cfg, &Message::FsList(r)) {
            Message::FsListOk(l) => l,
            m => panic!("{m:?}"),
        }
    }

    fn read(
        &self,
        path: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<(FsReadHead, Vec<u8>), String> {
        let mut c = connect(&self.cfg);
        let r = FsReadReq {
            path: path.into(),
            offset,
            limit,
        };
        write_msg(&mut c, &Message::FsRead(r)).unwrap();
        let head = match read_msg(&mut c).unwrap() {
            Message::FsReadHead(h) => h,
            m => return Err(code(&m).to_string()),
        };
        let mut body = vec![];
        loop {
            match read_msg(&mut c).unwrap() {
                Message::FsChunk(b) => {
                    assert!(!b.is_empty() && b.len() <= CHUNK);
                    body.extend(b);
                }
                Message::FsDone { bytes } => {
                    assert_eq!((bytes, head.length), (body.len() as u64, body.len() as u64));
                    return Ok((head, body));
                }
                m => return Err(code(&m).to_string()),
            }
        }
    }

    fn write(&self, r: FsWriteStart, body: &[u8]) -> Message {
        let mut c = connect(&self.cfg);
        write_msg(&mut c, &Message::FsWriteStart(r)).unwrap();
        match read_msg(&mut c).unwrap() {
            Message::FsWriteReady => {}
            m => return m,
        }
        for m in chunked(body, Message::FsChunk) {
            write_msg(&mut c, &m).unwrap();
        }
        let bytes = body.len() as u64;
        write_msg(&mut c, &Message::FsDone { bytes }).unwrap();
        read_msg(&mut c).unwrap()
    }

    /// Names in the workspace's root.
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.at(""))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Nothing outside the workspace has changed.
    fn outside_is_untouched(&self) {
        let read = |p: &str| fs::read_to_string(self.dir.path().join(p)).unwrap();
        assert_eq!(
            (read("secret"), read("outside/f")),
            ("secret".into(), "outside".into())
        );
        assert_eq!(fs::read_dir(self.dir.path().join("outside")).unwrap().count(), 1);
        assert_eq!(fs::read_dir(self.dir.path()).unwrap().count(), 3);
    }
}

fn to(path: &str) -> FsWriteStart {
    FsWriteStart {
        path: path.into(),
        ..Default::default()
    }
}

fn entry(m: Message) -> FsEntry {
    match m {
        Message::FsStatOk(e) => e,
        m => panic!("{m:?}"),
    }
}

fn mkfifo(p: &Path) {
    let c = CString::new(p.to_str().unwrap()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
}

#[test]
fn stat_describes_files_dirs_and_links() {
    let t = setup();
    t.put("a/f.txt", "hello");
    fs::set_permissions(t.at("a/f.txt"), fs::Permissions::from_mode(0o4640)).unwrap();
    symlink("a/f.txt", t.at("link")).unwrap();
    let mtime = fs::metadata(t.at("a/f.txt")).unwrap();
    let want = FsEntry {
        path: "a/f.txt".into(),
        name: "f.txt".into(),
        kind: FsEntryKind::File,
        size: 5,
        mode: 0o4640,
        mtime_ms: mtime.mtime() * 1000 + mtime.mtime_nsec() / 1_000_000,
        link_target: None,
    };
    let absolute = t.at("a/f.txt").to_str().unwrap().to_string();
    for p in ["a/f.txt", "./a//f.txt", "a/./f.txt", &absolute] {
        assert_eq!(entry(t.stat(p, false)), want, "{p}");
    }
    // The link itself, or what it leads to.
    let l = entry(t.stat("link", false));
    assert_eq!(
        (l.kind, l.link_target.as_deref()),
        (FsEntryKind::Symlink, Some("a/f.txt"))
    );
    assert_eq!(entry(t.stat("link", true)), want);
    for p in ["", ".", "./", t.at("").to_str().unwrap()] {
        for follow in [false, true] {
            let e = entry(t.stat(p, follow));
            assert_eq!(
                (&*e.path, &*e.name, e.kind),
                (".", ".", FsEntryKind::Dir),
                "{p:?}"
            );
        }
    }
    mkfifo(&t.at("fifo"));
    assert_eq!(entry(t.stat("fifo", true)).kind, FsEntryKind::Other);
    assert_eq!(code(&t.stat("nope", false)), "file_not_found");
    assert_eq!(code(&t.stat("a/f.txt/x", false)), "not_a_directory");
}

#[test]
fn links_are_followed_inside_the_workspace_only() {
    let t = setup();
    t.put("d/deep/f", "in");
    let ws = t.at("");
    let ws = ws.to_str().unwrap().trim_end_matches('/');
    for (name, target) in [
        ("rel", "d/deep/f".to_string()),
        ("d/up", "../d/./deep/f".into()),
        ("abs", format!("{ws}/d/deep/f")),
        ("dir", "d/deep".into()),
        ("chain", "rel".into()),
        ("out-rel", "../secret".into()),
        ("out-abs", "/etc/passwd".into()),
        ("out-dir", "../outside".into()),
        // Out and in again is out, whatever it names.
        ("out-in", "../ws/d/deep/f".into()),
        ("out-abs-in", format!("{ws}/../ws/d/deep/f")),
        ("sibling", format!("{ws}-not/f")),
        ("loop", "loop".into()),
    ] {
        symlink(target, t.at(name)).unwrap();
    }
    for p in ["rel", "d/up", "abs", "dir/f", "chain", "d/deep/f"] {
        assert_eq!(t.read(p, None, None).unwrap().1, b"in", "{p}");
        assert_eq!(entry(t.stat(p, true)).path, "d/deep/f", "{p}");
    }
    for p in [
        "out-rel",
        "out-abs",
        "out-dir",
        "out-dir/f",
        "out-in",
        "out-abs-in",
        "sibling",
        "loop",
    ] {
        assert_eq!(t.read(p, None, None).unwrap_err(), "bad_path", "{p}");
        assert_eq!(code(&t.stat(p, true)), "bad_path", "{p}");
    }
    // Exactly as many hops as allowed, and one more.
    t.put("end", "end");
    symlink("end", t.at("h1")).unwrap();
    for i in 2..=17 {
        symlink(format!("h{}", i - 1), t.at(&format!("h{i}"))).unwrap();
    }
    assert_eq!(t.read("h16", None, None).unwrap().1, b"end");
    assert_eq!(t.read("h17", None, None).unwrap_err(), "bad_path");
}

/// Every request with a path refuses one that is not below the root by its own words.
#[test]
fn bad_paths_are_refused_everywhere() {
    let t = setup();
    t.put("a", "x");
    let long = "x".repeat(256);
    let longer = "a/".repeat(2049);
    let sibling = format!("{}x/f", t.at("").to_str().unwrap().trim_end_matches('/'));
    for p in [
        "..",
        "../secret",
        "a/../../secret",
        "a/..",
        "/",
        "/etc/passwd",
        "/tmp/x",
        "a\0b",
        &long,
        &longer,
        &sibling,
    ] {
        let path = || p.to_string();
        let all = [
            Message::FsStat(FsStatReq {
                path: path(),
                follow_symlinks: false,
            }),
            Message::FsStat(FsStatReq {
                path: path(),
                follow_symlinks: true,
            }),
            Message::FsList(FsListReq {
                path: path(),
                ..Default::default()
            }),
            Message::FsRead(FsReadReq {
                path: path(),
                ..Default::default()
            }),
            Message::FsWriteStart(to(p)),
            Message::FsMkdir(FsMkdirReq {
                path: path(),
                parents: true,
                mode: None,
            }),
            Message::FsMove(FsMoveReq {
                from: path(),
                to: "b".into(),
                overwrite: true,
            }),
            Message::FsMove(FsMoveReq {
                from: "a".into(),
                to: path(),
                overwrite: true,
            }),
            Message::FsRemove(FsRemoveReq {
                path: path(),
                recursive: true,
                force: true,
            }),
            Message::FsWatchStart(FsWatchStart {
                path: path(),
                ..Default::default()
            }),
        ];
        for m in all {
            assert_eq!(code(&ask(&t.cfg, &m)), "bad_path", "{m:?}");
        }
    }
    assert_eq!(t.names(), ["a"]);
    t.outside_is_untouched();
}

/// A symlink on the way is never followed by anything that writes, lists or watches, wherever it leads.
#[test]
fn nothing_writes_through_a_symlink() {
    let t = setup();
    t.put("in/f", "in");
    symlink("../outside", t.at("out")).unwrap();
    symlink("in", t.at("alias")).unwrap();
    symlink("../secret", t.at("file")).unwrap();
    symlink("in/f", t.at("inner")).unwrap();
    for d in ["out", "alias"] {
        let f = format!("{d}/f");
        let new = format!("{d}/new");
        let all = [
            Message::FsStat(FsStatReq {
                path: f.clone(),
                follow_symlinks: false,
            }),
            Message::FsList(FsListReq {
                path: d.into(),
                ..Default::default()
            }),
            Message::FsWriteStart(to(&f)),
            Message::FsWriteStart(FsWriteStart {
                parents: true,
                ..to(&new)
            }),
            Message::FsWriteStart(FsWriteStart {
                append: true,
                ..to(&f)
            }),
            Message::FsWriteStart(FsWriteStart {
                exclusive: true,
                ..to(&new)
            }),
            Message::FsMkdir(FsMkdirReq {
                path: new.clone(),
                ..Default::default()
            }),
            Message::FsMkdir(FsMkdirReq {
                path: format!("{new}/x"),
                parents: true,
                mode: None,
            }),
            Message::FsMove(FsMoveReq {
                from: f.clone(),
                to: "stolen".into(),
                overwrite: true,
            }),
            Message::FsMove(FsMoveReq {
                from: "in/f".into(),
                to: f.clone(),
                overwrite: true,
            }),
            Message::FsRemove(FsRemoveReq {
                path: f.clone(),
                recursive: true,
                force: true,
            }),
            Message::FsWatchStart(FsWatchStart {
                path: d.into(),
                ..Default::default()
            }),
        ];
        for m in all {
            assert_eq!(code(&ask(&t.cfg, &m)), "bad_path", "{m:?}");
        }
        // As the last component of a `mkdir` it is something that exists.
        let m = Message::FsMkdir(FsMkdirReq {
            path: d.into(),
            parents: true,
            mode: None,
        });
        assert_eq!(code(&ask(&t.cfg, &m)), "already_exists");
    }
    for f in ["file", "inner"] {
        for r in [
            to(f),
            FsWriteStart {
                append: true,
                ..to(f)
            },
        ] {
            assert_eq!(code(&t.write(r, b"evil")), "bad_path");
        }
    }
    assert_eq!(t.names(), ["alias", "file", "in", "inner", "out"]);
    assert_eq!(fs::read_to_string(t.at("in/f")).unwrap(), "in");
    t.outside_is_untouched();
}

#[test]
fn list_is_sorted_paged_and_never_follows_links() {
    let t = setup();
    for f in ["b", "a/1", "a/2/x", "a-b", "a/2/y/z"] {
        t.put(f, "x");
    }
    symlink("..", t.at("a/2/loop")).unwrap();
    symlink("../../../outside", t.at("a/2/out")).unwrap();
    let paths = |l: &FsListResult| l.entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>();
    let flat = t.list(FsListReq {
        path: ".".into(),
        ..Default::default()
    });
    assert_eq!(paths(&flat), ["a", "a-b", "b"]);
    assert_eq!(
        (&*flat.path, flat.next_cursor.clone(), flat.truncated),
        (".", None, false)
    );
    // `max_depth` is for `recursive` only.
    let deep = FsListReq {
        path: ".".into(),
        max_depth: Some(9),
        ..Default::default()
    };
    assert_eq!(paths(&t.list(deep)).len(), 3);

    let all = [
        "a", "a-b", "a/1", "a/2", "a/2/loop", "a/2/out", "a/2/x", "a/2/y", "a/2/y/z", "b",
    ];
    let rec = FsListReq {
        path: "".into(),
        recursive: true,
        ..Default::default()
    };
    let whole = t.list(rec.clone());
    assert_eq!(paths(&whole), all);
    assert_eq!(whole.entries[4].link_target.as_deref(), Some(".."));
    for (depth, n) in [(0, 3), (1, 3), (2, 5), (3, 9), (4, 10), (99, 10)] {
        let l = t.list(FsListReq {
            max_depth: Some(depth),
            ..rec.clone()
        });
        assert_eq!(l.entries.len(), n, "{depth}");
    }
    let sub = t.list(FsListReq {
        path: "a/2".into(),
        ..rec.clone()
    });
    assert_eq!((&*sub.path, paths(&sub).len()), ("a/2", 5));

    // Pages: every entry once, in order, and `next_cursor` only while there is more.
    for limit in [1, 3, 9, 10, 11] {
        let (mut got, mut cursor, mut pages) = (vec![], None, 0);
        loop {
            let l = t.list(FsListReq {
                limit: Some(limit),
                cursor,
                ..rec.clone()
            });
            assert!(l.entries.len() <= limit as usize);
            got.extend(paths(&l));
            pages += 1;
            cursor = l.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(
            (got, pages),
            (all.map(String::from).to_vec(), 10usize.div_ceil(limit as usize))
        );
    }
    assert!(t
        .list(FsListReq {
            cursor: Some("zz".into()),
            ..rec
        })
        .entries
        .is_empty());
    let not_a_dir = Message::FsList(FsListReq {
        path: "b".into(),
        ..Default::default()
    });
    assert_eq!(code(&ask(&t.cfg, &not_a_dir)), "not_a_directory");
}

/// A page of the longest names still fits a frame: it ends early, and the next one goes on.
#[test]
fn a_page_of_long_names_fits_a_frame() {
    let t = setup();
    let pad = "\u{1}".repeat(240);
    for i in 0..1200 {
        fs::write(t.at(&format!("{i:05}{pad}")), "").unwrap();
    }
    let req = FsListReq {
        path: ".".into(),
        limit: Some(2000),
        ..Default::default()
    };
    let first = t.list(req.clone());
    assert!(!first.truncated && first.entries.len() < 1200);
    let (mut n, mut cursor) = (first.entries.len(), first.next_cursor);
    while let Some(c) = cursor {
        let l = t.list(FsListReq {
            cursor: Some(c),
            ..req.clone()
        });
        n += l.entries.len();
        cursor = l.next_cursor;
    }
    assert_eq!(n, 1200);
}

#[test]
fn read_whole_ranges_and_refusals() {
    let t = setup();
    let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(t.at("f"), &body).unwrap();
    let (h, b) = t.read("f", None, None).unwrap();
    assert!(b == body);
    assert_eq!(
        (h.size, h.offset, h.truncated, &*h.path),
        (200_000, 0, false, "f")
    );
    for (offset, limit, want, truncated) in [
        (Some(10), Some(5), &body[10..15], true),
        (Some(199_990), Some(100), &body[199_990..], false),
        (Some(150_000), None, &body[150_000..], false),
        (None, Some(0), &body[..0], true),
        (Some(200_000), None, &body[..0], false),
        (Some(u64::MAX), Some(9), &body[..0], false),
    ] {
        let (h, b) = t.read("f", offset, limit).unwrap();
        assert!(b == want, "{offset:?} {limit:?}");
        assert_eq!((h.length, h.truncated), (want.len() as u64, truncated));
    }
    t.put("empty", "");
    assert_eq!(t.read("empty", None, None).unwrap().1, b"");
    assert_eq!(t.read("", None, None).unwrap_err(), "is_a_directory");
    fs::create_dir(t.at("d")).unwrap();
    assert_eq!(t.read("d", None, None).unwrap_err(), "is_a_directory");
    assert_eq!(t.read("nope", None, None).unwrap_err(), "file_not_found");

    // 16 MiB at once, not a byte more.
    let big = fs::File::create(t.at("big")).unwrap();
    big.set_len(FS_MAX_READ_BYTES + 1).unwrap();
    assert_eq!(t.read("big", None, None).unwrap_err(), "payload_too_large");
    let over = Some(FS_MAX_READ_BYTES + 1);
    assert_eq!(t.read("big", None, over).unwrap_err(), "payload_too_large");
    assert_eq!(t.read("f", None, over).unwrap_err(), "payload_too_large");
    let (h, b) = t.read("big", Some(1), None).unwrap();
    assert_eq!((b.len() as u64, h.truncated), (FS_MAX_READ_BYTES, false));
}

/// A FIFO nobody writes to, or reads from, holds no request.
#[test]
fn special_files_never_block() {
    let t = setup();
    mkfifo(&t.at("fifo"));
    symlink("fifo", t.at("link")).unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(t.at("sock")).unwrap();
    let t0 = Instant::now();
    for p in ["fifo", "link", "sock"] {
        assert_eq!(t.read(p, None, None).unwrap_err(), "bad_request", "{p}");
    }
    for p in ["fifo", "sock"] {
        for append in [false, true] {
            assert_eq!(
                code(&t.write(FsWriteStart { append, ..to(p) }, b"x")),
                "bad_request"
            );
        }
    }
    assert!(t0.elapsed() < Duration::from_secs(5));
    let gone = Message::FsRemove(FsRemoveReq {
        path: "fifo".into(),
        ..Default::default()
    });
    assert!(matches!(
        ask(&t.cfg, &gone),
        Message::FsRemoved { removed: true, .. }
    ));
}

#[test]
fn write_creates_replaces_appends_and_excludes() {
    let t = setup();
    let e = entry(t.write(to("f"), b"one"));
    assert_eq!(
        (&*e.path, e.size, e.mode, e.kind),
        ("f", 3, 0o644, FsEntryKind::File)
    );
    // Larger than a chunk, replaced in one step: whoever has the old file open keeps the old bytes.
    let old = fs::File::open(t.at("f")).unwrap();
    let big = vec![7u8; 3 * CHUNK + 1];
    assert_eq!(entry(t.write(to("f"), &big)).size, big.len() as u64);
    assert!(fs::read(t.at("f")).unwrap() == big);
    assert_eq!(std::io::read_to_string(old).unwrap(), "one");
    entry(t.write(to("empty"), b""));
    assert_eq!(fs::read(t.at("empty")).unwrap(), b"");

    // The mode: set, masked, kept.
    let with = |mode| FsWriteStart {
        mode: Some(mode),
        ..to("m")
    };
    assert_eq!(entry(t.write(with(0o7751), b"")).mode, 0o751);
    assert_eq!(entry(t.write(to("m"), b"new")).mode, 0o751);
    assert_eq!(entry(t.write(with(0o600), b"")).mode, 0o600);

    let parents = FsWriteStart {
        parents: true,
        ..to("x/y/z")
    };
    assert_eq!(code(&t.write(to("x/y/z"), b"")), "file_not_found");
    assert_eq!(entry(t.write(parents, b"deep")).path, "x/y/z");
    assert_eq!(code(&t.write(to("x/y"), b"")), "is_a_directory");
    assert_eq!(code(&t.write(to("."), b"")), "is_a_directory");

    let append = |p| FsWriteStart {
        append: true,
        ..to(p)
    };
    entry(t.write(append("log"), b"a\n"));
    assert_eq!(entry(t.write(append("log"), b"b\n")).size, 4);
    assert_eq!(fs::read_to_string(t.at("log")).unwrap(), "a\nb\n");

    let exclusive = |p| FsWriteStart {
        exclusive: true,
        ..to(p)
    };
    assert_eq!(entry(t.write(exclusive("once"), b"1")).mode, 0o644);
    assert_eq!(code(&t.write(exclusive("once"), b"2")), "already_exists");
    assert_eq!(fs::read_to_string(t.at("once")).unwrap(), "1");
    let both = FsWriteStart {
        append: true,
        ..exclusive("both")
    };
    assert_eq!(code(&t.write(both, b"")), "bad_request");

    let sized = |n| FsWriteStart {
        expected_size: Some(n),
        ..to("sized")
    };
    assert_eq!(entry(t.write(sized(2), b"ab")).size, 2);
    assert_eq!(code(&t.write(sized(3), b"xy")), "bad_request");
    assert_eq!(
        code(&t.write(sized(FS_MAX_WRITE_BYTES + 1), b"")),
        "payload_too_large"
    );
    assert_eq!(fs::read_to_string(t.at("sized")).unwrap(), "ab");
    assert_eq!(t.names(), ["empty", "f", "log", "m", "once", "sized", "x"]);
}

#[test]
fn a_write_over_the_limit_leaves_everything_as_it_was() {
    let t = setup();
    t.put("f", "old");
    let mut c = connect(&t.cfg);
    write_msg(&mut c, &Message::FsWriteStart(to("f"))).unwrap();
    assert_eq!(read_msg(&mut c).unwrap(), Message::FsWriteReady);
    let chunk = Message::FsChunk(vec![0; CHUNK]);
    // One chunk more than fits, and more after it: the answer still gets through.
    for _ in 0..FS_MAX_WRITE_BYTES / CHUNK as u64 + 8 {
        write_msg(&mut c, &chunk).unwrap();
    }
    assert_eq!(code(&read_msg(&mut c).unwrap()), "payload_too_large");
    assert_eq!(t.names(), ["f"]);
    assert_eq!(fs::read_to_string(t.at("f")).unwrap(), "old");
}

/// The host goes away in the middle: the file is as it was, and nothing else is left.
#[test]
fn a_write_cut_short_leaves_no_trace() {
    let t = setup();
    t.put("f", "old");
    for r in [
        to("f"),
        to("new"),
        FsWriteStart {
            exclusive: true,
            ..to("only")
        },
    ] {
        let mut c = connect(&t.cfg);
        write_msg(&mut c, &Message::FsWriteStart(r)).unwrap();
        assert_eq!(read_msg(&mut c).unwrap(), Message::FsWriteReady);
        write_msg(&mut c, &Message::FsChunk(b"half".to_vec())).unwrap();
        eventually("no partial file", || t.names().len() == 2);
        drop(c);
        eventually("the partial file stays", || t.names() == ["f"]);
        assert_eq!(fs::read_to_string(t.at("f")).unwrap(), "old");
    }
    // A shutdown ends one that waits for its host, too.
    let mut c = connect(&t.cfg);
    write_msg(&mut c, &Message::FsWriteStart(to("late"))).unwrap();
    assert_eq!(read_msg(&mut c).unwrap(), Message::FsWriteReady);
    assert_eq!(ask(&t.cfg, &Message::Shutdown), Message::Pong);
    assert_eq!(code(&read_msg(&mut c).unwrap()), "shutting_down");
    eventually("the partial file stays", || t.names() == ["f"]);
}

#[test]
fn mkdir_plain_and_with_parents() {
    let t = setup();
    t.put("f", "");
    let mk = |path: &str, parents, mode| {
        ask(
            &t.cfg,
            &Message::FsMkdir(FsMkdirReq {
                path: path.into(),
                parents,
                mode,
            }),
        )
    };
    let e = entry(mk("d", false, None));
    assert_eq!((&*e.path, e.mode, e.kind), ("d", 0o755, FsEntryKind::Dir));
    assert_eq!(entry(mk("s", false, Some(0o7700))).mode, 0o700);
    assert_eq!(code(&mk("d", false, None)), "already_exists");
    assert_eq!(entry(mk("d", true, Some(0o700))).mode, 0o755, "left as it is");
    assert_eq!(code(&mk("a/b/c", false, None)), "file_not_found");
    assert_eq!(entry(mk("a/b/c", true, Some(0o711))).mode, 0o711);
    assert_eq!(entry(t.stat("a/b", false)).mode, 0o755);
    assert_eq!(code(&mk("f", true, None)), "already_exists");
    assert_eq!(code(&mk("f/x", true, None)), "not_a_directory");
    assert_eq!(code(&mk(".", false, None)), "already_exists");
    assert_eq!(entry(mk(".", true, None)).path, ".");
}

#[test]
fn move_with_and_without_overwrite() {
    let t = setup();
    for f in ["a", "b", "d/f", "full/f", "e/keep"] {
        t.put(f, f);
    }
    fs::remove_file(t.at("e/keep")).unwrap();
    let mv = |from: &str, to: &str, overwrite| {
        let r = FsMoveReq {
            from: from.into(),
            to: to.into(),
            overwrite,
        };
        ask(&t.cfg, &Message::FsMove(r))
    };
    assert_eq!(code(&mv("a", "b", false)), "already_exists");
    assert_eq!(fs::read_to_string(t.at("b")).unwrap(), "b");
    assert_eq!(entry(mv("a", "b", true)).path, "b");
    assert_eq!(fs::read_to_string(t.at("b")).unwrap(), "a");
    assert_eq!(entry(mv("b", "d/moved", false)).name, "moved");
    assert_eq!(code(&mv("a", "x", false)), "file_not_found");
    assert_eq!(code(&mv("d/f", "nowhere/x", false)), "file_not_found");
    assert_eq!(code(&mv("d", "d/sub", false)), "bad_request");
    assert_eq!(code(&mv(".", "x", false)), "bad_request");
    assert_eq!(code(&mv("d", ".", true)), "bad_request");
    assert_eq!(code(&mv("d", "full", true)), "not_empty");
    assert_eq!(code(&mv("d/f", "full", true)), "is_a_directory");
    assert_eq!(code(&mv("d", "d/f", true)), "bad_request");
    assert_eq!(code(&mv("full", "d/f", true)), "not_a_directory");
    assert_eq!(entry(mv("d", "e", true)).kind, FsEntryKind::Dir);
    assert_eq!(fs::read_to_string(t.at("e/f")).unwrap(), "d/f");
    // A link moves as itself.
    symlink("../secret", t.at("l")).unwrap();
    assert_eq!(entry(mv("l", "l2", false)).kind, FsEntryKind::Symlink);
    t.outside_is_untouched();
}

#[test]
fn remove_files_dirs_and_links() {
    let t = setup();
    for f in ["f", "d/a/b/c", "d/x", "target/keep"] {
        t.put(f, "x");
    }
    fs::create_dir(t.at("empty")).unwrap();
    symlink("target", t.at("link")).unwrap();
    symlink("../../outside", t.at("d/out")).unwrap();
    symlink("../target", t.at("d/a/in")).unwrap();
    let rm = |path: &str, recursive, force| {
        ask(
            &t.cfg,
            &Message::FsRemove(FsRemoveReq {
                path: path.into(),
                recursive,
                force,
            }),
        )
    };
    let removed = |path: &str, removed| Message::FsRemoved {
        path: path.into(),
        removed,
    };
    assert_eq!(rm("f", false, false), removed("f", true));
    assert_eq!(code(&rm("f", false, false)), "file_not_found");
    assert_eq!(rm("f", false, true), removed("f", false));
    assert_eq!(rm("no/such/dir", true, true), removed("no/such/dir", false));
    assert_eq!(rm("empty", false, false), removed("empty", true));
    assert_eq!(code(&rm("d", false, true)), "not_empty");
    assert_eq!(rm("link", true, false), removed("link", true));
    assert_eq!(rm("d", true, false), removed("d", true));
    for root in ["", ".", t.at("").to_str().unwrap()] {
        assert_eq!(code(&rm(root, true, true)), "bad_request");
    }
    assert_eq!(t.names(), ["target"]);
    assert!(t.at("target/keep").exists());
    t.outside_is_untouched();
}

#[test]
fn remove_takes_many_entries_and_stops_at_its_depth() {
    let t = setup();
    fs::create_dir(t.at("many")).unwrap();
    for i in 0..120 {
        fs::write(t.at(&format!("many/{i}")), "").unwrap();
    }
    let rm = |path: &str| {
        let r = FsRemoveReq {
            path: path.into(),
            recursive: true,
            force: false,
        };
        ask(&t.cfg, &Message::FsRemove(r))
    };
    assert!(matches!(rm("many"), Message::FsRemoved { removed: true, .. }));
    fs::create_dir_all(t.at(&format!("ok{}", "/d".repeat(127)))).unwrap();
    assert!(matches!(rm("ok"), Message::FsRemoved { removed: true, .. }));
    fs::create_dir_all(t.at(&format!("deep{}", "/d".repeat(128)))).unwrap();
    assert_eq!(code(&rm("deep")), "bad_request");
}

/// The workload swaps a directory for a symlink out of the workspace, over and over, while the host writes into it: no
/// write ever lands outside.
#[test]
fn a_directory_swapped_for_a_symlink_never_leads_out() {
    let t = setup();
    fs::create_dir(t.at("d")).unwrap();
    symlink("../outside", t.at("l")).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let (d, l, tmp) = (t.at("d"), t.at("l"), t.at("tmp"));
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                for (a, b) in [(&d, &tmp), (&l, &d), (&d, &l), (&tmp, &d)] {
                    fs::rename(a, b).unwrap();
                }
            }
        });
        for i in 0..200 {
            let p = format!("d/n{i}");
            t.write(to(&p), b"x");
            ask(
                &t.cfg,
                &Message::FsMkdir(FsMkdirReq {
                    path: format!("{p}d"),
                    ..Default::default()
                }),
            );
            ask(
                &t.cfg,
                &Message::FsRemove(FsRemoveReq {
                    path: "d/f".into(),
                    ..Default::default()
                }),
            );
            if let Ok((_, b)) = t.read("d/f", None, None) {
                panic!("read {b:?} from outside");
            }
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    t.outside_is_untouched();
}

/// Needs root: what the host puts in the workspace of an OCI base belongs to the image's user, as the workspace does.
#[test]
fn an_oci_base_owns_what_the_host_makes_in_its_workspace() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not root: skipped");
        return;
    }
    let mut t = setup();
    t.put("theirs", "x");
    std::os::unix::fs::chown(t.at("theirs"), Some(70), Some(71)).unwrap();
    let owner = |t: &T, p: &str| fs::symlink_metadata(t.at(p)).map(|m| (m.uid(), m.gid())).unwrap();
    entry(t.write(to("before"), b""));
    assert_eq!(owner(&t, "before"), (0, 0), "no image: the agent's own");
    t.cfg.oci_runtime = Some(std::sync::Arc::new(crate::oci_runtime::OciRuntime {
        uid: 65532,
        gid: 65531,
        ..Default::default()
    }));
    let deep = FsWriteStart {
        parents: true,
        ..to("a/b/new")
    };
    entry(t.write(deep, b"x"));
    let only = |append, exclusive, path: &str| FsWriteStart {
        append,
        exclusive,
        ..to(path)
    };
    entry(t.write(only(true, false, "appended"), b"x"));
    entry(t.write(only(false, true, "exclusive"), b"x"));
    let mk = FsMkdirReq {
        path: "c/d".into(),
        parents: true,
        mode: Some(0o700),
    };
    assert_eq!(entry(ask(&t.cfg, &Message::FsMkdir(mk))).mode, 0o700);
    for p in ["a", "a/b", "a/b/new", "appended", "exclusive", "c", "c/d"] {
        assert_eq!(owner(&t, p), (65532, 65531), "{p}");
    }
    // What is there keeps its owner.
    entry(t.write(to("theirs"), b"y"));
    entry(t.write(only(true, false, "before"), b"y"));
    assert_eq!((owner(&t, "theirs"), owner(&t, "before")), ((70, 71), (0, 0)));
}
