//! `FsWatchStart` over a socket pair.

use crate::testutil::{ask, code, connect, eventually};
use crate::AgentConfig;
use sbx_proto::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct T {
    dir: tempfile::TempDir,
    cfg: AgentConfig,
}

fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("ws")).unwrap();
    T {
        cfg: AgentConfig::simulated(&dir.path().join("ws")),
        dir,
    }
}

struct Watch {
    c: UnixStream,
    ready: FsWatchReady,
    seq: u64,
}

impl Watch {
    fn next(&mut self) -> Option<FsWatchEvent> {
        match read_msg(&mut self.c) {
            Ok(Message::FsWatchEvent(e)) => {
                self.seq += 1;
                assert_eq!(e.seq, self.seq, "{e:?}");
                assert!(e.ts_ms > 0);
                Some(e)
            }
            Err(ProtoError::Closed) => None,
            other => panic!("{other:?}"),
        }
    }

    /// Events up to and including the first that `last` accepts.
    fn until(&mut self, last: impl Fn(&FsWatchEvent) -> bool) -> Vec<FsWatchEvent> {
        let mut all = vec![];
        loop {
            let e = self.next().unwrap_or_else(|| panic!("ended after {all:?}"));
            all.push(e);
            if last(all.last().unwrap()) {
                return all;
            }
        }
    }
}

impl T {
    fn at(&self, p: &str) -> PathBuf {
        self.dir.path().join("ws").join(p)
    }

    fn watch(&self, r: FsWatchStart) -> Watch {
        let mut c = connect(&self.cfg);
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write_msg(&mut c, &Message::FsWatchStart(r)).unwrap();
        match read_msg(&mut c).unwrap() {
            Message::FsWatchReady(ready) => Watch { c, ready, seq: 0 },
            m => panic!("{m:?}"),
        }
    }
}

fn recursive(path: &str) -> FsWatchStart {
    FsWatchStart {
        path: path.into(),
        recursive: true,
        ..Default::default()
    }
}

fn is(kind: FsWatchKind, path: &str) -> impl Fn(&FsWatchEvent) -> bool + '_ {
    move |e| e.kind == kind && e.path == path
}

#[test]
fn changes_come_in_order_with_their_kinds() {
    use FsWatchKind::*;
    let t = setup();
    fs::create_dir(t.at("sub")).unwrap();
    let mut w = t.watch(FsWatchStart {
        path: ".".into(),
        ..Default::default()
    });
    assert_eq!(
        (&*w.ready.root, w.ready.watched_dirs, w.ready.overflow),
        (".", 1, false)
    );
    fs::write(t.at("f"), "x").unwrap();
    fs::rename(t.at("f"), t.at("g")).unwrap();
    fs::set_permissions(t.at("g"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    fs::remove_file(t.at("g")).unwrap();
    // Below the watched directory: not asked for.
    fs::write(t.at("sub/quiet"), "x").unwrap();
    fs::create_dir(t.at("d")).unwrap();
    let all = w.until(is(Create, "d"));
    let seen: Vec<_> = all.iter().map(|e| (e.kind, &*e.path)).collect();
    assert_eq!(seen[0], (Create, "f"));
    assert!(seen.contains(&(Modify, "f")));
    let renames: Vec<_> = all.iter().filter(|e| e.kind == Rename).collect();
    assert_eq!((&*renames[0].path, &*renames[1].path), ("f", "g"));
    assert!(renames[0].cookie.is_some() && renames[0].cookie == renames[1].cookie);
    assert!(seen.contains(&(Attrib, "g")) && seen.contains(&(Remove, "g")));
    assert!(!seen.iter().any(|(_, p)| p.starts_with("sub/")), "{seen:?}");
    assert_eq!(all.last().unwrap().entry_type, Some(FsEntryKind::Dir));
    assert!(all
        .iter()
        .filter(|e| e.kind != Rename)
        .all(|e| e.cookie.is_none()));
}

#[test]
fn a_recursive_watch_follows_new_and_moved_directories() {
    use FsWatchKind::*;
    let t = setup();
    fs::create_dir_all(t.at("a/b")).unwrap();
    symlink("..", t.at("a/loop")).unwrap();
    symlink("../..", t.at("a/out")).unwrap();
    let mut w = t.watch(recursive("."));
    assert_eq!(w.ready.watched_dirs, 3, "links are not followed");
    fs::write(t.at("a/b/f"), "x").unwrap();
    w.until(is(Create, "a/b/f"));
    // A tree made at once: whatever was there before the watch is told as well.
    fs::create_dir_all(t.at("n/e/w")).unwrap();
    fs::write(t.at("n/e/w/f"), "x").unwrap();
    w.until(is(Create, "n/e/w/f"));
    // Renamed: events come under the new name, and only under it.
    fs::rename(t.at("n"), t.at("m")).unwrap();
    w.until(is(Rename, "m"));
    fs::write(t.at("m/e/w/g"), "x").unwrap();
    let all = w.until(is(Create, "m/e/w/g"));
    assert!(!all.iter().any(|e| e.path.starts_with("n/")), "{all:?}");
    // Moved out of the tree: not watched any more.
    fs::rename(t.at("m"), t.dir.path().join("away")).unwrap();
    w.until(is(Rename, "m"));
    eventually("still watched", || t.cfg.watches.watches() == 3);
    fs::write(t.dir.path().join("away/e/late"), "x").unwrap();
    fs::write(t.at("end"), "x").unwrap();
    let all = w.until(is(Create, "end"));
    assert!(!all.iter().any(|e| e.path.contains("late")), "{all:?}");
    // And back in.
    fs::rename(t.dir.path().join("away"), t.at("back")).unwrap();
    w.until(is(Rename, "back"));
    fs::write(t.at("back/e/w/h"), "x").unwrap();
    w.until(is(Create, "back/e/w/h"));
}

#[test]
fn max_depth_bounds_what_is_watched() {
    let t = setup();
    fs::create_dir_all(t.at("1/2/3")).unwrap();
    for (max_depth, n) in [
        (Some(0), 1),
        (Some(1), 1),
        (Some(2), 2),
        (Some(3), 3),
        (None, 4),
        (Some(99), 4),
    ] {
        let w = t.watch(FsWatchStart {
            max_depth,
            ..recursive(".")
        });
        assert_eq!(w.ready.watched_dirs, n, "{max_depth:?}");
    }
    let mut w = t.watch(FsWatchStart {
        max_depth: Some(2),
        ..recursive(".")
    });
    fs::create_dir(t.at("1/new")).unwrap();
    fs::write(t.at("1/new/f"), "x").unwrap();
    fs::write(t.at("end"), "x").unwrap();
    let all = w.until(is(FsWatchKind::Create, "end"));
    assert!(all.iter().any(is(FsWatchKind::Create, "1/new")));
    assert!(!all.iter().any(|e| e.path == "1/new/f"), "{all:?}");
}

#[test]
fn directories_past_the_cap_are_reported() {
    let t = setup();
    for i in 0..4 {
        fs::create_dir(t.at(&format!("d{i}"))).unwrap();
    }
    let limit = |e: &FsWatchEvent| e.reason.as_deref() == Some(OVERFLOW_WATCHES);
    let mut w = t.watch(FsWatchStart {
        max_watches: Some(3),
        ..recursive(".")
    });
    assert_eq!((w.ready.watched_dirs, w.ready.overflow), (3, true));
    let first = w.next().unwrap();
    assert!(limit(&first) && first.kind == FsWatchKind::Overflow);
    assert_eq!((&*first.path, first.dropped), (".", None));
    drop(w);
    // Room for all there is; not for one more, until one goes.
    let mut w = t.watch(FsWatchStart {
        max_watches: Some(5),
        ..recursive(".")
    });
    assert!(!w.ready.overflow);
    fs::create_dir(t.at("new")).unwrap();
    assert_eq!(w.until(limit).last().unwrap().path, "new");
    fs::remove_dir(t.at("d0")).unwrap();
    w.until(is(FsWatchKind::Remove, "d0"));
    eventually("the place is not given back", || t.cfg.watches.watches() == 4);
    fs::create_dir(t.at("newer")).unwrap();
    w.until(is(FsWatchKind::Create, "newer"));
    fs::write(t.at("newer/f"), "x").unwrap();
    w.until(is(FsWatchKind::Create, "newer/f"));
}

/// A host that does not read: every change is delivered or counted.
#[test]
fn a_slow_reader_is_told_how_much_it_missed() {
    let t = setup();
    let mut w = t.watch(FsWatchStart {
        path: ".".into(),
        ..Default::default()
    });
    // More than the connection and the agent's queue hold, and fewer than the kernel queues by itself (16384), so that
    // only the agent's overflows. Two files in turn: the kernel makes one event of two alike.
    let n = 6000;
    let files = ["a", "b"].map(|f| fs::File::create(t.at(f)).unwrap());
    for _ in 0..2 {
        w.until(|e| e.kind == FsWatchKind::Create);
    }
    for i in 0..n {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        files[i as usize % 2].set_permissions(mode).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let (mut told, mut missed, mut gaps) = (0, 0, 0);
    while told + missed < n {
        let e = w.next().unwrap();
        match e.kind {
            FsWatchKind::Attrib => told += 1,
            FsWatchKind::Overflow => {
                assert_eq!(e.reason.as_deref(), Some(OVERFLOW_BACKPRESSURE), "{e:?}");
                gaps += 1;
                missed += e.dropped.unwrap();
            }
            _ => panic!("{e:?}"),
        }
    }
    assert_eq!(told + missed, n);
    assert!(gaps > 0 && missed > 0);
    // It is live again.
    fs::write(t.at("after"), "x").unwrap();
    w.until(is(FsWatchKind::Create, "after"));
}

#[test]
fn the_stream_ends_with_its_directory() {
    let t = setup();
    for (how, dir) in [("removed", "a/x"), ("moved", "a/y"), ("parent moved", "b/z")] {
        fs::create_dir_all(t.at(dir)).unwrap();
        let mut w = t.watch(recursive(dir));
        assert_eq!(w.ready.root, dir);
        match how {
            "removed" => fs::remove_dir(t.at(dir)).unwrap(),
            "parent moved" => fs::rename(t.at("b"), t.at("c")).unwrap(),
            _ => fs::rename(t.at(dir), t.at("elsewhere")).unwrap(),
        }
        let all = w.until(|e| e.kind == FsWatchKind::RootRemoved);
        assert_eq!(all.last().unwrap().path, dir);
        assert!(w.next().is_none(), "{how}: nothing after it");
    }
    eventually("watches are left", || t.cfg.watches.watches() == 0);
}

#[test]
fn only_directories_and_only_so_many_streams() {
    let t = setup();
    fs::write(t.at("f"), "x").unwrap();
    let start = |path: &str| {
        Message::FsWatchStart(FsWatchStart {
            path: path.into(),
            ..Default::default()
        })
    };
    assert_eq!(code(&ask(&t.cfg, &start("f"))), "not_a_directory");
    assert_eq!(code(&ask(&t.cfg, &start("nope"))), "file_not_found");
    let mut open: Vec<Watch> = (0..crate::watch::MAX_WATCH_STREAMS_PER_GUEST)
        .map(|_| t.watch(recursive(".")))
        .collect();
    assert_eq!(code(&ask(&t.cfg, &start("."))), "limit_exceeded");
    let ids: std::collections::BTreeSet<u64> = open.iter().map(|w| w.ready.watch_id).collect();
    assert_eq!(ids.len(), open.len());
    // The host's hangup alone gives everything back, with nothing happening in the directory.
    open.pop();
    eventually("the stream still counts", || {
        t.cfg.watches.streams() == open.len()
    });
    t.watch(recursive("."));
    open.clear();
    eventually("streams or watches are left", || {
        t.cfg.watches.streams() == 0 && t.cfg.watches.watches() == 0
    });
}

#[test]
fn a_shutdown_ends_every_watch() {
    let t = setup();
    let mut w = t.watch(recursive("."));
    assert_eq!(ask(&t.cfg, &Message::Shutdown), Message::Pong);
    assert!(w.next().is_none());
    eventually("watches are left", || t.cfg.watches.watches() == 0);
    // One that was let in just before, and gets to its scan only now.
    let (_host, conn) = UnixStream::pair().unwrap();
    let late = crate::watch::watch(&recursive("."), &Arc::new(Mutex::new(conn)), &t.cfg);
    assert_eq!(late.unwrap_err().code, "shutting_down");
    assert_eq!((t.cfg.watches.streams(), t.cfg.watches.watches()), (0, 0));
}
