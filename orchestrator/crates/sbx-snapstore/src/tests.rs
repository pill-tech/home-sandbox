//! Store tests: round trips of sparse files, dedup across snapshots, corruption, concurrency against GC, LRU
//! eviction, budgets and index/manifest reconciliation.

use super::*;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

const MIB: u64 = 1 << 20;

/// Deterministic noise (incompressible) of `n` bytes.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        v.extend_from_slice(&s.to_le_bytes());
    }
    v.truncate(n);
    v
}

/// Text-like, compressible data.
fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = [
        "fn ", "let ", "cargo ", "target/", "release ", "deps ", "build ", "\n", "rlib ", "0x",
    ];
    let mut v = Vec::with_capacity(n + 16);
    let mut s = seed | 1;
    while v.len() < n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        v.extend_from_slice(words[(s % words.len() as u64) as usize].as_bytes());
    }
    v.truncate(n);
    v
}

/// A sparse "upper disk" of `len` bytes with `parts` written at their offsets.
fn disk(path: &Path, len: u64, parts: &[(u64, Vec<u8>)]) {
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap();
    f.set_len(len).unwrap();
    for (off, d) in parts {
        f.write_all_at(d, *off).unwrap();
    }
}

fn opts<'a>(name: &'a str) -> SaveOpts<'a> {
    SaveOpts {
        name,
        base_image: "generic",
        base_sha256: "ab",
        scrub_targets: ScrubTargets::default(),
        level: 3,
        max_compressed: None,
        check: None,
        threads: 4,
        replace: false,
        commit_guard: None,
    }
}

fn walk_used(s: &Store) -> u64 {
    let mut n = 0;
    s.walk_chunks(|_, name, m| {
        if !name.ends_with(".tmp") {
            n += disk_size(m)
        }
        Ok(())
    })
    .unwrap();
    n
}

/// Chunk files on disk.
fn chunk_files(s: &Store) -> Vec<String> {
    let mut v = vec![];
    s.walk_chunks(|_, name, _| {
        if !name.ends_with(".tmp") {
            v.push(name.to_string());
        }
        Ok(())
    })
    .unwrap();
    v.sort();
    v
}

/// Every chunk file is referenced by at least one manifest, and the refcounts match the manifests exactly.
fn refcounts_exact(s: &Store) {
    let mut want: HashMap<String, i64> = HashMap::new();
    for n in s.manifest_names().unwrap() {
        for h in s.read_manifest(&n).unwrap().distinct().unwrap() {
            *want.entry(hex(&h)).or_default() += 1;
        }
    }
    for f in chunk_files(s) {
        assert!(
            want.contains_key(&f),
            "chunk {f} is on disk but no manifest references it"
        );
    }
    for (h, n) in &want {
        assert_eq!(s.refcount(h).unwrap(), Some(*n), "refcount of {h}");
        assert!(s.chunk_path(h).exists(), "referenced chunk {h} is missing");
    }
    let rows: i64 = s
        .db()
        .query_row("SELECT COUNT(*) FROM chunks WHERE refcount > 0", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows as usize, want.len());
    assert_eq!(s.used_bytes(), walk_used(s));
}

fn same(a: &Path, b: &Path) {
    assert_eq!(fs::metadata(a).unwrap().len(), fs::metadata(b).unwrap().len());
    assert!(
        fs::read(a).unwrap() == fs::read(b).unwrap(),
        "restored bytes differ"
    );
}

#[test]
fn round_trip_keeps_bytes_and_sparseness() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let src = d.path().join("upper.ext4");
    disk(
        &src,
        256 * MIB,
        &[
            (0, text(3 * MIB as usize, 1)),
            (10 * MIB, noise(2 * MIB as usize + 123, 2)),
            (40 * MIB, vec![0u8; 4 * MIB as usize]), // written zeros: become a hole
            (100 * MIB + 7, b"unaligned".to_vec()),
            (256 * MIB - 5, b"end!!".to_vec()),
        ],
    );
    let (m, st) = s.save(&src, &opts("w1")).unwrap();
    assert_eq!(m.logical_bytes, 256 * MIB);
    assert!(st.data_bytes < 6 * MIB, "zeros must not be stored: {st:?}");
    assert!(st.compressed_bytes < st.data_bytes, "{st:?}");
    assert_eq!(st.new_chunks, st.unique_chunks);
    assert_eq!(s.used_bytes(), walk_used(&s));
    assert!(
        s.used_bytes() >= st.compressed_bytes,
        "on-disk bytes include block rounding"
    );
    refcounts_exact(&s);
    // The manifest covers the file exactly, with no two holes in a row.
    let cover: u64 = m
        .extents
        .iter()
        .map(|e| match e {
            Extent::Hole(n) => *n,
            Extent::Chunk { raw_len, .. } => u64::from(*raw_len),
        })
        .sum();
    assert_eq!(cover, m.logical_bytes);
    assert!(m
        .extents
        .windows(2)
        .all(|w| !matches!(w, [Extent::Hole(_), Extent::Hole(_)])));
    let out = d.path().join("restored.ext4");
    let (_, rs) = s.restore("w1", &out).unwrap();
    assert_eq!(rs.data_bytes, st.data_bytes);
    same(&src, &out);
    let alloc = fs::metadata(&out).unwrap().blocks() * 512;
    assert!(
        alloc < 16 * MIB,
        "restored file must stay sparse ({alloc} bytes allocated)"
    );
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o600);
    // restore never overwrites
    assert!(matches!(s.restore("w1", &out), Err(SnapError::Io(_))));
    let row = s.get("w1").unwrap().unwrap();
    assert_eq!(
        (row.logical_bytes, row.compressed_bytes),
        (m.logical_bytes, m.compressed_bytes)
    );
    assert!(row.last_used_at >= row.saved_at);
}

#[test]
fn second_snapshot_deduplicates_against_the_first() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let base = text(8 * MIB as usize, 5);
    let a = d.path().join("a");
    disk(
        &a,
        64 * MIB,
        &[(0, base.clone()), (20 * MIB, noise(4 * MIB as usize, 6))],
    );
    let (_, sa) = s.save(&a, &opts("a")).unwrap();
    // b: same content, one small edit inside and 512 KiB appended elsewhere.
    let mut edited = base.clone();
    edited.splice(3_000_000..3_000_010, b"EDITED-0123456789".iter().copied());
    let b = d.path().join("b");
    disk(
        &b,
        64 * MIB,
        &[
            (0, edited),
            (20 * MIB, noise(4 * MIB as usize, 6)),
            (30 * MIB, noise(512 * 1024, 7)),
        ],
    );
    let (mb, sb) = s.save(&b, &opts("b")).unwrap();
    assert!(
        sb.new_bytes * 4 < sb.compressed_bytes,
        "most of b must be shared with a: {sb:?} (a: {sa:?})"
    );
    assert!(sb.new_chunks < mb.unique_chunks / 2, "{sb:?}");
    assert_eq!(s.used_bytes(), walk_used(&s));
    // Deleting a keeps everything b needs.
    assert!(s.delete("a").unwrap());
    assert!(!s.delete("a").unwrap(), "idempotent");
    let out = d.path().join("b.out");
    s.restore("b", &out).unwrap();
    same(&b, &out);
    assert_eq!(s.used_bytes(), walk_used(&s));
    assert!(s.used_bytes() >= mb.compressed_bytes);
    refcounts_exact(&s);
    assert!(s.delete("b").unwrap());
    assert_eq!(s.used_bytes(), 0);
    assert_eq!(walk_used(&s), 0);
}

#[test]
fn identical_content_is_one_chunk_set() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    // The same 1 MiB pattern repeated: the second and later copies are dedup hits inside one save.
    let blk = noise(MIB as usize, 9);
    disk(
        &a,
        16 * MIB,
        &[(0, blk.clone()), (4 * MIB, blk.clone()), (8 * MIB, blk)],
    );
    let (m, st) = s.save(&a, &opts("x")).unwrap();
    assert!(m.total_chunks >= 3 * m.unique_chunks - 6, "{m:?}");
    assert!(st.compressed_bytes < 2 * MIB, "{st:?}");
}

#[test]
fn corruption_is_detected_and_the_partial_file_removed() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 32 * MIB, &[(MIB, noise(3 * MIB as usize, 11))]);
    let (m, _) = s.save(&a, &opts("c")).unwrap();
    let (h, raw_len) = match &m.extents[1] {
        Extent::Chunk { sha256, raw_len } => (sha256.clone(), *raw_len),
        e => panic!("{e:?}"),
    };
    let p = s.chunk_path(&h);
    let good = fs::read(&p).unwrap();
    // 1. a valid zstd frame of different content (sha mismatch)
    fs::write(&p, zstd::bulk::compress(&noise(raw_len as usize, 99), 3).unwrap()).unwrap();
    let out = d.path().join("o1");
    let e = s.restore("c", &out).unwrap_err();
    assert!(
        matches!(&e, SnapError::Corrupt(m) if m.contains("content hash")),
        "{e}"
    );
    assert!(!out.exists(), "partial restore left behind");
    // 2. wrong length
    fs::write(
        &p,
        zstd::bulk::compress(&noise(raw_len as usize - 1, 99), 3).unwrap(),
    )
    .unwrap();
    assert!(matches!(s.restore("c", &out), Err(SnapError::Corrupt(_))));
    // 3. garbage
    fs::write(&p, b"not zstd").unwrap();
    assert!(matches!(s.restore("c", &out), Err(SnapError::Corrupt(_))));
    // 4. missing
    fs::remove_file(&p).unwrap();
    assert!(matches!(s.restore("c", &out), Err(SnapError::Corrupt(_))));
    fs::write(&p, good).unwrap();
    s.restore("c", &out).unwrap();
    same(&a, &out);
    // A manifest that does not parse is set aside at the next open (and holds no chunks).
    fs::write(s.root().join("manifests/c.json"), b"{nope").unwrap();
    drop(s);
    let s = Store::open(&d.path().join("cold")).unwrap();
    assert!(s.root().join("manifests/c.json.corrupt").exists());
    assert!(s.get("c").unwrap().is_none());
}

#[test]
fn index_and_manifests_reconcile_on_open() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("cold");
    let s = Store::open(&root).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, text(MIB as usize, 3))]);
    s.save(&a, &opts("keep")).unwrap();
    s.save(&a, &opts("gone")).unwrap();
    // Lose a row, and a manifest.
    s.db()
        .execute("DELETE FROM warm_bases WHERE name = 'keep'", [])
        .unwrap();
    fs::remove_file(root.join("manifests/gone.json")).unwrap();
    drop(s);
    let s = Store::open(&root).unwrap();
    assert!(
        s.get("keep").unwrap().is_some(),
        "manifest without a row is re-indexed"
    );
    assert!(
        s.get("gone").unwrap().is_none(),
        "row without a manifest is dropped"
    );
    assert_eq!(s.count().unwrap(), 1);
    assert_eq!(s.used_bytes(), walk_used(&s));
}

#[test]
fn names_collisions_replace_and_paging() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, text(MIB as usize, 4))]);
    for bad in ["", "-x", "../x", "A", "a/b", &"a".repeat(65)] {
        assert!(
            matches!(s.save(&a, &opts(bad)), Err(SnapError::BadName(_))),
            "{bad:?}"
        );
    }
    assert!(matches!(
        s.restore("../etc", &d.path().join("x")),
        Err(SnapError::BadName(_))
    ));
    assert!(matches!(
        s.restore("nope", &d.path().join("x")),
        Err(SnapError::NotFound(_))
    ));
    for n in ["n1", "n2", "n3", "n4", "n5"] {
        s.save(&a, &opts(n)).unwrap();
    }
    assert!(matches!(s.save(&a, &opts("n1")), Err(SnapError::Exists(_))));
    let b = d.path().join("b");
    disk(&b, 8 * MIB, &[(0, noise(MIB as usize, 5))]);
    let mut o = opts("n1");
    o.replace = true;
    s.save(&b, &o).unwrap();
    let out = d.path().join("n1.out");
    s.restore("n1", &out).unwrap();
    same(&b, &out);
    let p1 = s.list(None, 2).unwrap();
    let p2 = s.list(Some(&p1[1].name), 2).unwrap();
    let p3 = s.list(Some(&p2[1].name), 2).unwrap();
    let names: Vec<_> = p1.iter().chain(&p2).chain(&p3).map(|w| w.name.as_str()).collect();
    assert_eq!(names, ["n1", "n2", "n3", "n4", "n5"]);
    assert_eq!(clamp_level(0), 1);
    assert_eq!(clamp_level(22), 19);
    assert_eq!(clamp_level(15), 15);
}

#[test]
fn budgets_and_checks_abort_a_save_and_gc_cleans_up() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 64 * MIB, &[(0, noise(8 * MIB as usize, 21))]);
    let mut o = opts("big");
    o.max_compressed = Some(2 * MIB);
    let e = s.save(&a, &o).unwrap_err();
    assert!(
        matches!(e, SnapError::TooLarge { budget, .. } if budget == 2 * MIB),
        "{e}"
    );
    assert!(s.get("big").unwrap().is_none());
    assert!(!s.root().join("manifests/big.json").exists());
    assert_eq!(s.pinned_chunks(), 0, "pins released");
    // The failed save collected what it wrote itself: no full sweep needed.
    assert_eq!((s.used_bytes(), walk_used(&s)), (0, 0));
    assert!(chunk_files(&s).is_empty());
    assert_eq!(s.gc().unwrap().removed_chunks, 0);
    let fail = || -> Result<(), String> { Err("pool below its floor".into()) };
    let big = d.path().join("big");
    disk(&big, 600 * MIB, &[(0, noise(300 * MIB as usize, 22))]);
    let mut o = opts("floor");
    o.level = 1;
    o.check = Some(&fail);
    let e = s.save(&big, &o).unwrap_err();
    assert!(matches!(&e, SnapError::Aborted(m) if m.contains("floor")), "{e}");
    assert_eq!(s.used_bytes(), 0);
    assert_eq!(walk_used(&s), 0);
}

#[test]
fn lru_eviction_skips_pinned_and_kept_bases() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let mut sizes = vec![];
    for (i, n) in ["old", "mid", "new", "pinned"].iter().enumerate() {
        let p = d.path().join(n);
        disk(&p, 16 * MIB, &[(0, noise(MIB as usize, 30 + i as u64))]);
        let (m, _) = s.save(&p, &opts(n)).unwrap();
        sizes.push(m.compressed_bytes);
    }
    s.set_last_used("pinned", 1).unwrap();
    s.set_last_used("old", 10).unwrap();
    s.set_last_used("mid", 20).unwrap();
    s.set_last_used("new", 30).unwrap();
    let total = s.used_bytes();
    let _pin = s.pin_name("pinned");
    // Room for about two bases: the pinned one survives, then the oldest go first.
    let ev = s.evict_to(total - sizes[0] - sizes[1] + 1, &["new"]).unwrap();
    assert_eq!(ev, ["old", "mid"]);
    assert!(s.get("pinned").unwrap().is_some() && s.get("new").unwrap().is_some());
    refcounts_exact(&s);
    // Nothing evictable left: stops instead of looping.
    let ev = s.evict_to(0, &["new"]).unwrap();
    assert!(ev.is_empty());
    drop(_pin);
    assert_eq!(s.evict_to(0, &[]).unwrap(), ["pinned", "new"]);
    assert_eq!(s.used_bytes(), 0);
}

#[test]
fn concurrent_saves_restores_and_gc_never_lose_a_chunk() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let shared = text(6 * MIB as usize, 77);
    let mut srcs = vec![];
    for i in 0..6u64 {
        let p = d.path().join(format!("src{i}"));
        disk(
            &p,
            32 * MIB,
            &[(0, shared.clone()), (16 * MIB, noise(MIB as usize, 100 + i))],
        );
        srcs.push(p);
    }
    // Seed one base so restores and deletes have something to race with.
    s.save(&srcs[0], &opts("seed")).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|sc| {
        let gc = {
            let (s, stop) = (s.clone(), stop.clone());
            sc.spawn(move || {
                let mut runs = 0;
                while !stop.load(Ordering::SeqCst) {
                    s.gc().unwrap();
                    runs += 1;
                }
                runs
            })
        };
        let mut hs = vec![];
        for (i, p) in srcs.iter().enumerate().skip(1) {
            let s = s.clone();
            let out = d.path().join(format!("out{i}"));
            let o2 = d.path().join(format!("seed{i}"));
            hs.push(sc.spawn(move || {
                let name = format!("w{i}");
                let mut o = opts(&name);
                o.threads = 2;
                s.save(p, &o).unwrap();
                s.restore(&name, &out).unwrap();
                same(p, &out);
                if i % 2 == 0 {
                    s.delete(&name).unwrap();
                }
                s.restore("seed", &o2).unwrap();
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        assert!(gc.join().unwrap() > 0);
    });
    s.gc().unwrap();
    assert_eq!(s.pinned_chunks(), 0);
    refcounts_exact(&s);
    for n in ["seed", "w1", "w3", "w5"] {
        let out = d.path().join(format!("final-{n}"));
        s.restore(n, &out).unwrap();
    }
}

#[test]
fn gc_spares_a_pinned_chunk_written_before_its_manifest() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let raw = noise(100_000, 5);
    let h: Hash = Sha256::digest(&raw).into();
    {
        let mut pins = s.new_pins();
        pins.add(h);
        let c = zstd::bulk::compress(&raw, 3).unwrap();
        let (published, size) = s.write_chunk(&h, &c).unwrap();
        assert!(published && size >= c.len() as u64);
        // m2: a second writer of the same content never clobbers it and never counts it twice.
        assert_eq!(s.write_chunk(&h, &c).unwrap(), (false, size));
        assert_eq!(s.used_bytes(), size);
        // A stray temp of a pinned in-flight write survives too.
        let tmp = s
            .chunk_path(&hex(&h))
            .with_file_name(format!(".{}.x.tmp", hex(&h)));
        fs::write(&tmp, b"partial").unwrap();
        let g = s.gc().unwrap();
        assert_eq!((g.removed_chunks, g.removed_temp), (0, 0));
        assert!(s.chunk_path(&hex(&h)).exists() && tmp.exists());
    }
    let g = s.gc().unwrap();
    assert_eq!((g.removed_chunks, g.removed_temp), (1, 1));
    assert_eq!(s.used_bytes(), 0);
}

#[test]
fn refcounts_follow_save_replace_delete_failed_save_and_evict() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let shared = noise(2 * MIB as usize, 40);
    let mk = |n: &str, own: u64| {
        let p = d.path().join(n);
        disk(
            &p,
            32 * MIB,
            &[(0, shared.clone()), (8 * MIB, noise(MIB as usize, own))],
        );
        p
    };
    let (ma, _) = s.save(&mk("a", 41), &opts("a")).unwrap();
    let (mb, _) = s.save(&mk("b", 42), &opts("b")).unwrap();
    let sh: Vec<String> = ma.distinct().unwrap().iter().map(hex).collect();
    let in_b: HashSet<String> = mb.distinct().unwrap().iter().map(hex).collect();
    let common: Vec<&String> = sh.iter().filter(|h| in_b.contains(*h)).collect();
    assert!(common.len() >= 4, "a and b share chunks");
    for h in &common {
        assert_eq!(
            s.refcount(h).unwrap(),
            Some(2),
            "each manifest counts a shared chunk once"
        );
    }
    refcounts_exact(&s);
    // A chunk repeated inside one manifest is still one reference.
    let rep = d.path().join("rep");
    let blk = noise(MIB as usize, 43);
    disk(
        &rep,
        16 * MIB,
        &[(0, blk.clone()), (4 * MIB, blk.clone()), (8 * MIB, blk)],
    );
    s.save(&rep, &opts("rep")).unwrap();
    refcounts_exact(&s);
    assert!(s.delete("rep").unwrap());
    refcounts_exact(&s);
    // Replace a with content that shares nothing: a's own chunks go, the shared ones drop to 1.
    let a_own: Vec<String> = sh.iter().filter(|h| !in_b.contains(*h)).cloned().collect();
    let mut o = opts("a");
    o.replace = true;
    let fresh = d.path().join("fresh");
    disk(&fresh, 32 * MIB, &[(0, noise(MIB as usize, 44))]);
    s.save(&fresh, &o).unwrap();
    for h in &common {
        assert_eq!(s.refcount(h).unwrap(), Some(1));
    }
    for h in &a_own {
        assert!(
            !s.chunk_path(h).exists(),
            "a's old chunk {h} collected at replace"
        );
    }
    refcounts_exact(&s);
    // A failed save (over its budget) removes only what it wrote: b's chunks stay.
    let before = chunk_files(&s);
    let big = d.path().join("big");
    disk(
        &big,
        64 * MIB,
        &[(0, shared.clone()), (16 * MIB, noise(8 * MIB as usize, 45))],
    );
    let mut o = opts("big");
    o.max_compressed = Some(4 * MIB);
    assert!(matches!(s.save(&big, &o), Err(SnapError::TooLarge { .. })));
    assert_eq!(chunk_files(&s), before);
    refcounts_exact(&s);
    // Delete b: the shared chunks go now (a no longer has them).
    assert!(s.delete("b").unwrap());
    for h in &common {
        assert!(!s.chunk_path(h).exists());
        assert_eq!(s.refcount(h).unwrap(), None);
    }
    refcounts_exact(&s);
    // Evict everything: no chunk, no row, nothing used.
    s.save(&mk("c", 46), &opts("c")).unwrap();
    s.save(&mk("d", 47), &opts("d")).unwrap();
    let ev = s.evict_to(0, &[]).unwrap();
    assert_eq!(ev.len(), 3, "{ev:?}");
    assert!(chunk_files(&s).is_empty());
    assert_eq!((s.used_bytes(), walk_used(&s)), (0, 0));
    let rows: i64 = s
        .db()
        .query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn startup_rebuilds_refcounts_from_the_manifests() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("cold");
    let s = Store::open(&root).unwrap();
    let shared = text(3 * MIB as usize, 50);
    for (n, seed) in [("x", 51), ("y", 52)] {
        let p = d.path().join(n);
        disk(
            &p,
            16 * MIB,
            &[(0, shared.clone()), (8 * MIB, noise(MIB as usize, seed))],
        );
        s.save(&p, &opts(n)).unwrap();
    }
    // Wreck the table (a crash between a manifest rename and its refcount commit looks like this), and leave an
    // orphan chunk and a stray temp file behind.
    s.db()
        .execute_batch("DELETE FROM chunks; INSERT INTO chunks VALUES ('00', 0, 99);")
        .unwrap();
    let orphan = noise(70_000, 53);
    let oh: Hash = Sha256::digest(&orphan).into();
    {
        let mut pins = s.new_pins();
        pins.add(oh);
        s.write_chunk(&oh, &zstd::bulk::compress(&orphan, 3).unwrap())
            .unwrap();
    }
    let tmp = s
        .chunk_path(&hex(&oh))
        .with_file_name(format!(".{}.x.tmp", hex(&oh)));
    fs::write(&tmp, b"partial").unwrap();
    drop(s);
    let s = Store::open(&root).unwrap();
    assert_eq!(s.refcount("00").unwrap(), None, "rebuilt from scratch");
    assert_eq!(s.refcount(&hex(&oh)).unwrap(), None);
    // Startup's full sweep takes the orphan and the temp file; then everything is exact.
    let g = s.gc().unwrap();
    assert_eq!((g.removed_chunks, g.removed_temp), (1, 1));
    refcounts_exact(&s);
    // And incremental collection works on the rebuilt counts: deleting x keeps everything y needs.
    assert!(s.delete("x").unwrap());
    refcounts_exact(&s);
    s.restore("y", &d.path().join("y.out")).unwrap();
    same(&d.path().join("y"), &d.path().join("y.out"));
}

#[test]
fn replace_or_delete_of_a_pinned_warm_base_is_busy() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(MIB as usize, 60))]);
    s.save(&a, &opts("w")).unwrap();
    let pm = s.pin_manifest("w").unwrap();
    let b = d.path().join("b");
    disk(&b, 8 * MIB, &[(0, noise(MIB as usize, 61))]);
    let mut o = opts("w");
    o.replace = true;
    assert!(matches!(s.save(&b, &o), Err(SnapError::Busy(_))));
    assert!(matches!(s.delete("w"), Err(SnapError::Busy(_))));
    assert!(
        s.evict_to(0, &[]).unwrap().is_empty(),
        "a pinned base is never evicted"
    );
    // The pinned manifest is restored exactly as it was read.
    let out = d.path().join("w.out");
    s.restore_manifest(&pm, &out).unwrap();
    same(&a, &out);
    refcounts_exact(&s);
    drop(pm);
    assert_eq!(s.pinned_chunks(), 0);
    s.save(&b, &o).unwrap();
    assert!(s.delete("w").unwrap());
    assert!(chunk_files(&s).is_empty());
}

#[test]
fn a_second_open_is_refused_and_the_root_is_private() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("cold");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let s = Store::open(&root).unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o700, "m4");
    assert!(matches!(Store::open(&root), Err(SnapError::Busy(_))), "m5: flock");
    drop(s);
    Store::open(&root).unwrap();
}

#[test]
fn an_unreadable_manifest_fails_open_instead_of_being_set_aside() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("cold");
    let s = Store::open(&root).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(MIB as usize, 70))]);
    s.save(&a, &opts("keep")).unwrap();
    drop(s);
    // An I/O error (here EISDIR) is not corruption: open fails, nothing is set aside, no chunk is touched.
    fs::create_dir(root.join("manifests/odd.json")).unwrap();
    let chunks_before = {
        let mut n = 0;
        for e in fs::read_dir(root.join("chunks")).unwrap().flatten() {
            n += fs::read_dir(e.path()).unwrap().count();
        }
        n
    };
    assert!(matches!(Store::open(&root), Err(SnapError::Io(_))));
    assert!(root.join("manifests/odd.json").is_dir());
    assert!(!root.join("manifests/odd.json.corrupt").exists());
    fs::remove_dir(root.join("manifests/odd.json")).unwrap();
    let s = Store::open(&root).unwrap();
    let mut n = 0;
    for e in fs::read_dir(root.join("chunks")).unwrap().flatten() {
        n += fs::read_dir(e.path()).unwrap().count();
    }
    assert_eq!(n, chunks_before);
    s.restore("keep", &d.path().join("k.out")).unwrap();
}

#[test]
fn manifest_bounds_are_checked_before_any_allocation() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let h = "ab".repeat(32);
    let e = s.read_chunk(&h, u32::MAX).unwrap_err();
    assert!(
        matches!(&e, SnapError::Corrupt(m) if m.contains("raw_len")),
        "{e}"
    );
    // Extents that overflow or run past the logical size are refused, and the partial file removed.
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(100_000, 80))]);
    let (mut m, _) = s.save(&a, &opts("m")).unwrap();
    m.extents.insert(0, Extent::Hole(u64::MAX - 10));
    fs::write(s.root().join("manifests/m.json"), serde_json::to_vec(&m).unwrap()).unwrap();
    let out = d.path().join("m.out");
    assert!(matches!(s.restore("m", &out), Err(SnapError::Corrupt(_))));
    assert!(!out.exists());
}

/// P2-A: a failed fsync of `manifests/` after the rename must not roll the commit back. The published manifest keeps
/// its refcounts and chunks, and deleting it later never takes a chunk another warm base still shares.
#[test]
fn a_failed_manifest_dir_fsync_after_the_rename_still_commits() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let shared = noise(2 * MIB as usize, 70);
    let mk = |n: &str, own: u64| {
        let p = d.path().join(n);
        disk(
            &p,
            32 * MIB,
            &[(0, shared.clone()), (8 * MIB, noise(MIB as usize, own))],
        );
        p
    };
    let a = mk("a", 71);
    let (ma, _) = s.save(&a, &opts("a")).unwrap();
    let b = mk("b", 72);
    FAIL_MANIFEST_DIR_FSYNC.with(|f| f.set(true));
    let (mb, _) = s
        .save(&b, &opts("b"))
        .expect("the rename is visible: the save commits");
    assert!(
        !FAIL_MANIFEST_DIR_FSYNC.with(|f| f.get()),
        "the injected failure fired"
    );
    assert!(!s.poisoned.load(Ordering::SeqCst));
    assert!(s.get("b").unwrap().is_some(), "b's row committed");
    for h in mb.distinct().unwrap() {
        assert!(s.chunk_path(&hex(&h)).exists(), "b's chunk {} kept", hex(&h));
    }
    let in_a: HashSet<String> = ma.distinct().unwrap().iter().map(hex).collect();
    let common: Vec<String> = mb
        .distinct()
        .unwrap()
        .iter()
        .map(hex)
        .filter(|h| in_a.contains(h))
        .collect();
    assert!(common.len() >= 4, "a and b share chunks");
    for h in &common {
        assert_eq!(s.refcount(h).unwrap(), Some(2));
    }
    refcounts_exact(&s);
    let out = d.path().join("b.out");
    s.restore("b", &out).unwrap();
    same(&b, &out);
    // Deleting b drops the shared chunks to 1 and keeps them: a still restores byte for byte.
    assert!(s.delete("b").unwrap());
    for h in &common {
        assert_eq!(s.refcount(h).unwrap(), Some(1));
        assert!(s.chunk_path(h).exists(), "shared chunk {h} kept for a");
    }
    refcounts_exact(&s);
    let out = d.path().join("a.out");
    s.restore("a", &out).unwrap();
    same(&a, &out);
    // The same with `replace`: the new manifest's chunks are committed and the old one's collected.
    let a2 = mk("a2", 73);
    let mut o = opts("a");
    o.replace = true;
    FAIL_MANIFEST_DIR_FSYNC.with(|f| f.set(true));
    s.save(&a2, &o).unwrap();
    refcounts_exact(&s);
    let out = d.path().join("a2.out");
    s.restore("a", &out).unwrap();
    same(&a2, &out);
}

/// m-A: a poisoned store collects nothing, so eviction must stop instead of deleting every unpinned warm base.
#[test]
fn eviction_stops_while_the_store_is_poisoned() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    for (i, n) in ["x", "y", "z"].iter().enumerate() {
        let p = d.path().join(n);
        disk(&p, 16 * MIB, &[(0, noise(MIB as usize, 80 + i as u64))]);
        s.save(&p, &opts(n)).unwrap();
    }
    let used = s.used_bytes();
    s.poisoned.store(true, Ordering::SeqCst);
    assert!(s.evict_to(0, &[]).unwrap().is_empty(), "nothing evicted");
    assert_eq!(s.count().unwrap(), 3);
    assert_eq!(s.used_bytes(), used);
    for n in ["x", "y", "z"] {
        assert!(s.root().join(format!("manifests/{n}.json")).exists());
    }
    // Once the refcounts are trusted again, eviction works as before.
    s.poisoned.store(false, Ordering::SeqCst);
    assert_eq!(s.evict_to(0, &[]).unwrap().len(), 3);
    assert_eq!(s.used_bytes(), 0);
}

/// m-D: a restore that pins the name after a replacing save has chunked (and checked the pin at its start) is
/// still caught by the commit-time re-check: `Busy`, the pinned manifest untouched, and the save's own chunks gone.
#[test]
fn a_pin_taken_after_chunking_makes_the_replacing_commit_busy() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(MIB as usize, 90))]);
    s.save(&a, &opts("w")).unwrap();
    let before = chunk_files(&s);
    let slot: std::rc::Rc<std::cell::RefCell<Option<PinnedManifest>>> = Default::default();
    {
        let (slot, s) = (slot.clone(), s.clone());
        BEFORE_COMMIT.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                assert!(!s.is_name_pinned("w"), "not pinned when the save started");
                *slot.borrow_mut() = Some(s.pin_manifest("w").unwrap());
            }))
        });
    }
    let b = d.path().join("b");
    disk(&b, 8 * MIB, &[(0, noise(MIB as usize, 91))]);
    let mut o = opts("w");
    o.replace = true;
    let e = s.save(&b, &o).unwrap_err();
    assert!(matches!(e, SnapError::Busy(_)), "{e}");
    let pm = slot.borrow_mut().take().expect("the hook ran");
    assert_eq!(chunk_files(&s), before, "the failed save collected what it wrote");
    let out = d.path().join("w.out");
    s.restore_manifest(&pm, &out).unwrap();
    same(&a, &out);
    refcounts_exact(&s);
    drop(pm);
    assert_eq!(s.pinned_chunks(), 0);
    s.save(&b, &o).unwrap();
    refcounts_exact(&s);
}

/// #71 m-G: a store poisoned while a collection runs keeps every candidate it had not reached yet.
#[test]
fn a_collection_stops_once_the_store_is_poisoned_mid_loop() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let p = d.path().join("m");
    disk(&p, 16 * MIB, &[(0, noise(2 * MIB as usize, 91))]);
    s.save(&p, &opts("m")).unwrap();
    let before = chunk_files(&s).len();
    assert!(before >= 4, "{before} chunks");
    let s2 = s.clone();
    DURING_COLLECT.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |i| {
            if i == 1 {
                // Another thread's failed commit, between this collection's first and second candidate.
                s2.poisoned.store(true, Ordering::SeqCst);
            }
        }))
    });
    assert!(s.delete("m").unwrap());
    DURING_COLLECT.with(|h| *h.borrow_mut() = None);
    let after = chunk_files(&s).len();
    assert_eq!(
        after,
        before - 1,
        "only the candidate before the poisoning was collected"
    );
    // The next open rebuilds the refcounts and the sweep collects the rest.
    s.poisoned.store(false, Ordering::SeqCst);
    drop(s);
    let s = Store::open(&d.path().join("cold")).unwrap();
    s.gc().unwrap();
    assert!(chunk_files(&s).is_empty());
}

/// `commit_guard`: a refusal leaves nothing behind; what it returns is held until the name is there.
#[test]
fn the_commit_guard_refuses_or_is_held_through_the_commit() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(MIB as usize, 95))]);
    let refuse = || Err::<Box<dyn std::any::Any>, _>(SnapError::Busy("taken".into()));
    let mut o = opts("w");
    o.commit_guard = Some(&refuse);
    assert_eq!(s.save(&a, &o).unwrap_err(), SnapError::Busy("taken".into()));
    assert!(s.get("w").unwrap().is_none());
    assert_eq!(chunk_files(&s).len(), 0, "the refused save collected its chunks");

    struct Held(Arc<Store>, Arc<Mutex<Vec<bool>>>);
    impl Drop for Held {
        fn drop(&mut self) {
            let there = self.0.get("w").unwrap().is_some();
            self.1.lock().unwrap().push(there);
        }
    }
    let log: Arc<Mutex<Vec<bool>>> = Default::default();
    let hold = || Ok::<Box<dyn std::any::Any>, _>(Box::new(Held(s.clone(), log.clone())));
    o.commit_guard = Some(&hold);
    s.save(&a, &o).unwrap();
    assert_eq!(*log.lock().unwrap(), [true], "let go before the commit");
}

/// What the disk carries is in the manifest, as it was given; one from before says nothing, and still opens.
#[test]
fn scrub_targets_stay_with_the_warm_base() {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(&d.path().join("cold")).unwrap();
    let a = d.path().join("a");
    disk(&a, 8 * MIB, &[(0, noise(MIB as usize, 96))]);
    let mut o = opts("w");
    o.scrub_targets = ScrubTargets {
        homes: vec!["/var/app_home".into()],
        cred_paths: vec!["/usr/local/cargo/credentials.toml".into()],
        cred_table_version: 7,
    };
    s.save(&a, &o).unwrap();
    s.save(&a, &opts("plain")).unwrap();
    let text = |n: &str| fs::read_to_string(s.manifest_path(n)).unwrap();
    assert!(!text("plain").contains("scrub_targets"), "as it always was");
    assert!(s.read_manifest("plain").unwrap().scrub_targets.is_empty());
    drop(s);
    let s = Store::open(&d.path().join("cold")).unwrap();
    assert_eq!(s.read_manifest("w").unwrap().scrub_targets, o.scrub_targets);
    assert_eq!(
        s.pin_manifest("w").unwrap().manifest.scrub_targets,
        o.scrub_targets
    );
    // One written without the version still opens, and does not claim one.
    let p = s.manifest_path("w");
    let old = fs::read_to_string(&p)
        .unwrap()
        .replace(r#","cred_table_version":7"#, "");
    assert!(!old.contains("cred_table_version"), "{old}");
    fs::write(&p, old).unwrap();
    let t = s.read_manifest("w").unwrap().scrub_targets;
    assert_eq!((t.homes, t.cred_table_version), (o.scrub_targets.homes, 0));
}
