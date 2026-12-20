//! Sparse-aware reading: only the file's data extents (`SEEK_DATA`/`SEEK_HOLE`) are read, and every all-zero
//! 4 KiB block (aligned to the file offset) inside them is reported as hole too. What comes out is an ordered stream
//! of `Hole(len)` and `Data(bytes)` events covering the file exactly once, with adjacent holes merged.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

pub const BLOCK: usize = 4096;
const READ: usize = 4 << 20;

pub enum Event<'a> {
    Hole(u64),
    Data(&'a [u8]),
}

/// Data extents `[start, end)` of `f` (one extent covering everything when the file system cannot say).
pub fn data_extents(f: &File, len: u64) -> io::Result<Vec<(u64, u64)>> {
    let fd = f.as_raw_fd();
    let mut out = vec![];
    let mut off: u64 = 0;
    while off < len {
        // SAFETY: lseek on an open fd has no memory effects.
        let d = unsafe { libc::lseek(fd, off as libc::off_t, libc::SEEK_DATA) };
        if d < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ENXIO) => break, // only a hole after `off`
                Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) if out.is_empty() => return Ok(vec![(0, len)]),
                _ => return Err(e),
            }
        }
        let d = d as u64;
        if d >= len {
            break;
        }
        // SAFETY: as above.
        let h = unsafe { libc::lseek(fd, d as libc::off_t, libc::SEEK_HOLE) };
        let h = if h < 0 { len } else { (h as u64).min(len) };
        if h <= d {
            break;
        }
        out.push((d, h));
        off = h;
    }
    Ok(out)
}

fn is_zero(b: &[u8]) -> bool {
    // SAFETY: every bit pattern is a valid u64; align_to only reinterprets the aligned middle.
    let (pre, mid, post) = unsafe { b.align_to::<u64>() };
    pre.iter().all(|&x| x == 0) && mid.iter().all(|&x| x == 0) && post.iter().all(|&x| x == 0)
}

/// Walk `f` (`len` bytes) and feed `sink` the events in order. Returns the number of non-hole bytes.
pub fn scan<F>(f: &File, len: u64, mut sink: F) -> io::Result<u64>
where
    F: FnMut(Event<'_>) -> io::Result<()>,
{
    let mut hole: u64 = 0;
    let mut cursor: u64 = 0;
    let mut data_bytes: u64 = 0;
    let mut buf = vec![0u8; READ];
    for (start, end) in data_extents(f, len)? {
        hole += start - cursor;
        let mut off = start;
        while off < end {
            let want = ((end - off) as usize).min(READ);
            let got = &mut buf[..want];
            f.read_exact_at(got, off)?;
            // Classify 4 KiB blocks aligned to the file offset.
            let mut i = 0usize;
            let mut run: Option<usize> = None;
            while i < want {
                let abs = off + i as u64;
                let next_aligned = ((abs / BLOCK as u64) + 1) * BLOCK as u64;
                let j = (i + (next_aligned - abs) as usize).min(want);
                if is_zero(&got[i..j]) {
                    if let Some(r) = run.take() {
                        sink(Event::Data(&got[r..i]))?;
                        data_bytes += (i - r) as u64;
                    }
                    hole += (j - i) as u64;
                } else if run.is_none() {
                    if hole > 0 {
                        sink(Event::Hole(hole))?;
                        hole = 0;
                    }
                    run = Some(i);
                }
                i = j;
            }
            if let Some(r) = run {
                sink(Event::Data(&got[r..want]))?;
                data_bytes += (want - r) as u64;
            }
            off += want as u64;
        }
        cursor = end;
    }
    hole += len - cursor.min(len);
    if hole > 0 {
        sink(Event::Hole(hole))?;
    }
    Ok(data_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(f: &File, len: u64) -> (Vec<(bool, u64)>, Vec<u8>) {
        let mut ev: Vec<(bool, u64)> = vec![];
        let mut data = vec![];
        scan(f, len, |e| {
            match e {
                Event::Hole(n) => ev.push((false, n)),
                Event::Data(d) => {
                    data.extend_from_slice(d);
                    // Merge consecutive data events (a run may span reads).
                    match ev.last_mut() {
                        Some((true, n)) => *n += d.len() as u64,
                        _ => ev.push((true, d.len() as u64)),
                    }
                }
            }
            Ok(())
        })
        .unwrap();
        (ev, data)
    }

    #[test]
    fn holes_and_zero_blocks_become_holes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        let len: u64 = 64 << 20;
        f.set_len(len).unwrap();
        // data at 8 MiB: 3 blocks of 0xAB, 2 written-but-zero blocks, 1 block of 0xCD
        f.write_all_at(&[0xAB; 3 * BLOCK], 8 << 20).unwrap();
        f.write_all_at(&[0u8; 2 * BLOCK], (8 << 20) + 3 * BLOCK as u64)
            .unwrap();
        f.write_all_at(&[0xCD; BLOCK], (8 << 20) + 5 * BLOCK as u64)
            .unwrap();
        // an unaligned tail write near the end
        f.write_all_at(b"tail", len - 10).unwrap();
        let (ev, data) = events(&f, len);
        let total: u64 = ev.iter().map(|e| e.1).sum();
        assert_eq!(total, len, "{ev:?}");
        assert_eq!(
            ev[..4],
            [
                (false, 8 << 20),
                (true, 3 * BLOCK as u64),
                (false, 2 * BLOCK as u64),
                (true, BLOCK as u64)
            ]
        );
        // The block holding the unaligned tail write is data, whole.
        assert_eq!(*ev.last().unwrap(), (true, BLOCK as u64));
        assert_eq!(
            data.len() as u64,
            ev.iter().filter(|e| e.0).map(|e| e.1).sum::<u64>()
        );
        // No hole is ever emitted twice in a row.
        assert!(ev.windows(2).all(|w| w[0].0 != w[1].0));
    }

    #[test]
    fn empty_and_fully_sparse_files() {
        let d = tempfile::tempdir().unwrap();
        let f = std::fs::File::create(d.path().join("e")).unwrap();
        let f2 = std::fs::File::open(d.path().join("e")).unwrap();
        drop(f);
        assert!(events(&f2, 0).0.is_empty());
        let p = d.path().join("s");
        std::fs::File::create(&p).unwrap().set_len(1 << 30).unwrap();
        let f = std::fs::File::open(&p).unwrap();
        assert_eq!(events(&f, 1 << 30).0, [(false, 1 << 30)]);
    }
}
