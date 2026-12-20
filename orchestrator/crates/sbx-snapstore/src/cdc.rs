//! Deterministic FastCDC (2020, normalized chunking level 1).
//!
//! The gear table is generated at compile time from a fixed SplitMix64 seed, so chunk boundaries depend only on the
//! bytes, the three sizes and this file: never on a crate version, the platform or the run. A cut point depends only
//! on `data[..min(len, max)]`, which lets a streaming caller cut as soon as it holds `max` bytes.

/// Smallest, average and largest chunk (16 / 64 / 256 KiB).
pub const MIN_SIZE: usize = 16 * 1024;
pub const AVG_SIZE: usize = 64 * 1024;
pub const MAX_SIZE: usize = 256 * 1024;

const fn splitmix64(state: u64) -> (u64, u64) {
    let s = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (s, z ^ (z >> 31))
}

const fn gear_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    // "sbx-snap" in ASCII: the seed is part of the on-disk format (chunk boundaries) and must never change.
    let mut state = 0x7362_782d_736e_6170u64;
    let mut i = 0;
    while i < 256 {
        let (s, v) = splitmix64(state);
        state = s;
        t[i] = v;
        i += 1;
    }
    t
}

pub static GEAR: [u64; 256] = gear_table();

/// `bits` one-bits in the top of a u64: with a left-shifting gear hash the top bits depend on the last 64 bytes, so
/// the effective window is 64 bytes, not `bits`.
const fn top_mask(bits: u32) -> u64 {
    ((1u64 << bits) - 1) << (64 - bits)
}

#[derive(Clone, Copy, Debug)]
pub struct Chunker {
    min: usize,
    avg: usize,
    max: usize,
    mask_s: u64,
    mask_l: u64,
}

impl Default for Chunker {
    fn default() -> Self {
        Chunker::new(MIN_SIZE, AVG_SIZE, MAX_SIZE)
    }
}

impl Chunker {
    /// `avg` must be a power of two with `min < avg < max`.
    pub fn new(min: usize, avg: usize, max: usize) -> Chunker {
        assert!(avg.is_power_of_two() && min < avg && avg < max && min >= 64);
        let bits = avg.trailing_zeros();
        Chunker {
            min,
            avg,
            max,
            mask_s: top_mask(bits + 1),
            mask_l: top_mask(bits - 1),
        }
    }

    pub fn max_size(&self) -> usize {
        self.max
    }

    /// Length of the first chunk of `data` (`1..=min(data.len(), max)`; `data.len()` when it is at most `min`).
    pub fn cut(&self, data: &[u8]) -> usize {
        let n = data.len();
        if n <= self.min {
            return n;
        }
        let n = n.min(self.max);
        let normal = self.avg.min(n);
        let mut fp: u64 = 0;
        let mut i = self.min;
        while i < normal {
            fp = (fp << 1).wrapping_add(GEAR[data[i] as usize]);
            if fp & self.mask_s == 0 {
                return i + 1;
            }
            i += 1;
        }
        while i < n {
            fp = (fp << 1).wrapping_add(GEAR[data[i] as usize]);
            if fp & self.mask_l == 0 {
                return i + 1;
            }
            i += 1;
        }
        n
    }

    /// Every chunk length of `data`, cut as one stream.
    pub fn split(&self, mut data: &[u8]) -> Vec<usize> {
        let mut v = vec![];
        while !data.is_empty() {
            let c = self.cut(data);
            v.push(c);
            data = &data[c..];
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            let (ns, x) = splitmix64(s);
            s = ns;
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.truncate(n);
        v
    }

    #[test]
    fn gear_table_is_fixed() {
        // Changing the table changes every chunk boundary: old snapshots would stop deduplicating.
        // Pinned from an independent implementation (Python) of the same SplitMix64 seed.
        assert_eq!(GEAR[0], 0x5209_8917_a699_6112);
        assert_eq!(GEAR[1], 0x5f80_4bc7_2c82_6107);
        assert_eq!(GEAR[255], 0x2685_15db_5017_7e05);
        let distinct: std::collections::HashSet<u64> = GEAR.iter().copied().collect();
        assert_eq!(distinct.len(), 256);
        assert_eq!(gear_table(), GEAR);
    }

    #[test]
    fn sizes_are_bounded_and_average_is_near_target() {
        let c = Chunker::default();
        let data = noise(32 << 20, 1);
        let parts = c.split(&data);
        assert_eq!(parts.iter().sum::<usize>(), data.len());
        for p in &parts[..parts.len() - 1] {
            assert!((MIN_SIZE..=MAX_SIZE).contains(p), "{p}");
        }
        let avg = data.len() / parts.len();
        assert!(
            (AVG_SIZE / 2..=AVG_SIZE * 2).contains(&avg),
            "average chunk {avg}"
        );
        // Deterministic.
        assert_eq!(parts, c.split(&data));
    }

    #[test]
    fn boundaries_resynchronise_after_an_insert() {
        let c = Chunker::default();
        let a = noise(8 << 20, 7);
        let mut b = a.clone();
        b.splice(1_000_000..1_000_000, noise(1234, 99));
        let cuts = |d: &[u8]| {
            let mut off = 0;
            c.split(d)
                .into_iter()
                .map(|l| {
                    off += l;
                    off
                })
                .collect::<Vec<_>>()
        };
        let (ca, cb) = (cuts(&a), cuts(&b));
        let tail_a: std::collections::HashSet<usize> =
            ca.iter().filter(|&&o| o > 2_000_000).copied().collect();
        let shared = cb
            .iter()
            .filter(|&&o| o > 2_000_000 && tail_a.contains(&(o - 1234)))
            .count();
        assert!(
            shared * 10 >= tail_a.len() * 9,
            "{shared} of {} boundaries survived",
            tail_a.len()
        );
    }

    #[test]
    fn cut_only_looks_at_the_first_max_bytes() {
        let c = Chunker::default();
        let data = noise(MAX_SIZE * 3, 3);
        let first = c.cut(&data);
        assert_eq!(c.cut(&data[..MAX_SIZE]), first);
        assert_eq!(c.cut(&data[..10]), 10);
        assert_eq!(c.cut(&[]), 0);
        // All zeros never match either mask (checked against the Python model): cut at max.
        assert_eq!(c.cut(&vec![0u8; MAX_SIZE * 2]), MAX_SIZE);
    }
}
