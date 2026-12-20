//! A tar archive unpacked under one folder, and nowhere else (`hsbx cp` downloads).
//!
//! An entry named with `..` or from `/` stops the unpacking. A symbolic
//! link whose target leaves the folder is not made, and nothing is ever
//! written through a link: each folder on the way must be a real folder.
//! Hard links and devices are left out. The data of all entries and the
//! number of headers are bounded, so a hostile archive cannot fill the disk
//! or the inode table. An archive that ends without its end-of-archive
//! block is refused as cut short, and modes are applied without the
//! group/other write bits (as a umask of `022` would).

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// What was unpacked.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unpacked {
    /// The bytes of the files written.
    pub bytes: u64,
    pub files: u64,
    /// Entries left out: links that leave the folder, hard links, devices.
    pub skipped: u64,
    /// Every entry the archive holds (metadata headers aside), `.` and the skipped ones included.
    pub entries: u64,
    /// The name of the first entry, when it is not `.`.
    pub first: Option<PathBuf>,
}

/// Why an archive was not unpacked whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UntarError {
    /// An entry would land outside the folder.
    Unsafe(String),
    /// The archive is not a tar archive, or is cut short.
    Broken(String),
    /// The folder could not be written.
    Io(String),
    /// The archive unpacks to more than is allowed.
    TooLarge(String),
}

impl std::fmt::Display for UntarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UntarError::Unsafe(why) => write!(f, "the archive is unsafe: {why}"),
            UntarError::Broken(why) => write!(f, "the archive is broken: {why}"),
            UntarError::Io(why) => write!(f, "{why}"),
            UntarError::TooLarge(why) => write!(f, "the archive is too large: {why}"),
        }
    }
}

fn io_err(what: &str, path: &Path, err: io::Error) -> UntarError {
    UntarError::Io(format!("{what} {}: {err}", path.display()))
}

/// The relative path an entry names, made of plain names alone.
pub fn safe_relative(name: &str) -> Result<Option<PathBuf>, UntarError> {
    if name.starts_with('/') {
        return Err(UntarError::Unsafe(format!("`{name}` is an absolute path")));
    }
    if name.contains('\0') {
        return Err(UntarError::Unsafe("a name holds NUL".into()));
    }
    let mut out = PathBuf::new();
    for part in Path::new(name).components() {
        match part {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir => return Err(UntarError::Unsafe(format!("`{name}` climbs out with `..`"))),
            Component::RootDir | Component::Prefix(_) => {
                return Err(UntarError::Unsafe(format!("`{name}` is an absolute path")))
            }
        }
    }
    Ok(if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    })
}

/// Whether a link at `at` (relative to the folder) pointing to `target`
/// stays inside the folder. `..` may only lead the target: past a name,
/// that name could itself be a link, and its `..` would go where it went.
/// (`hsbx cp` checks a lone link again where it finally lands.)
pub fn link_stays(at: &Path, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') {
        return false;
    }
    let mut depth = at.parent().map(|p| p.iter().count()).unwrap_or(0);
    let mut named = false;
    for part in Path::new(target).components() {
        match part {
            Component::Normal(_) => named = true,
            Component::CurDir => {}
            Component::ParentDir if named => return false,
            Component::ParentDir => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// Makes every folder from `root` down to `rel` (included), refusing any
/// step that is not a real folder.
fn real_dirs(root: &Path, rel: &Path) -> Result<(), UntarError> {
    let mut at = root.to_path_buf();
    for part in rel.iter() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(UntarError::Unsafe(format!(
                    "`{}` is a link: nothing is written through it",
                    rel.display()
                )))
            }
            Ok(_) => {
                return Err(UntarError::Io(format!(
                    "{} is in the way: it is not a folder",
                    at.display()
                )))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&at).map_err(|err| io_err("could not make", &at, err))?
            }
            Err(err) => return Err(io_err("could not read", &at, err)),
        }
    }
    Ok(())
}

/// The leaf `rel` may be replaced: absent, or a plain file (never a link
/// or a folder).
fn leaf_free(root: &Path, rel: &Path) -> Result<PathBuf, UntarError> {
    if let Some(parent) = rel.parent() {
        real_dirs(root, parent)?;
    }
    let at = root.join(rel);
    match std::fs::symlink_metadata(&at) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::remove_file(&at).map_err(|err| io_err("could not replace", &at, err))?;
        }
        Ok(meta) if meta.file_type().is_dir() => {
            return Err(UntarError::Io(format!(
                "{} is a folder: a file cannot replace it",
                at.display()
            )))
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err("could not read", &at, err)),
    }
    Ok(at)
}

fn octal(field: &[u8]) -> Result<u64, UntarError> {
    // Base-256, for sizes past what eleven octal digits hold.
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut n: u64 = u64::from(field[0] & 0x7f);
        for b in &field[1..] {
            n = n
                .checked_mul(256)
                .and_then(|n| n.checked_add(u64::from(*b)))
                .ok_or_else(|| UntarError::Broken("a number too large".into()))?;
        }
        return Ok(n);
    }
    let text: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as char)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).map_err(|_| UntarError::Broken(format!("`{text}` is not an octal number")))
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn read_block(from: &mut impl Read, block: &mut [u8; 512]) -> Result<bool, UntarError> {
    let mut got = 0;
    while got < 512 {
        match from.read(&mut block[got..]) {
            Ok(0) if got == 0 => return Ok(false),
            Ok(0) => return Err(UntarError::Broken("cut short inside a header".into())),
            Ok(n) => got += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(UntarError::Broken(err.to_string())),
        }
    }
    Ok(true)
}

fn read_exact(from: &mut impl Read, size: u64, most: u64) -> Result<Vec<u8>, UntarError> {
    if size > most {
        return Err(UntarError::Broken(format!("a header of {size} bytes")));
    }
    let mut data = vec![0; size as usize];
    from.read_exact(&mut data)
        .map_err(|_| UntarError::Broken("cut short".into()))?;
    skip(from, pad(size))?;
    Ok(data)
}

fn pad(size: u64) -> u64 {
    (512 - size % 512) % 512
}

fn skip(from: &mut impl Read, n: u64) -> Result<(), UntarError> {
    let copied =
        io::copy(&mut from.take(n), &mut io::sink()).map_err(|err| UntarError::Broken(err.to_string()))?;
    if copied != n {
        return Err(UntarError::Broken("cut short".into()));
    }
    Ok(())
}

/// `path`, `linkpath` and `size` from a pax header.
fn pax(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(space) = rest.iter().position(|b| *b == b' ') else {
            break;
        };
        let Ok(len) = std::str::from_utf8(&rest[..space]).unwrap_or("").parse::<usize>() else {
            break;
        };
        if len <= space || len > rest.len() {
            break;
        }
        let record = &rest[space + 1..len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|b| *b == b'=') {
            out.push((
                String::from_utf8_lossy(&record[..eq]).into_owned(),
                String::from_utf8_lossy(&record[eq + 1..]).into_owned(),
            ));
        }
        rest = &rest[len..];
    }
    out
}

/// The most an archive may unpack to by default: the data of all its entries (home-sandboxd's own
/// `SBX_SYNC_MAX_BYTES` default, so any sync the daemon sends fits).
pub const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// The most entries (headers) an archive may hold.
pub const MAX_ENTRIES: u64 = 500_000;

/// `size` and the padding after it, or an error past `u64`.
fn padded(size: u64) -> Result<u64, UntarError> {
    size.checked_add(pad(size))
        .ok_or_else(|| UntarError::Broken(format!("an entry of {size} bytes")))
}

/// Unpacks the tar archive `from` under `root`, which must exist: `max_bytes` bounds the data of every entry read
/// (written or skipped), `max_entries` the headers.
pub fn unpack(
    from: impl Read,
    root: &Path,
    max_bytes: u64,
    max_entries: u64,
) -> Result<Unpacked, UntarError> {
    let mut from = from;
    let mut done = Unpacked::default();
    let (mut long_name, mut long_link, mut pax_size): (Option<String>, Option<String>, Option<u64>) =
        (None, None, None);
    let (mut entries, mut read): (u64, u64) = (0, 0);
    let mut block = [0u8; 512];
    // Whether any header was read: an archive that holds something must end with its zero block.
    let mut started = false;
    // Every entry's data, counted before it is read.
    let mut take = |size: u64| -> Result<(), UntarError> {
        read = read
            .checked_add(padded(size)?)
            .filter(|r| *r <= max_bytes)
            .ok_or_else(|| UntarError::TooLarge(format!("it unpacks to more than {max_bytes} bytes")))?;
        Ok(())
    };
    loop {
        if !read_block(&mut from, &mut block)? {
            // A stream cut at a block boundary would otherwise read as a whole, smaller archive (#664 P2-9). An
            // empty stream stays an empty archive.
            if started {
                return Err(UntarError::Broken("cut short: no end-of-archive block".into()));
            }
            break;
        }
        if block.iter().all(|b| *b == 0) {
            break;
        }
        started = true;
        entries += 1;
        if entries > max_entries {
            return Err(UntarError::TooLarge(format!(
                "it holds more than {max_entries} entries"
            )));
        }
        let sum = octal(&block[148..156])?;
        let counted: u64 = block
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if sum != counted {
            return Err(UntarError::Broken("a header's checksum does not match".into()));
        }
        let kind = block[156];
        // A metadata header's own size: a pax `size` is for the entry it
        // describes, never for a header between them.
        let header_size = octal(&block[124..136])?;
        match kind {
            // GNU long names and links, and pax headers, name what follows.
            b'L' => {
                take(header_size)?;
                long_name = Some(text(&read_exact(&mut from, header_size, 1 << 20)?));
                continue;
            }
            b'K' => {
                take(header_size)?;
                long_link = Some(text(&read_exact(&mut from, header_size, 1 << 20)?));
                continue;
            }
            b'x' => {
                take(header_size)?;
                for (key, value) in pax(&read_exact(&mut from, header_size, 1 << 20)?) {
                    match key.as_str() {
                        "path" => long_name = Some(value),
                        "linkpath" => long_link = Some(value),
                        "size" => {
                            pax_size = Some(
                                value
                                    .parse()
                                    .map_err(|_| UntarError::Broken(format!("a pax size `{value}`")))?,
                            )
                        }
                        _ => {}
                    }
                }
                continue;
            }
            b'g' => {
                take(header_size)?;
                skip(&mut from, padded(header_size)?)?;
                continue;
            }
            _ => {}
        }
        let size = pax_size.take().unwrap_or(header_size);
        take(size)?;
        // POSIX ustar alone has a name prefix there; GNU (`ustar  `) keeps
        // other fields in it.
        let mut name = text(&block[0..100]);
        if &block[257..263] == b"ustar\0" {
            let prefix = text(&block[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        if let Some(long) = long_name.take() {
            name = long;
        }
        let mut link = text(&block[157..257]);
        if let Some(long) = long_link.take() {
            link = long;
        }
        let rel = safe_relative(&name)?;
        done.entries += 1;
        if done.entries == 1 {
            done.first = rel.clone();
        }
        // Never group- or world-writable (#664 M7): the archive's mode bits are the guest's, not this user's choice.
        let mode = octal(&block[100..108]).unwrap_or(0o644) as u32 & 0o777 & !0o022;
        match (kind, rel) {
            (b'0' | 0 | b'7', Some(rel)) => {
                let at = leaf_free(root, &rel)?;
                write_file(&mut from, &at, size, mode, &name)?;
                skip(&mut from, pad(size))?;
                done.bytes += size;
                done.files += 1;
            }
            (b'5', Some(rel)) => {
                real_dirs(root, &rel)?;
                skip(&mut from, padded(size)?)?;
            }
            (b'2', Some(rel)) if link_stays(&rel, &link) => {
                let at = leaf_free(root, &rel)?;
                make_link(&link, &at)?;
                skip(&mut from, padded(size)?)?;
            }
            _ => {
                if kind != b'5' {
                    done.skipped += 1;
                }
                skip(&mut from, padded(size)?)?;
            }
        }
    }
    Ok(done)
}

/// Writes `size` bytes of `from` to a new file beside `at`, then moves it
/// over `at`: a file already there (a hard link to one elsewhere too) is
/// replaced, never written into.
fn write_file(from: &mut impl Read, at: &Path, size: u64, mode: u32, name: &str) -> Result<(), UntarError> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = at.parent().unwrap_or(Path::new("."));
    let (tmp, mut file) = loop {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".hsbx-untar-{}-{n}.tmp", std::process::id()));
        // `create_new`: never through a link or into a file already there.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => break (tmp, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(io_err("could not write", &tmp, err)),
        }
    };
    let written = (|| {
        let copied = io::copy(&mut Read::take(&mut *from, size), &mut file)
            .map_err(|err| io_err("could not write", at, err))?;
        if copied != size {
            return Err(UntarError::Broken(format!("`{name}` is cut short")));
        }
        drop(file);
        set_mode(&tmp, mode);
        std::fs::rename(&tmp, at).map_err(|err| io_err("could not write", at, err))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(unix)]
fn set_mode(at: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode | 0o600));
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

#[cfg(unix)]
fn make_link(target: &str, at: &Path) -> Result<(), UntarError> {
    std::os::unix::fs::symlink(target, at).map_err(|err| io_err("could not link", at, err))
}

#[cfg(not(unix))]
fn make_link(_: &str, _: &Path) -> Result<(), UntarError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_plain_and_relative() {
        assert_eq!(safe_relative("./a/b").unwrap(), Some(PathBuf::from("a/b")));
        assert_eq!(safe_relative("./").unwrap(), None);
        assert!(matches!(safe_relative("../x"), Err(UntarError::Unsafe(_))));
        assert!(matches!(safe_relative("a/../../x"), Err(UntarError::Unsafe(_))));
        assert!(matches!(safe_relative("/etc/passwd"), Err(UntarError::Unsafe(_))));
    }

    #[test]
    fn links_stay_inside() {
        assert!(link_stays(Path::new("a/b"), "c"));
        assert!(link_stays(Path::new("a/b"), "../c"));
        assert!(!link_stays(Path::new("a/b"), "../../c"));
        assert!(!link_stays(Path::new("b"), "/etc"));
        assert!(!link_stays(Path::new("b"), ""));
        // Past a name, `..` could follow a link out.
        assert!(!link_stays(Path::new("a/b"), "l/../.."));
        assert!(!link_stays(Path::new("a/b"), "l/.."));
    }

    #[test]
    fn octal_and_base256() {
        assert_eq!(octal(b"0000644\0").unwrap(), 0o644);
        assert_eq!(octal(b"\0\0\0").unwrap(), 0);
        assert_eq!(octal(&[0x80, 0, 0, 1, 0]).unwrap(), 256);
    }

    /// A header: `magic` at 257, `size_field` as the 12 bytes at 124.
    fn header(name: &str, kind: u8, size_field: &[u8; 12], magic: &[u8; 8], prefix_area: &[u8]) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..136].copy_from_slice(size_field);
        h[156] = kind;
        h[257..265].copy_from_slice(magic);
        h[345..345 + prefix_area.len()].copy_from_slice(prefix_area);
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        h
    }

    fn size_field(n: usize) -> [u8; 12] {
        let mut f = [0u8; 12];
        f[..11].copy_from_slice(format!("{n:011o}").as_bytes());
        f
    }

    const USTAR: &[u8; 8] = b"ustar\x0000";
    const GNU: &[u8; 8] = b"ustar  \0";

    fn push(tar: &mut Vec<u8>, h: [u8; 512], data: &[u8]) {
        tar.extend_from_slice(&h);
        tar.extend_from_slice(data);
        tar.resize(tar.len() + (512 - data.len() % 512) % 512, 0);
    }

    fn file(tar: &mut Vec<u8>, name: &str, data: &[u8]) {
        push(tar, header(name, b'0', &size_field(data.len()), USTAR, b""), data);
    }

    fn end(mut tar: Vec<u8>) -> Vec<u8> {
        tar.resize(tar.len() + 1024, 0);
        tar
    }

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hsbx-untar-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_byte_cap_stops_it() {
        let root = scratch("bytes");
        let mut tar = Vec::new();
        file(&mut tar, "a", &[b'x'; 600]);
        let tar = end(tar);
        assert!(matches!(
            unpack(&tar[..], &root, 1000, 10),
            Err(UntarError::TooLarge(_))
        ));
        // Within the cap it unpacks.
        assert_eq!(unpack(&tar[..], &root, 1024, 10).unwrap().bytes, 600);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_entry_cap_stops_it() {
        let root = scratch("entries");
        let mut tar = Vec::new();
        for name in ["a", "b", "c"] {
            file(&mut tar, name, b"1");
        }
        let tar = end(tar);
        assert!(matches!(
            unpack(&tar[..], &root, 1 << 20, 2),
            Err(UntarError::TooLarge(_))
        ));
        assert_eq!(unpack(&tar[..], &root, 1 << 20, 3).unwrap().files, 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_size_near_u64_max_is_refused_not_overflowed() {
        let root = scratch("overflow");
        // Base-256: u64::MAX, whose padding would overflow.
        let mut field = [0u8; 12];
        field[0] = 0x80;
        field[4..].fill(0xff);
        for kind in *b"30g" {
            let mut tar = Vec::new();
            push(&mut tar, header("dev", kind, &field, USTAR, b""), b"");
            let tar = end(tar);
            assert!(unpack(&tar[..], &root, u64::MAX, 10).is_err(), "kind {kind}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_linked_file_is_replaced_not_written_into() {
        let base = scratch("hardlink");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("outside"), b"keep me").unwrap();
        std::fs::hard_link(base.join("outside"), root.join("f")).unwrap();
        let mut tar = Vec::new();
        file(&mut tar, "f", b"new");
        let tar = end(tar);
        unpack(&tar[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        assert_eq!(std::fs::read(base.join("outside")).unwrap(), b"keep me");
        assert_eq!(std::fs::read(root.join("f")).unwrap(), b"new");
        // No temporary file is left beside it.
        let left: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("f")]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_gnu_header_has_no_prefix() {
        let root = scratch("gnu");
        let mut tar = Vec::new();
        // GNU keeps times there; they are not a folder.
        push(
            &mut tar,
            header("plain.txt", b'0', &size_field(2), GNU, b"12345670123"),
            b"hi",
        );
        // POSIX ustar's prefix is applied.
        push(
            &mut tar,
            header("in.txt", b'0', &size_field(2), USTAR, b"pre"),
            b"ok",
        );
        let tar = end(tar);
        unpack(&tar[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        assert_eq!(std::fs::read(root.join("plain.txt")).unwrap(), b"hi");
        assert_eq!(std::fs::read(root.join("pre/in.txt")).unwrap(), b"ok");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pax_size_waits_for_its_entry_past_a_gnu_long_name() {
        let root = scratch("pax");
        let mut tar = Vec::new();
        let record = b"10 size=5\n";
        push(
            &mut tar,
            header("pax", b'x', &size_field(record.len()), USTAR, b""),
            record,
        );
        let long = b"a/long/name.txt\0";
        push(
            &mut tar,
            header("././@LongLink", b'L', &size_field(long.len()), GNU, b""),
            long,
        );
        // The header's own size says 0: the pax size is the one that counts.
        push(
            &mut tar,
            header("short", b'0', &size_field(0), GNU, b""),
            b"hello",
        );
        let tar = end(tar);
        let done = unpack(&tar[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        assert_eq!((done.files, done.bytes), (1, 5));
        assert_eq!(std::fs::read(root.join("a/long/name.txt")).unwrap(), b"hello");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_archive_without_its_end_block_is_cut_short() {
        // #664 P2-9: cut at a block boundary, after a whole entry.
        let root = scratch("noeof");
        let mut tar = Vec::new();
        file(&mut tar, "a", b"one");
        file(&mut tar, "b", b"two");
        assert!(matches!(
            unpack(&tar[..], &root, MAX_BYTES, MAX_ENTRIES),
            Err(UntarError::Broken(m)) if m.contains("end-of-archive")
        ));
        // Cut inside an entry's data, too.
        assert!(matches!(
            unpack(&tar[..700], &root, MAX_BYTES, MAX_ENTRIES),
            Err(UntarError::Broken(_))
        ));
        // With it, whole; one zero block is enough; an empty stream is an empty archive.
        let mut one = tar.clone();
        one.resize(one.len() + 512, 0);
        let done = unpack(&one[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        assert_eq!(
            (done.files, done.entries, done.first),
            (2, 2, Some(PathBuf::from("a")))
        );
        assert_eq!(
            unpack(&b""[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap(),
            Unpacked::default()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_first_entry_is_named_and_entries_counted() {
        let root = scratch("first");
        let mut tar = Vec::new();
        push(&mut tar, header("./", b'5', &size_field(0), USTAR, b""), b"");
        file(&mut tar, "./x", b"1");
        let done = unpack(&end(tar)[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        assert_eq!((done.entries, done.first, done.files), (2, None, 1));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn modes_lose_group_and_world_write() {
        use std::os::unix::fs::PermissionsExt;
        // #664 M7: 0777 in the archive is 0755 here.
        let root = scratch("modes");
        let mut h = header("w", b'0', &size_field(1), USTAR, b"");
        h[100..107].copy_from_slice(b"0000777");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut tar = Vec::new();
        push(&mut tar, h, b"x");
        unpack(&end(tar)[..], &root, MAX_BYTES, MAX_ENTRIES).unwrap();
        let mode = std::fs::metadata(root.join("w")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pax_records() {
        let data = b"19 path=a/long/one\n17 size=12345678\n";
        let got = pax(data);
        assert_eq!(
            got,
            vec![
                ("path".into(), "a/long/one".into()),
                ("size".into(), "12345678".into())
            ]
        );
    }
}
