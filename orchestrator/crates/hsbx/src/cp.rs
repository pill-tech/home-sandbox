//! `hsbx cp`: files between this machine and a sandbox. One side is `<ID|NAME>:<PATH>`, the other a local path.
//!
//! * Download (`ID:REMOTE LOCAL_DIR`): `POST /v1/sandboxes/{id}/sync {"path": REMOTE}` (relative to, and confined
//!   under, the guest's `/workspace`). The archive (a folder's contents, or a single file under its own name) is
//!   unpacked by [`crate::untar`] into a private (0700) staging folder inside `LOCAL_DIR` (made if missing): nothing
//!   lands outside it (`..`, absolute names and links that leave it are refused), the data and entry counts are
//!   bounded, and a body cut short fails. Only a whole, checked archive is then moved into place, and the guest does
//!   not choose where (#664 P2-9, Review 2 P2-B/P2-C, the scp CVE-2019-6111 class). For a named `REMOTE` (its last
//!   name `<name>`), whatever the archive holds lands at `LOCAL_DIR/<name>` and nowhere else:
//!   - one entry that is not a folder (a file; a link only if it still stays inside `LOCAL_DIR`) is written as
//!     `LOCAL_DIR/<name>`, the name the user asked for, whatever the guest called it. The guest names a file reached
//!     through a link after the link's target (`box:latest.log` arrives as `app-1.log`), and a hostile guest could
//!     name it `.bashrc`: either way it lands as `latest.log`. An existing file or link at `LOCAL_DIR/<name>` is
//!     replaced (the name itself, by rename(2): never written through, nor into a file another name shares), as
//!     `cp` and `scp` overwrite; an existing folder there is left alone and the copy fails.
//!   - a folder, or more than one entry (`./` and its contents too), always goes into the folder
//!     `LOCAL_DIR/<name>` (made if missing; merged into if it is a folder; a file or link there fails the copy),
//!     whether `LOCAL_DIR` was new, empty or not: `hsbx cp box:id.pub ~/.ssh` answered with `./` and
//!     `authorized_keys` makes `~/.ssh/id.pub/authorized_keys`, never `~/.ssh/authorized_keys`.
//!
//!   With no `REMOTE` (empty or `.`: the whole workspace), its contents are merged into `LOCAL_DIR` itself. Nothing
//!   here depends on what `LOCAL_DIR` already holds, so nothing reads it to decide (#664 M4).
//! * Upload (`LOCAL_SRC ID:REMOTE_DIR`): a folder's contents, or a single file under its own name, are archived
//!   (symlinks as links, never followed; devices, FIFOs and sockets left out; owner root) and unpacked in the guest by
//!   `tar -xf - -C REMOTE_DIR` (made if missing; relative to `/workspace`). The archive streams as the command's stdin
//!   over the exec WebSocket rather than as `stdin_b64` in `POST /exec`, whose request body the daemon caps (2 MiB).

use crate::fail::Fail;
use crate::http::{segment, Api};
use crate::untar;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long a sync may go silent (the daemon spools the whole archive before it answers).
const SYNC_WAIT: Duration = Duration::from_secs(1800);

/// `ID:PATH` when `s` names a sandbox side: a non-empty ID or name of `[A-Za-z0-9._-]` (starting alphanumeric)
/// before the first `:`. A local path with a `:` in it can be written `./a:b`.
pub fn remote(s: &str) -> Option<(&str, &str)> {
    let (id, path) = s.split_once(':')?;
    let first = id.chars().next()?;
    (first.is_ascii_alphanumeric()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    .then_some((id, path))
}

/// What was copied.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Copied {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
}

impl Copied {
    pub fn json(&self, direction: &str, dest: &str) -> Value {
        json!({"direction": direction, "dest": dest, "files": self.files, "bytes": self.bytes, "skipped": self.skipped})
    }
}

/// The most of a sync body read past the end-of-archive block (tar pads its last record with zeros): read only so a
/// body cut short there still fails, never unpacked.
const MAX_TRAILER: u64 = 1 << 20;

fn local_io(at: &Path, e: io::Error) -> Fail {
    Fail::general("local_io", format!("{}: {e}", at.display()))
}

/// The name a download of `path` must arrive under: the last name of a specific remote path, `None` for the whole
/// workspace (empty, `.`, or nothing but `/` and `.`).
pub fn requested_name(path: &str) -> Option<String> {
    match Path::new(path).components().next_back()? {
        std::path::Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
        _ => None,
    }
}

/// A private (0700) staging folder inside the destination folder `LOCAL_DIR`, removed with whatever is left in it
/// when this drops.
///
/// Why inside `LOCAL_DIR` (#664 M4): every result is a name in `LOCAL_DIR` (`LOCAL_DIR/<name>`, or the entries
/// themselves for the whole workspace), and rename(2) only moves between folders of one mount. A folder made in
/// `LOCAL_DIR` lives on the file system `LOCAL_DIR` resolves to (the mounted one, if `LOCAL_DIR` is itself a mount
/// point), the very one that holds those names, so moving the staged result into place never fails with `EXDEV`.
/// `LOCAL_DIR`'s parent would not do: for `hsbx cp box:x /mnt/usb` it is another file system (and often not
/// writable). Only a merge into an existing folder below `LOCAL_DIR` that is itself a mount point can still cross
/// file systems; [`move_across`] copies across those instead of leaving the tree half settled.
struct Stage {
    path: PathBuf,
    name: String,
}

impl Stage {
    fn new(root: &Path) -> Result<Stage, Fail> {
        use std::os::unix::fs::DirBuilderExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        for n in 0..100u32 {
            let name = format!(".hsbx-cp-{}-{nanos:08x}-{n}", std::process::id());
            let path = root.join(&name);
            // mkdir(2) never follows a link at the last name and fails on anything already there.
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Stage { path, name }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(local_io(&path, e)),
            }
        }
        Err(Fail::general(
            "local_io",
            format!("{}: no free staging folder name", root.display()),
        ))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // remove_dir_all never follows links below the folder it removes.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Moves `src` to `dst`, or queues a folder on both sides for [`settle`]: an absent name is renamed into place, and a
/// file or link replaces a file or link (rename(2) replaces the name itself: nothing is written through a link, or
/// into a file another name shares). A folder never replaces a file, nor a file a folder, and a link at `dst` is
/// never followed into.
fn place(src: PathBuf, dst: PathBuf, folders: &mut Vec<(PathBuf, PathBuf)>) -> Result<(), Fail> {
    let s = match std::fs::symlink_metadata(&src) {
        Ok(m) => m,
        // Left out by the unpacking (a link out of the folder, a device): nothing to move.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(local_io(&src, e)),
    };
    let d = match std::fs::symlink_metadata(&dst) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return rename_into(src, dst, &s, folders),
        Err(e) => return Err(local_io(&dst, e)),
    };
    match (s.is_dir(), d.file_type()) {
        (true, t) if t.is_dir() => folders.push((src, dst)),
        (true, t) if t.is_symlink() => {
            return Err(Fail::general(
                "unsafe_archive",
                format!("{} is a link: nothing is written through it", dst.display()),
            ))
        }
        (true, _) => {
            return Err(Fail::general(
                "local_io",
                format!("{} is in the way: it is not a folder", dst.display()),
            ))
        }
        (false, t) if t.is_dir() => {
            return Err(Fail::general(
                "local_io",
                format!("{} is a folder: a file cannot replace it", dst.display()),
            ))
        }
        (false, _) => rename_into(src, dst, &s, folders)?,
    }
    Ok(())
}

/// rename(2) `src` (described by `s`) to `dst`, or, when `dst` lies on another file system (`EXDEV`), the same move
/// by [`move_across`].
fn rename_into(
    src: PathBuf,
    dst: PathBuf,
    s: &std::fs::Metadata,
    folders: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), Fail> {
    match std::fs::rename(&src, &dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => move_across(src, dst, s, folders),
        Err(e) => Err(local_io(&dst, e)),
    }
}

/// A staged entry moved onto another file system (a mount point below the destination that a merge reaches; see
/// [`Stage`]) without rename(2). A folder is made at `dst` (absent: `place` only renames a folder onto nothing) and
/// queued, so its contents move one by one; a file or link is copied to a fresh name beside `dst` and renamed over
/// it, so `dst` is still replaced whole, never written into or through.
fn move_across(
    src: PathBuf,
    dst: PathBuf,
    s: &std::fs::Metadata,
    folders: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), Fail> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mode = s.permissions().mode() & 0o777;
    if s.is_dir() {
        // mkdir(2) never follows a link at the last name and fails on anything already there. Writable by its owner,
        // so its contents can move in.
        std::fs::DirBuilder::new()
            .mode(mode | 0o700)
            .create(&dst)
            .map_err(|e| local_io(&dst, e))?;
        folders.push((src, dst));
        return Ok(());
    }
    let dir = dst.parent().unwrap_or(Path::new("."));
    let mut n = 0u32;
    let tmp = loop {
        let tmp = dir.join(format!(".hsbx-cp-{}-{n}.tmp", std::process::id()));
        let made = if s.file_type().is_symlink() {
            std::fs::read_link(&src).and_then(|target| std::os::unix::fs::symlink(target, &tmp))
        } else if s.is_file() {
            copy_new(&src, &tmp, mode)
        } else {
            return Err(Fail::general(
                "local_io",
                format!("{}: not a file, folder or link", src.display()),
            ));
        };
        match made {
            Ok(()) => break tmp,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(local_io(&tmp, e)),
        }
    };
    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        local_io(&dst, e)
    })
}

/// Copies the file `src` (never through a link) to the new name `to` (never through a link, nor into a file already
/// there) with `mode`; nothing is left at `to` if the copy fails.
fn copy_new(src: &Path, to: &Path, mode: u32) -> io::Result<()> {
    let from = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(to)?;
    io::copy(&mut io::BufReader::new(from), &mut out)
        .map(drop)
        .inspect_err(|_| {
            let _ = std::fs::remove_file(to);
        })
}

/// Moves the contents of each staged folder into its destination folder (an explicit stack: no recursion limit).
/// A folder that cannot be read fails the copy (#664 M4): it is never taken as empty.
fn settle(mut folders: Vec<(PathBuf, PathBuf)>) -> Result<(), Fail> {
    while let Some((src, dst)) = folders.pop() {
        let entries = std::fs::read_dir(&src).map_err(|e| local_io(&src, e))?;
        for e in entries {
            let e = e.map_err(|e| local_io(&src, e))?;
            place(e.path(), dst.join(e.file_name()), &mut folders)?;
        }
    }
    Ok(())
}

/// `at` as a real folder (made if missing; never a link).
fn real_folder(at: &Path) -> Result<(), Fail> {
    match std::fs::symlink_metadata(at) {
        Ok(m) if m.file_type().is_dir() => Ok(()),
        Ok(m) if m.file_type().is_symlink() => Err(Fail::general(
            "unsafe_archive",
            format!("{} is a link: nothing is written through it", at.display()),
        )),
        Ok(_) => Err(Fail::general(
            "local_io",
            format!("{} is in the way: it is not a folder", at.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::create_dir(at).map_err(|e| local_io(at, e)),
        Err(e) => Err(local_io(at, e)),
    }
}

/// Moves what was staged for the named remote path `name` to `root/<name>`, the one place it may land (#664 Review 2
/// P2-B, P2-C; see the module docs): a lone entry that is not a folder becomes `root/<name>` itself, under the name
/// asked for (not the one the guest sent); anything else (a folder, `./` and its contents, several entries) goes
/// into the folder `root/<name>`.
fn settle_named(stage: &Stage, root: &Path, name: &str, done: &untar::Unpacked) -> Result<(), Fail> {
    let to = root.join(name);
    if done.entries == 1 {
        if let Some(first) = &done.first {
            let at = stage.path.join(first);
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() => {}
                Ok(m) => {
                    // A link is checked again where it lands: inside the stage it may have been deeper, where a
                    // leading `..` still stayed inside.
                    if m.file_type().is_symlink() {
                        let target = std::fs::read_link(&at).map_err(|e| local_io(&at, e))?;
                        if !untar::link_stays(Path::new(name), &target.to_string_lossy()) {
                            return Err(Fail::general(
                                "unsafe_archive",
                                format!(
                                    "asked for `{name}`, the sandbox sent a link out of {}",
                                    root.display()
                                ),
                            ));
                        }
                    }
                    let mut folders = Vec::new();
                    place(at, to, &mut folders)?;
                    return settle(folders);
                }
                // Left out by the unpacking (a hard link, a device, a link out of the folder): nothing to move.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(local_io(&at, e)),
            }
        }
    }
    real_folder(&to)?;
    settle(vec![(stage.path.clone(), to)])
}

pub fn download(api: &Api, id: &str, path: &str, dest: &Path) -> Result<Copied, Fail> {
    let body = if path.is_empty() {
        json!({})
    } else {
        json!({ "path": path })
    };
    let st = api
        .stream(
            "POST",
            &format!("/v1/sandboxes/{}/sync", segment(id)),
            Some(&body),
            "application/x-tar",
            SYNC_WAIT,
        )?
        .ok()?;
    std::fs::create_dir_all(dest).map_err(|e| local_io(dest, e))?;
    let root = dest.canonicalize().map_err(|e| local_io(dest, e))?;
    let stage = Stage::new(&root)?;
    let mut r = io::BufReader::with_capacity(256 * 1024, st.body);
    let done =
        untar::unpack(&mut r, &stage.path, untar::MAX_BYTES, untar::MAX_ENTRIES).map_err(|e| match e {
            untar::UntarError::Unsafe(m) => Fail::general("unsafe_archive", m),
            untar::UntarError::TooLarge(m) => Fail::general("archive_too_large", m),
            untar::UntarError::Broken(m) => Fail::general("bad_archive", m),
            untar::UntarError::Io(m) => Fail::general("local_io", m),
        })?;
    // The rest of the body, so one cut short after the end-of-archive block (or longer than it said) still fails.
    io::copy(&mut (&mut r).take(MAX_TRAILER), &mut io::sink())
        .map_err(|e| Fail::general("bad_archive", format!("the download is not whole: {e}")))?;
    match requested_name(path) {
        Some(name) => settle_named(&stage, &root, &name, &done)?,
        None => {
            // The whole workspace, straight into `dest` beside the staging folder: an entry of its name would land
            // in it.
            if std::fs::symlink_metadata(stage.path.join(&stage.name)).is_ok() {
                return Err(Fail::general(
                    "unsafe_archive",
                    format!("the archive holds `{}`, the staging folder's name", stage.name),
                ));
            }
            settle(vec![(stage.path.clone(), root.clone())])?;
        }
    }
    drop(stage);
    Ok(Copied {
        files: done.files,
        bytes: done.bytes,
        skipped: done.skipped,
    })
}

/// One archive header for `meta`, owned by root (the guest's commands run as root; the local uid means nothing
/// there).
fn header(meta: &std::fs::Metadata) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_metadata_in_mode(meta, tar::HeaderMode::Complete);
    h.set_uid(0);
    h.set_gid(0);
    h
}

/// Archives `src` into `w`: a folder's contents (relative names), or a file under its own name. Only the top-level
/// `src` is followed if it is a link; below it nothing is.
pub fn archive(src: &Path, w: impl Write) -> io::Result<Copied> {
    let mut b = tar::Builder::new(w);
    let mut done = Copied::default();
    let meta = std::fs::metadata(src)?;
    if meta.is_file() {
        let name = src
            .file_name()
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the source has no file name"))?;
        add_file(&mut b, src, &name, &meta, &mut done)?;
    } else if meta.is_dir() {
        // Depth-first with an explicit stack (no recursion limit on deep trees); each folder before its contents.
        let mut stack = vec![(src.to_path_buf(), PathBuf::new())];
        while let Some((dir, rel)) = stack.pop() {
            let mut entries: Vec<_> = std::fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
            entries.sort_by_key(|e| e.file_name());
            let mut subdirs = Vec::new();
            for e in entries {
                let path = e.path();
                let name = rel.join(e.file_name());
                let m = std::fs::symlink_metadata(&path)?;
                let ft = m.file_type();
                if ft.is_dir() {
                    let mut h = header(&m);
                    h.set_size(0);
                    b.append_data(&mut h, &name, io::empty())?;
                    subdirs.push((path, name));
                } else if ft.is_file() {
                    add_file(&mut b, &path, &name, &m, &mut done)?;
                } else if ft.is_symlink() {
                    let target = std::fs::read_link(&path)?;
                    let mut h = header(&m);
                    h.set_size(0);
                    b.append_link(&mut h, &name, &target)?;
                } else {
                    done.skipped += 1;
                }
            }
            stack.extend(subdirs.into_iter().rev());
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a file or folder", src.display()),
        ));
    }
    b.into_inner()?.flush()?;
    Ok(done)
}

fn add_file(
    b: &mut tar::Builder<impl Write>,
    path: &Path,
    name: &Path,
    meta: &std::fs::Metadata,
    done: &mut Copied,
) -> io::Result<()> {
    // O_NOFOLLOW: a file swapped for a link after the walk saw it is refused, never followed.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let len = meta.len();
    let mut h = header(meta);
    h.set_size(len);
    // Exactly `len` bytes: a file that shrank meanwhile is padded with zeros, one that grew is cut, so the archive
    // always matches its headers.
    let data = f.take(len).chain(io::repeat(0)).take(len);
    b.append_data(&mut h, name, data)?;
    done.files += 1;
    done.bytes += len;
    Ok(())
}

/// The guest command that unpacks the upload: `dest` (made first) is an argument, never part of the script.
pub fn unpack_cmd(dest: &str) -> Vec<String> {
    let dest = if dest.is_empty() { "." } else { dest };
    vec![
        "/bin/sh".into(),
        "-c".into(),
        "mkdir -p -- \"$1\" && exec tar -xf - -C \"$1\"".into(),
        "hsbx-cp".into(),
        dest.into(),
    ]
}

pub fn upload(api: &Api, src: &Path, id: &str, dest: &str) -> Result<Copied, Fail> {
    // Refused before anything is sent: a source that cannot be archived at all.
    let meta =
        std::fs::metadata(src).map_err(|e| Fail::general("local_io", format!("{}: {e}", src.display())))?;
    if !meta.is_file() && !meta.is_dir() {
        return Err(Fail::general(
            "local_io",
            format!("{} is not a file or folder", src.display()),
        ));
    }
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: pipe2(2) writes two descriptors into the array we own; each is owned exactly once below.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Fail::general("local_io", io::Error::last_os_error().to_string()));
    }
    // SAFETY: fresh descriptors from pipe2, owned here and nowhere else.
    let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    let src_owned = src.to_path_buf();
    let writer =
        std::thread::spawn(move || archive(&src_owned, io::BufWriter::with_capacity(256 * 1024, wr)));
    let (mut out, mut err) = (io::stderr(), io::stderr());
    let r = crate::ws::run(
        api,
        id,
        crate::ws::Session {
            start: json!({ "cmd": unpack_cmd(dest), "env": {} }),
            input: Some(rd.as_raw_fd()),
            tty: None,
            signals: None,
            out: &mut out,
            err: &mut err,
        },
    );
    // The read end closes first, so a writer still writing fails (EPIPE) instead of waiting forever.
    drop(rd);
    let archived = writer
        .join()
        .map_err(|_| Fail::general("internal", "the archive writer panicked"))?;
    let code = r?;
    let done =
        archived.map_err(|e| Fail::general("local_io", format!("archiving {}: {e}", src.display())))?;
    if code != 0 {
        return Err(Fail::general(
            "upload_failed",
            format!("tar in the sandbox exited {code}"),
        ));
    }
    Ok(done)
}

/// A local file read in full, for `exec --stdin` (bounded: the daemon takes stdin only inside the request body).
pub fn read_bounded(mut r: impl Read, most: u64) -> Result<Vec<u8>, Fail> {
    let mut buf = Vec::new();
    r.by_ref()
        .take(most + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Fail::general("local_io", format!("reading stdin: {e}")))?;
    if buf.len() as u64 > most {
        return Err(Fail::usage(
            "stdin_too_large",
            format!("exec --stdin takes at most {most} bytes; use hsbx cp for files"),
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_sides() {
        assert_eq!(remote("sbx_0123:src/a"), Some(("sbx_0123", "src/a")));
        assert_eq!(remote("dev-box:/workspace"), Some(("dev-box", "/workspace")));
        assert_eq!(remote("box:"), Some(("box", "")));
        for local in ["./a:b", "/tmp/x:y", "plain", ":x", ".hidden:x", "a/b:c"] {
            assert_eq!(remote(local), None, "{local}");
        }
    }

    #[test]
    fn archives_round_trip_without_following_links() {
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("d/e")).unwrap();
        std::fs::write(src.path().join("d/e/f.txt"), b"deep").unwrap();
        std::fs::write(src.path().join("top.txt"), b"top").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.path().join("link")).unwrap();
        let mut buf = Vec::new();
        let done = archive(src.path(), &mut buf).unwrap();
        assert_eq!((done.files, done.bytes), (2, 7));
        let mut names = Vec::new();
        let mut a = tar::Archive::new(&buf[..]);
        for e in a.entries().unwrap() {
            let e = e.unwrap();
            let h = e.header();
            assert_eq!((h.uid().unwrap(), h.gid().unwrap()), (0, 0));
            if h.entry_type().is_symlink() {
                assert_eq!(e.link_name().unwrap().unwrap().to_str(), Some("/etc/passwd"));
            }
            names.push(e.path().unwrap().display().to_string());
        }
        assert_eq!(names, vec!["d", "link", "top.txt", "d/e", "d/e/f.txt"]);
        // A single file goes under its own name.
        let mut one = Vec::new();
        archive(&src.path().join("top.txt"), &mut one).unwrap();
        let mut a = tar::Archive::new(&one[..]);
        let e = a.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(e.path().unwrap().to_str(), Some("top.txt"));
        // And it unpacks safely.
        let dst = tempfile::tempdir().unwrap();
        let got = untar::unpack(&buf[..], dst.path(), untar::MAX_BYTES, untar::MAX_ENTRIES).unwrap();
        assert_eq!(got.files, 2);
        assert_eq!(std::fs::read(dst.path().join("d/e/f.txt")).unwrap(), b"deep");
        // The absolute link is not made.
        assert!(std::fs::symlink_metadata(dst.path().join("link")).is_err());
    }

    #[test]
    fn requested_names() {
        for (path, want) in [
            ("f", Some("f")),
            ("src/a.txt", Some("a.txt")),
            ("src/", Some("src")),
            ("/workspace/d/.", Some("d")),
            ("", None),
            (".", None),
            ("./", None),
            ("/", None),
        ] {
            assert_eq!(requested_name(path).as_deref(), want, "{path:?}");
        }
    }

    #[test]
    fn the_unpack_command_takes_dest_as_an_argument() {
        let c = unpack_cmd("/workspace/a b;rm -rf /");
        assert_eq!(c[4], "/workspace/a b;rm -rf /");
        assert!(!c[2].contains("rm"));
        assert_eq!(unpack_cmd("")[4], ".");
    }

    #[test]
    fn settle_fails_closed_on_a_folder_it_cannot_read() {
        // #664 M4: a folder that cannot be listed is never taken as empty.
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid(2) only reads the caller's credentials.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root lists any folder");
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let (src, dst) = (t.path().join("src"), t.path().join("dst"));
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("sub/f"), b"x").unwrap();
        // `dst/sub` exists, so `src/sub` is merged (listed) rather than renamed whole.
        std::fs::create_dir_all(dst.join("sub")).unwrap();
        std::fs::set_permissions(src.join("sub"), std::fs::Permissions::from_mode(0o300)).unwrap();
        let e = settle(vec![(src.clone(), dst.clone())]).unwrap_err();
        std::fs::set_permissions(src.join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(e.code, "local_io");
        assert_eq!(std::fs::read_dir(dst.join("sub")).unwrap().count(), 0);
    }

    #[test]
    fn moving_across_file_systems_copies_and_replaces_whole() {
        // #664 M4: what rename(2) does, for a merge into a mount point below the destination (`EXDEV`).
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let (stage, out) = (t.path().join("stage"), t.path().join("out"));
        std::fs::create_dir(&stage).unwrap();
        std::fs::create_dir(&out).unwrap();
        let mut queued = Vec::new();
        let meta = |p: &Path| std::fs::symlink_metadata(p).unwrap();
        // A file replaces the name, never the data of a file another name shares; its mode comes along.
        std::fs::write(stage.join("f"), b"new").unwrap();
        std::fs::set_permissions(stage.join("f"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(out.join("f"), b"old").unwrap();
        std::fs::hard_link(out.join("f"), t.path().join("other")).unwrap();
        move_across(
            stage.join("f"),
            out.join("f"),
            &meta(&stage.join("f")),
            &mut queued,
        )
        .unwrap();
        assert_eq!(std::fs::read(out.join("f")).unwrap(), b"new");
        assert_eq!(std::fs::read(t.path().join("other")).unwrap(), b"old");
        assert_eq!(meta(&out.join("f")).permissions().mode() & 0o777, 0o640);
        // A link is made again, never followed.
        std::os::unix::fs::symlink("f", stage.join("l")).unwrap();
        move_across(
            stage.join("l"),
            out.join("l"),
            &meta(&stage.join("l")),
            &mut queued,
        )
        .unwrap();
        assert_eq!(std::fs::read_link(out.join("l")).unwrap(), Path::new("f"));
        // A folder is made and queued, so its contents move one by one.
        std::fs::create_dir(stage.join("d")).unwrap();
        move_across(
            stage.join("d"),
            out.join("d"),
            &meta(&stage.join("d")),
            &mut queued,
        )
        .unwrap();
        assert!(meta(&out.join("d")).is_dir());
        assert_eq!(queued, vec![(stage.join("d"), out.join("d"))]);
        // Never onto a folder already there.
        assert!(move_across(
            stage.join("d"),
            out.join("d"),
            &meta(&stage.join("d")),
            &mut queued
        )
        .is_err());
        // No copy left beside them.
        let mut names: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, vec!["d", "f", "l"]);
    }

    #[test]
    fn stdin_is_bounded() {
        assert_eq!(read_bounded(&b"abc"[..], 3).unwrap(), b"abc");
        assert_eq!(read_bounded(&b"abcd"[..], 3).unwrap_err().code, "stdin_too_large");
    }
}
