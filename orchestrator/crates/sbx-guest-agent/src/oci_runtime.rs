//! What a base built from an OCI image says about running commands in it: the image's `Env`, `WorkingDir` and `User`,
//! written into the base as [`RUNTIME_PATH`] when it is built ([`crate::oci_build`]) and applied to every exec here.
//!
//! The file is read once per boot, by PID 1 and from the read-only base itself, before the writable overlay is there
//! ([`crate::init`]); the agent gets it from PID 1 as a sealed memfd on its stdin ([`OciRuntime::to_memfd`]) and keeps it.
//! Nothing a guest does to its own copy counts, now or after a stop and resume. A file that is there and cannot be used
//! ends the boot: it never means "run as root".
//!
//! A base without the file (every base that was not built from an image) behaves as it always did. The agent itself
//! stays root; only the commands it runs take the image's user, dropped in the child between fork and exec.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Where the file is, in the base.
pub const RUNTIME_PATH: &str = "/etc/home-sandbox/oci-runtime.json";
/// The most the agent reads of it (and the most the builder writes).
pub const MAX_RUNTIME_LEN: u64 = 256 * 1024;
pub const SCHEMA_VERSION: u32 = 1;
/// Supplementary groups kept at most.
pub const MAX_GROUPS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntime {
    pub schema_version: u32,
    pub source_ref: String,
    pub source_digest: String,
    pub platform: String,
    /// `KEY=VALUE`, in the image's order.
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
    /// `User` as the image spells it.
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub supplementary_gids: Vec<u32>,
    #[serde(default)]
    pub home: String,
}

impl OciRuntime {
    /// Read `path`, never through a symlink at its end. `Ok(None)`: there is none. Anything else that keeps it from being
    /// used is an error, which no caller may take for "none".
    pub fn read(path: &Path) -> Result<Option<OciRuntime>, String> {
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            return Err("not a regular file".into());
        }
        OciRuntime::from_reader(f).map(Some)
    }

    /// The file's content, from `src` to its end.
    pub fn from_reader(src: impl Read) -> Result<OciRuntime, String> {
        let mut b = Vec::new();
        src.take(MAX_RUNTIME_LEN + 1)
            .read_to_end(&mut b)
            .map_err(|e| e.to_string())?;
        if b.len() as u64 > MAX_RUNTIME_LEN {
            return Err(format!("larger than {MAX_RUNTIME_LEN} bytes"));
        }
        let r: OciRuntime = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
        if r.schema_version != SCHEMA_VERSION {
            return Err(format!("schema version {} is not known", r.schema_version));
        }
        Ok(r)
    }

    /// This, in memory only and sealed: nobody can change it any more. Positioned at its start.
    pub fn to_memfd(&self) -> io::Result<File> {
        let body = serde_json::to_vec(self)?;
        // SAFETY: memfd_create with a NUL-terminated name; the new fd is owned right away.
        let mut f = unsafe {
            let fd = libc::memfd_create(
                c"oci-runtime".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            File::from_raw_fd(fd)
        };
        f.write_all(&body)?;
        f.rewind()?;
        let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: fcntl on our own memfd.
        if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(f)
    }

    /// The image's environment, malformed entries left out.
    pub fn env_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.env.iter().filter_map(|e| split_env(e))
    }

    /// The working directory, when it is an absolute path to a directory here.
    pub fn cwd(&self) -> Option<&Path> {
        let p = Path::new(&self.working_dir);
        (p.is_absolute() && !self.working_dir.contains('\0') && p.is_dir()).then_some(p)
    }

    /// The user commands run as, unless that is root.
    pub fn drop_to(&self) -> Option<UserDrop> {
        (self.uid != 0 || self.gid != 0).then(|| {
            let mut groups = self.supplementary_gids.clone();
            groups.truncate(MAX_GROUPS);
            UserDrop {
                uid: self.uid,
                gid: self.gid,
                groups,
            }
        })
    }
}

/// `KEY=VALUE` with a usable key and no NUL.
pub fn split_env(e: &str) -> Option<(&str, &str)> {
    let (k, v) = e.split_once('=')?;
    (crate::valid_env_key(k) && !v.contains('\0')).then_some((k, v))
}

/// The credentials a command drops to, prepared before the fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserDrop {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

impl UserDrop {
    /// Take this identity for good; any refusal fails the exec (it never goes on as root). Runs between fork and exec:
    /// raw system calls only (the C library's wrappers may lock or signal other threads), nothing allocated.
    ///
    /// `own_stdio`: the command's pipes are given to its user first, so opening `/dev/stdout` (`/proc/self/fd/1`) works
    /// as it does for root. Only pipes: `/dev/null`, which a command without stdin gets, is everybody's. Best effort: a
    /// terminal is handed over by the caller instead.
    pub fn apply(&self, own_stdio: bool) -> io::Result<()> {
        let check = |r: libc::c_long| {
            if r == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        // The kernel reads -1 as "leave it as it is", which here would be root.
        if self.uid == u32::MAX || self.gid == u32::MAX {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let (uid, gid) = (self.uid as libc::c_long, self.gid as libc::c_long);
        // SAFETY: async-signal-safe system calls; `groups` was allocated before the fork and outlives the call.
        unsafe {
            if own_stdio {
                for fd in 0..3 {
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstat(fd, &mut st) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFIFO {
                        libc::fchown(fd, self.uid, self.gid);
                    }
                }
            }
            check(libc::syscall(
                libc::SYS_setgroups,
                self.groups.len(),
                self.groups.as_ptr(),
            ))?;
            check(libc::syscall(libc::SYS_setresgid, gid, gid, gid))?;
            check(libc::syscall(libc::SYS_setresuid, uid, uid, uid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OciRuntime {
        OciRuntime {
            schema_version: SCHEMA_VERSION,
            env: vec![
                "PATH=/opt/bin:/bin".into(),
                "BAD".into(),
                "=x".into(),
                "A=b=c".into(),
            ],
            uid: 65532,
            gid: 65532,
            ..Default::default()
        }
    }

    #[test]
    fn the_file_reads_back_and_anything_odd_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("oci-runtime.json");
        assert_eq!(OciRuntime::read(&p), Ok(None));
        std::fs::write(&p, serde_json::to_vec(&sample()).unwrap()).unwrap();
        assert_eq!(OciRuntime::read(&p), Ok(Some(sample())));
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(OciRuntime::read(&link).is_err(), "followed a symlink");
        for bad in [
            b"{".to_vec(),
            b"[]".to_vec(),
            br#"{"schema_version":2,"source_ref":"","source_digest":"","platform":""}"#.to_vec(),
            vec![b' '; MAX_RUNTIME_LEN as usize + 1],
        ] {
            std::fs::write(&p, bad).unwrap();
            assert!(OciRuntime::read(&p).is_err());
        }
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(OciRuntime::read(&p).is_err(), "a directory is not \"none\"");
    }

    #[test]
    fn the_memfd_holds_it_for_good() {
        let mut f = sample().to_memfd().unwrap();
        assert!(f.write_all(b"x").is_err(), "sealed");
        assert!(f.set_len(0).is_err(), "sealed");
        assert_eq!(OciRuntime::from_reader(f), Ok(sample()));
    }

    #[test]
    fn env_and_user_are_sanitised() {
        let r = sample();
        let env: Vec<_> = r.env_pairs().collect();
        assert_eq!(env, [("PATH", "/opt/bin:/bin"), ("A", "b=c")]);
        assert_eq!(r.drop_to().unwrap().uid, 65532);
        assert_eq!(OciRuntime::default().drop_to(), None);
        let root_group = OciRuntime {
            gid: 5,
            ..Default::default()
        };
        assert_eq!(root_group.drop_to().unwrap().gid, 5);
        // -1 would mean "stay root" to the kernel.
        let minus_one = UserDrop {
            uid: u32::MAX,
            gid: 1,
            groups: vec![],
        };
        assert_eq!(
            minus_one.apply(false).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        for (wd, ok) in [
            ("", false),
            ("relative", false),
            ("/", true),
            ("/nonexistent-x", false),
        ] {
            let r = OciRuntime {
                working_dir: wd.into(),
                ..Default::default()
            };
            assert_eq!(r.cwd().is_some(), ok, "{wd:?}");
        }
    }
}
