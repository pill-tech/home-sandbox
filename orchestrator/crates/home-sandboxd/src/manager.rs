//! Sandbox lifecycle: create (admission first, then boot in the background), stop/kill, destroy, the
//! VM-exit monitor and the pool watchdog. One async lock per sandbox serialises its transitions.
//!
//! States: `starting` -> `running` -> `stopping` -> `stopped` (upper kept until DELETE or the TTL, owned by root
//! again from the moment the VM stops); a boot that fails ends in `failed` (leases and files released, `error` kept
//! for `GET`); DELETE, the TTL reaper and the startup reconciler end in `destroyed`.
//!
//! Warm bases (Phase 3): every boot records the SHA-256 of the EROFS base its VMM opens (P1-1). `save_warm` refuses
//! a sandbox whose base was replaced or removed since it booted (`409`), quiesces a running guest (hygiene, `FITRIM`,
//! `FIFREEZE`), reflinks its upper into `@tmp` while frozen, thaws at once, `e2fsck`s the private clone as an
//! unprivileged uid with a timeout (P1-2) and chunks it into the cold store, then evicts least-recently-used warm
//! bases over the snapshot budget; everything after admission runs in its own task, so a client that hangs up never
//! frees the save slot early (P2-2). `create` with a warm base's name pins it, reads its manifest once, checks the
//! base's SHA-256 and the upper size against it, and restores exactly that manifest (every chunk verified) before
//! booting a fresh microVM on it.
//!
//! Phase 4: `create` takes `ttl_s` (the watchdog stops a sandbox once its active lifetime, counted from its last
//! (re)start, runs out), `inbound` (`home-only` | `open` | `closed`) and `isolated` (a warm base's third-party credential
//! files are removed inside the guest before the sandbox is `running`). `resume` boots a `stopped` sandbox again on its
//! kept upper (pause sentinel, upper, base SHA-256 and admission checked first, its disk not counted twice), and
//! `open_endpoint` gives a running sandbox's loopback service an HTTPS URL ([`crate::endpoint`]). Every teardown revokes
//! the sandbox's endpoints; `revoke_endpoint` revokes one early. A pause sentinel (`SBX_PAUSE_FILE`) refuses `create` and
//! `resume` only.
//!
//! Phase 5d: `stopped` (sleeping) sandboxes survive daemon restarts ([`crate::reconcile`]) and, when a `create` is
//! refused on tier 2 only, the least recently used ones are evicted to make room ([`Manager::create`]).
//!
//! Phase 5e: a `resume` may use the resume burst reserve (`SBX_RESUME_RESERVE_*`, [`admission::AdmitMode::Resume`])
//! and, in its final admission only (after the base check), evicts least recently used `stopped` sandboxes on tier 2
//! as a `create` does, never itself. Dormant
//! uppers (`stopped`, or `failed` with its upper kept) count in tier 2 at what they allocate and commit nothing
//! ([`disk_accounting`]); a resume is charged its upper's `cap - allocated`.
//!
//! Phase 5g: evicted uppers are unlinked by one serialized background worker ([`crate::trash`]), never by one task per
//! eviction; the watchdog evicts least recently used `stopped` sandboxes proactively once tier 2 is above
//! `SBX_TIER2_EVICT_HIGH_PCT` of its budget, down toward `SBX_TIER2_EVICT_LOW_PCT` ([`Manager::proactive_tier2_evict`]);
//! and a dormant upper's allocation is measured once, when it goes dormant, and read from its row afterwards
//! ([`Manager::upper_allocations`]), so admission, `/v1/health` and the watchdog no longer `lstat` every sleeping upper.
//!
//! Uppers: every new one is journaled (`-J size=16`). A stop that was not clean sets `needs_fsck`, and a `resume` runs
//! the unprivileged `e2fsck` first when that is set or the upper's superblock shows damage ([`Manager::check_upper`]).
//! What it cannot repair is kept: `409 upper_corrupt` for a persistent sandbox (still `stopped`), `failed` and
//! `409 snapshot_expired` for an ephemeral one.
//!
//! OSS Phase 2: a `persistent` sandbox gets no default TTL, and its base pinned as
//! `.store/<sha256>.erofs` (under [`Manager::base_lock`]) so it boots on exactly that base whatever its alias does
//! later. It is never reaped, evicted or expired, and `DELETE` needs `?force=true`. A kill, an unexpected VMM exit, a
//! boot failure on resume or a graceful stop that timed out leaves it `stopped` with `needs_fsck` (never `failed`) once
//! its first boot has finished (before that it holds no user data and is `failed`, as the startup reconcile makes it:
//! `first_boot_unfinished`), and its next `resume` repairs the upper with the unprivileged `e2fsck` first
//! (`409 upper_corrupt`, the upper kept, when it cannot). Persistent disk is bounded by its own ceiling inside tier 2 (`507 persistent_quota_exceeded`);
//! `SIGTERM` shuts running persistent guests down cleanly ([`Manager::graceful_shutdown_persistent`]) and kills every
//! ephemeral VMM at once ([`Manager::kill_ephemeral_for_shutdown`]). Sandboxes may
//! carry a unique `name` (usable wherever an id is, [`Manager::resolve_id`]) and labels; `PATCH` changes both, the TTL
//! and the persistence ([`Manager::update`]).
//!
//! Lock order (an arrow: the right one may be taken while the left one is held):
//!
//! - sandbox lock (one async mutex per id, [`Manager::lock_for`]) -> `procs` -> `locks`
//! - sandbox lock -> `db`
//!
//! Never the other way round, never `procs` or `locks` together with `db` (either order), and none of these three
//! `std` mutexes is ever held across an await. Only [`Manager::try_exit_lock`] holds `procs` and `locks` at once. A
//! sandbox lock tried while a `std` mutex is held (there and in [`Manager::lock_busy`]) is only ever *tried*, so it
//! can close no cycle. A `Proc` is inserted, replaced and removed only by the holder of its sandbox's lock. A
//! `locks` entry is removed only once its sandbox's row *is* `destroyed` (or gone) and its `Proc` too: a destroy whose
//! row update failed keeps the entry, as whoever waited for that lock may still boot the row. Whoever takes the lock of
//! a sandbox destroyed meanwhile takes the entry out again ([`Manager::lock_sandbox`]).

use crate::admission::{self, DiskStat, Probe};
use crate::auth::{self, Principal, Selector};
use crate::backend::{boot_args, Backend, VmSpec};
use crate::balloon::{BalloonCtl, Candidate};
use crate::config::{Config, GIB};
use crate::db::{now, Db, ListFilter, Row, TokenUses, ACTIVE as ACTIVE_STATES, INBOUND_MODES};
use crate::endpoint::{Endpoints, EpErr, Opened};
use crate::metrics::{Lookup, Metrics, Mode, Outcome, ResumeResult, Source, Trigger};
use crate::net::{self, Runner};
use crate::storage;
use crate::trash::TrashQueue;
use crate::vsock;
use futures_util::StreamExt;
use sbx_snapstore::{NamePin, SaveOpts, ScrubTargets, SnapError, Store};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// #271 m-A: how long a VMM that died of SIGTERM waits for the daemon's own SIGTERM (systemd signals the main PID
/// first) before it counts as killed from outside a unit stop.
pub const UNIT_STOP_GRACE: Duration = Duration::from_millis(1500);
/// The error of a sandbox whose VMM was SIGTERMed by someone other than systemd stopping the unit.
pub(crate) const SIGTERM_OUTSIDE_UNIT_STOP: &str = "VM exited: SIGTERM outside a unit stop";
/// OSS Phase 2 (Step 4 round 2 M2): the error of a persistent sandbox whose VMM exited before its first boot finished
/// (the live twin of [`crate::reconcile::FIRST_BOOT_UNFINISHED`]).
pub const FIRST_BOOT_EXITED: &str = "VM exited before its first boot finished";
/// OSS Phase 2 (Step 4 round 2 M2): the error of a persistent sandbox stopped or killed before its first boot finished.
pub const FIRST_BOOT_STOPPED: &str = "stopped before its first boot finished";
/// At most this many `stopped` sandboxes are evicted for one `create`, or for one `resume` (its step-6 admission only)
/// (Phase 5d: 16; Phase 5e: 64, as a dormant victim now frees only what it allocates). A shortfall that needs more,
/// but that all candidates together could cover, evicts this many and is refused: the next request continues.
pub const MAX_EVICTIONS_PER_ADMISSION: usize = 64;
/// The Phase 5d name of [`MAX_EVICTIONS_PER_ADMISSION`].
pub const MAX_EVICTIONS_PER_CREATE: usize = MAX_EVICTIONS_PER_ADMISSION;
/// Phase 5d: no eviction starts once an admission has spent this long (its `503` stays well under 500 ms).
pub const EVICT_DEADLINE: Duration = Duration::from_millis(350);
/// Phase 5g: at most this many `stopped` sandboxes are evicted by one proactive watchdog pass.
pub const PROACTIVE_EVICT_MAX_PER_TICK: usize = 32;
/// Phase 5g (Review 1 P2-2): no proactive eviction starts once the pass has spent this long (the next tick goes on).
pub const PROACTIVE_EVICT_DEADLINE: Duration = Duration::from_secs(2);

/// At most this many sandboxes of one bulk kill are destroyed at a time.
pub const BULK_KILL_CONCURRENCY: usize = 16;
/// How long a bulk kill waits for one sandbox's lock before it reports that sandbox as failed and goes on.
pub const BULK_KILL_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// A tier-2 eviction plan ([`Manager::eviction_plan`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EvictionPlan {
    /// Oldest first; empty when even every candidate together could not cover `short_bytes`.
    pub victims: Vec<String>,
    /// What `victims` free at once.
    pub planned_bytes: u64,
    /// What every candidate (not skipped, not empty) frees together, as far as the scan went.
    pub evictable_bytes: u64,
    pub short_bytes: u64,
}

impl EvictionPlan {
    /// The batch cap stopped the plan before it covered the shortfall (Phase 5e P2-2: bounded progress).
    pub fn capped(&self) -> bool {
        !self.victims.is_empty() && self.planned_bytes < self.short_bytes
    }
}

/// Phase 5e: what kind of upper a disk holder has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpperKind {
    /// `starting` / `running` / `stopping`: a VMM may grow it up to its cap.
    Live,
    /// `stopped`: dormant, frozen `0600 root`, cannot grow.
    Stopped,
    /// `failed` whose upper is still on disk (a failed resume keeps it until the reap): dormant too.
    FailedKept,
}

/// Phase 5e: one row whose upper counts against the active disk tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskHolder {
    pub id: String,
    pub disk_gib: u32,
    pub kind: UpperKind,
    /// Phase 5g: what a dormant upper allocates, as cached on its row (`None`: live, or never measured).
    pub upper_alloc_bytes: Option<u64>,
}

/// Phase 5e: the active disk tier, split by upper kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskAccounting {
    /// Caps (`disk_gib`) of the live uppers.
    pub active_caps_bytes: u64,
    /// What the dormant uppers (`stopped`, and `failed` ones still kept) already allocate (their cap when it was
    /// not measured).
    pub stopped_allocated_bytes: u64,
    /// What the live uppers may still grow by (`cap - allocated`); dormant ones promise nothing.
    pub committed_bytes: u64,
    /// Rows `stopped` among the holders.
    pub stopped_vms: u32,
}

impl DiskAccounting {
    /// Tier 2's uppers: live caps plus dormant allocations (`HostState::active_disk_bytes`).
    pub fn uppers_bytes(&self) -> u64 {
        self.active_caps_bytes
            .saturating_add(self.stopped_allocated_bytes)
    }
}

/// Phase 5e: the active disk tier of `holders`, given what each upper allocates (`allocated`, read before the DB lock;
/// a holder missing from it counts as unallocated: a live one commits its whole cap, a dormant one counts its cap).
pub fn disk_accounting(holders: &[DiskHolder], allocated: &HashMap<String, u64>) -> DiskAccounting {
    let mut a = DiskAccounting::default();
    for h in holders {
        let cap = u64::from(h.disk_gib) * GIB;
        let alloc = allocated.get(&h.id).copied();
        match h.kind {
            UpperKind::Live => {
                a.active_caps_bytes = a.active_caps_bytes.saturating_add(cap);
                a.committed_bytes = a
                    .committed_bytes
                    .saturating_add(cap.saturating_sub(alloc.unwrap_or(0)));
            }
            UpperKind::Stopped | UpperKind::FailedKept => {
                a.stopped_allocated_bytes = a.stopped_allocated_bytes.saturating_add(alloc.unwrap_or(cap));
                if h.kind == UpperKind::Stopped {
                    a.stopped_vms += 1;
                }
            }
        }
    }
    a
}

/// Phase 5g: what a just-reclaimed (dormant) upper allocates, `st_blocks * 512` of a regular `upper.ext4`; `None` when
/// it is missing, not a regular file or cannot be read (its row then stays unmeasured and is `lstat`ed as before).
fn dormant_upper_allocated(cfg: &Config, id: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(storage::vm_dir(cfg, id).join("upper.ext4")) {
        Ok(m) if m.is_file() => Some(m.blocks().saturating_mul(512)),
        _ => None,
    }
}

/// Who VMMs run as (P2-1): every VM its own uid = gid = `uid_base + cid`, plus the `kvm` group.
#[derive(Clone, Copy, Debug)]
pub struct VmUser {
    pub uid_base: u32,
    pub kvm_gid: Option<u32>,
}

impl VmUser {
    /// `(uid, gid)` of the VM with this CID.
    pub fn ids(&self, cid: u32) -> (u32, u32) {
        let id = self.uid_base.saturating_add(cid);
        (id, id)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Capacity(String),
    /// 507: a snapshot that cannot fit (over the whole snapshot budget, or the pool fell below its floor).
    Storage(String),
    /// 502: the guest agent failed or refused.
    Agent(String),
    Internal(String),
    /// Phase 4: an HTTP status and a code of its own (`provider_paused`, `snapshot_expired`, `inbound_closed`...).
    Coded(u16, &'static str, String),
    /// A coded error whose JSON error object carries extra fields (`snapshot_requires_stop`: `allocated_bytes`,
    /// `limit_bytes`). Handlers that know the code render the fields; anywhere else it degrades to [`Fail::Coded`].
    Detailed(u16, &'static str, String, serde_json::Map<String, Value>),
    /// OSS Phase 2: `507 persistent_quota_exceeded`, with the persistent usage and ceiling it was decided on.
    Quota {
        used_bytes: u64,
        cap_bytes: u64,
        message: String,
    },
}

fn coded(status: u16, code: &'static str, m: impl Into<String>) -> Fail {
    Fail::Coded(status, code, m.into())
}

/// `400`: a request field out of its domain (Phase 4's code, shared by the OSS Phase 2 fields).
pub const ERR_INVALID_INPUT: &str = "invalid_input";
/// OSS Phase 2 `404`: no non-destroyed sandbox has that name.
pub const ERR_NOT_FOUND: &str = "not_found";
/// `403`: the token is good, but not for this.
pub const ERR_FORBIDDEN: &str = "forbidden";
/// OSS Phase 2 `409`: another non-destroyed sandbox already has that name.
pub const ERR_NAME_CONFLICT: &str = "name_conflict";
/// OSS Phase 2 `409`: `DELETE` of a persistent sandbox without `?force=true`.
pub const ERR_PERSISTENT_SANDBOX: &str = "persistent_sandbox";
/// OSS Phase 2 `507`: the persistent sandboxes' disk ceiling ([`Fail::Quota`]).
pub const ERR_PERSISTENT_QUOTA_EXCEEDED: &str = "persistent_quota_exceeded";
/// OSS Phase 2 `409`: `e2fsck -p -f` could not repair a persistent upper (exit `>= 4`, timeout, no run); the upper
/// is kept as it is.
pub const ERR_UPPER_CORRUPT: &str = "upper_corrupt";
/// OSS Phase 2 `409`: `export` of a sandbox that is neither `running` nor `stopped` (starting, stopping, failed).
pub const ERR_NOT_EXPORTABLE: &str = "not_exportable";
/// OSS Phase 2 `409`: `rebase` of an ephemeral sandbox.
pub const ERR_NOT_PERSISTENT: &str = "not_persistent";
/// OSS Phase 2 `409`: `rebase` of a sandbox that is not `stopped`.
pub const ERR_MUST_BE_STOPPED: &str = "must_be_stopped";
/// OSS Phase 2 `404`: `rebase` onto a base that is not installed.
pub const ERR_BASE_NOT_FOUND: &str = "base_not_found";

fn name_taken(name: &str) -> Fail {
    coded(
        409,
        ERR_NAME_CONFLICT,
        format!("another sandbox is already named {name}"),
    )
}

/// What `resume` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resumed {
    /// It was running already.
    Running,
    /// It was already being (re)started.
    Starting,
    /// A stopped sandbox was admitted and is booting again (`202`).
    Accepted,
}

/// Credential stores and shell/REPL histories a warm base may carry, removed inside an `isolated` sandbox before it
/// runs, under `/root`, every `/home/*` and every home of an OCI base (paths relative to a home; `rm -rf` never follows a link it removes).
pub const ISOLATE_HOME_PATHS: &[&str] = &[
    ".aws",
    ".docker/config.json",
    ".git-credentials",
    ".netrc",
    ".ssh",
    ".config/gh",
    ".npmrc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".kube/config",
    ".config/gcloud",
    ".azure",
    ".gnupg",
    ".pypirc",
    ".gem/credentials",
    // RubyGems' place for it where the one above is not there.
    ".local/share/gem/credentials",
    ".config/containers/auth.json",
    ".config/git/credentials",
    ".config/op",
    ".bundle/config",
    ".composer/auth.json",
    // Composer's place where it follows the XDG directories.
    ".config/composer/auth.json",
    ".terraform.d/credentials.tfrc.json",
    ".m2/settings.xml",
    ".yarnrc.yml",
    ".bash_history",
    ".zsh_history",
    ".ash_history",
    ".python_history",
    ".psql_history",
    ".node_repl_history",
    ".lesshst",
    // Phase 4c (#97 P2 #1): the baked harnesses' own sign-in stores. A client's own state dir that must be scrubbed
    // by allowlist (all but a staged subdir) is no entry here: it comes per create, as `isolate_scrub_extra` +
    // `isolate_preserve` ([`ISOLATE_SCRIPT`]).
    ".claude",
    ".claude.json",
    ".codex",
    ".pi",
    ".gemini",
];

/// The isolation pass, run in the guest as `sh -c ISOLATE_SCRIPT sh <root> <extra> <preserve> <homes> <old homes> <creds>
/// <paths...>` (built by [`isolate_argv`]; `<root>` is `/` in a VM). `<extra>` and `<preserve>` are the create's
/// `isolate_scrub_extra` and `isolate_preserve`, each one argv string of newline-terminated home-relative paths: data only, split with parameter
/// expansion (never `eval`, never an unquoted expansion, so no word splitting or globbing of them), and every entry is
/// checked against the API's charset again before anything is removed (an entry that fails exits 1: fail closed).
/// 1. every [`ISOLATE_HOME_PATHS`] entry under `<root>/root` and `<root>/home/*` (not a symlinked home) is removed, and
///    under every directory of `<homes>` and `<old homes>`: where commands on a base built from an OCI image have their
///    home, wherever that is, from the daemon's record of the base ([`crate::base_build::scrub_targets_of`]), and where
///    they had it on bases the disk was on before; never from the disk being scrubbed. A symlink on the way to one of
///    those is followed (that is where `$HOME` leads). Only the entries go, never a home: `/` is one like any other, except that an `<extra>` entry there must start with a dot (anything
///    else could be the system itself, and fails the pass);
/// 2. in each such home, every `<extra>` entry `x` is scrubbed without ever following a link:
///    * each dir between the home and `x` must be a real directory: a symlink there is removed itself (what `x` named
///      through it is then gone from the home; its target is left alone), a non-directory means nothing is below it;
///    * `x` itself, when a symlink or not a directory, is removed; a real directory with no `<preserve>` entry below it
///      goes whole;
///    * otherwise the `<preserve>` paths below `x` are walked one real directory at a time: at every level each entry
///      (dotfiles and odd names included; a name outside the API's charset, e.g. one holding a newline, is never on
///      a preserved path) not on a preserved path is removed, a preserved path's final dir is kept whole only when it
///      is a real directory, and a symlink or non-directory along the way is removed, never entered. A dir left with nothing preserved below it goes too, `x` included. E.g. `[".tool"]` + `[".tool/bin"]`
///      keeps exactly a real `~/.tool/bin` and its contents and removes everything else in `~/.tool`;
/// 3. every path of `<creds>` is removed: the sign-ins a variable of such a base (or an earlier one) puts outside a home
///    (`CARGO_HOME=/usr/local/cargo`, [`sbx_proto::cred_env`]). Each is one exact file or directory; a path that is not
///    plain, or that turns out to be `/` or a directory of the system (the lists of [`sbx_proto::cred_env`]), fails the
///    pass;
/// 4. `/etc/environment` (the agent injects it into every exec) goes back to the base image's own copy: read from
///    `<root>/mnt/lower`, which in a VM is the EROFS base `/dev/vda` mounted read-only there for the moment, over
///    whatever the sandbox has there (the boot-time lower bind is gone after `pivot_root`); no copy there means no file.
///    When that base says it was built from an image but `<homes>` is empty, the pass fails;
/// 5. in a VM only (`<root>` is `/`): `sync && fstrim /mnt/rw && sync`, so the freed blocks are discarded down to the
///    host's sparse `upper.ext4` and the raw `/dev/vdb` holds none of the removed bytes. Trim only (#80 Minor #1):
///    none of the Phase 3 snapshot hygiene (`/tmp`, `/var/tmp`, logs, docker prunes) runs, so the warm base's other
///    state is the isolated sandbox's as it was. A failed trim fails the pass (and with it the boot).
pub const ISOLATE_SCRIPT: &str = r#"set -u
nl='
'
r=${1%/}
x=$2$nl
k=$3$nl
o=$4
w=$5
c=$6
shift 6
ok() {
  case $1 in ''|/*|*/|*//*|*[!A-Za-z0-9._/-]*) return 1 ;; esac
  case /$1/ in */./*|*/../*) return 1 ;; esac
}
under() {
  s=
  l=$2
  while [ -n "$l" ]; do
    p=${l%%"$nl"*}
    l=${l#*"$nl"}
    case $p in "$1"/?*) s=$s${p#"$1"/}$nl ;; esac
  done
}
keep() (
  kept=1
  for c in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -e "$c" ] || [ -L "$c" ] || continue
    n=${c##*/}
    if [ -d "$c" ] && [ ! -L "$c" ] && ok "$n"; then
      case $nl$2 in
        *"$nl$n$nl"*) kept=0; continue ;;
        *"$nl$n/"*)
          under "$n" "$2"
          keep "$c" "$s"
          case $? in 0) kept=0; continue ;; 1) ;; *) exit 2 ;; esac ;;
      esac
    fi
    rm -rf -- "$c" || exit 2
  done
  exit "$kept"
)
scrub() (
  a=$1
  l=$2
  while :; do
    case $l in */*) ;; *) break ;; esac
    a=$a/${l%%/*}
    l=${l#*/}
    if [ -L "$a" ]; then rm -f -- "$a"; exit; fi
    [ -d "$a" ] || exit 0
  done
  t=$1/$2
  if [ -L "$t" ] || [ ! -d "$t" ]; then rm -rf -- "$t"; exit; fi
  under "$2" "$3"
  if [ -z "$s" ]; then rm -rf -- "$t"; exit; fi
  keep "$t" "$s"
  case $? in 0) exit 0 ;; 1) rm -rf -- "$t" ;; *) exit 1 ;; esac
)
l=$x$k
while [ -n "$l" ]; do
  e=${l%%"$nl"*}
  l=${l#*"$nl"}
  [ -z "$e" ] || ok "$e" || exit 1
done
clean() {
  h=$1
  shift
  for p in "$@"; do rm -rf -- "$h/$p" || exit 1; done
  l=$x
  while [ -n "$l" ]; do
    e=${l%%"$nl"*}
    l=${l#*"$nl"}
    [ -z "$e" ] || scrub "$h" "$e" "$k" || exit 1
  done
}
for d in "$r/root" "$r"/home/*; do
  [ -d "$d" ] && [ ! -L "$d" ] || continue
  clean "$d" "$@"
done
q=$o$w
while [ -n "$q" ]; do
  d=${q%%"$nl"*}
  q=${q#*"$nl"}
  case $d in /*) ;; *) exit 1 ;; esac
  d=$r${d%/}
  [ -d "$d/" ] || continue
  if [ "$d/" -ef "$r/" ]; then
    l=$x
    while [ -n "$l" ]; do
      e=${l%%"$nl"*}
      l=${l#*"$nl"}
      case $e in ''|.*) ;; *) echo "a home is /: $e there may be the system's" >&2; exit 1 ;; esac
    done
  fi
  clean "$d" "$@"
done
no_system() { [ ! "$1" -ef "$r$2" ] || { echo "$2 is no sign-in" >&2; exit 1; }; }
while [ -n "$c" ]; do
  p=${c%%"$nl"*}
  c=${c#*"$nl"}
  case $p/ in *//*|*/./*|*/../*) exit 1 ;; /?*) ;; *) exit 1 ;; esac
  p=$r$p
  if [ -d "$p" ] && [ ! -L "$p" ]; then
    for d in '' /usr /usr/local; do
      for n in '' bin boot dev etc home lib lib32 lib64 libexec local media mnt opt proc root run sbin share srv sys tmp usr \
        var workspace; do
        no_system "$p" "$d/$n"
      done
    done
    for n in lib run cache log tmp; do no_system "$p" "/var/$n"; done
  fi
  rm -rf -- "$p" || exit 1
done
l=$r/mnt/lower m=
if [ -z "$r" ]; then
  mkdir -p "$l" && mount -n -t erofs -o ro /dev/vda "$l" && m=1 || exit 1
fi
if [ -f "$l/etc/environment" ] && [ ! -L "$l/etc/environment" ]; then
  rm -f -- "$r/etc/environment" && cat -- "$l/etc/environment" >"$r/etc/environment"; rc=$?
else
  rm -f -- "$r/etc/environment"; rc=$?
fi
if [ -z "$o" ] && { [ -e "$l/etc/home-sandbox/oci-runtime.json" ] || [ -L "$l/etc" ]; }; then
  echo "the base was built from an OCI image and its homes are not on record" >&2
  rc=1
fi
[ -z "$m" ] || umount -n "$l" || rc=1
if [ "$rc" = 0 ] && [ -z "$r" ]; then
  sync && fstrim /mnt/rw && sync || rc=1
fi
exit "$rc"
"#;

/// The argv of the isolation pass: [`ISOLATE_SCRIPT`] run by `/bin/sh` on `root` (`/` in a VM), with the create's
/// `isolate_scrub_extra` and `isolate_preserve`, the homes of the `base` ([`crate::base_build::scrub_targets_of`]), those
/// the disk `carried` from earlier bases, and the sign-ins of both outside a home, each joined into one argv string of
/// newline-terminated entries (data for the script, never spliced into its code), then every [`ISOLATE_HOME_PATHS`]
/// entry. The base's own homes stay apart: that there are none is something the script checks.
pub fn isolate_argv(
    root: &str,
    extra: &[String],
    preserve: &[String],
    base: &ScrubTargets,
    carried: &ScrubTargets,
) -> Vec<String> {
    let join = |l: &[String]| l.iter().map(|e| format!("{e}\n")).collect::<String>();
    let mut argv: Vec<String> = ["/bin/sh", "-c", ISOLATE_SCRIPT, "sh", root]
        .iter()
        .map(|a| a.to_string())
        .collect();
    argv.push(join(extra));
    argv.push(join(preserve));
    argv.push(join(&base.homes));
    argv.push(join(&carried.homes));
    argv.push(join(&base.cred_paths) + &join(&carried.cred_paths));
    argv.extend(ISOLATE_HOME_PATHS.iter().map(|p| p.to_string()));
    argv
}

/// A create's `isolate_scrub_extra` and `isolate_preserve`, held from `create` until its first boot runs the
/// isolation pass (they are not stored in the DB: a resumed sandbox is never isolated again).
#[derive(Clone, Debug, Default)]
pub(crate) struct IsolateLists {
    extra: Vec<String>,
    preserve: Vec<String>,
}

fn snap_fail(e: SnapError) -> Fail {
    match e {
        SnapError::BadName(_) => Fail::BadRequest(e.to_string()),
        SnapError::Exists(_) | SnapError::Busy(_) => Fail::Conflict(e.to_string()),
        SnapError::NotFound(_) => Fail::NotFound(e.to_string()),
        SnapError::TooLarge { .. } | SnapError::Aborted(_) => Fail::Storage(e.to_string()),
        SnapError::Corrupt(_) | SnapError::Io(_) => Fail::Internal(e.to_string()),
    }
}

/// Removes a private snapshot clone however the save ends.
struct RemoveOnDrop(PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Clone, Debug, Default)]
pub struct SaveReq {
    /// The caller's label selector, as [`PatchReq::selector`]: checked under the sandbox's lock, before the capture.
    pub selector: Option<Selector>,
    pub name: String,
    pub sandbox_id: String,
    pub replace: bool,
    /// Save a running sandbox with a large upper even though the pool cannot reflink: the guest stays frozen for the
    /// whole sparse copy (`allow_slow_freeze`).
    pub allow_slow_freeze: bool,
}

/// `409 snapshot_requires_stop`: a running sandbox's upper (`allocated`: its allocated bytes, `None` when it could
/// not be measured) is too big to freeze through a sparse copy on a pool that cannot reflink.
fn slow_freeze_refusal(id: &str, allocated: Option<u64>) -> Fail {
    let mut extra = serde_json::Map::new();
    extra.insert("allocated_bytes".into(), json!(allocated));
    extra.insert("limit_bytes".into(), json!(storage::SLOW_FREEZE_LIMIT_BYTES));
    Fail::Detailed(
        409,
        "snapshot_requires_stop",
        format!(
            "non-reflink pool cannot safely freeze a running upper > 512 MiB (sandbox {id} allocates {}); stop the \
             sandbox first or pass allow_slow_freeze: true",
            allocated.map_or_else(|| "an unknown amount".to_string(), |b| format!("{b} bytes"))
        ),
        extra,
    )
}

/// `(dev, ino, len, mtime_ns)` of a base image when its SHA-256 was taken.
type SumKey = (u64, u64, u64, i128);

fn sum_key(m: &std::fs::Metadata) -> SumKey {
    use std::os::unix::fs::MetadataExt;
    (
        m.dev(),
        m.ino(),
        m.len(),
        i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
    )
}

#[derive(Clone, Debug, Default)]
pub struct CreateReq {
    pub image: String,
    pub thread: String,
    pub project: Option<String>,
    pub vcpu: Option<u32>,
    pub mem_mib: Option<u32>,
    pub disk_gib: Option<u32>,
    /// Phase 4: `60..=86400`.
    pub ttl_s: Option<u64>,
    /// Phase 4: `home-only` (default), `open` or `closed`.
    pub inbound: Option<String>,
    pub isolated: bool,
    /// Phase 4 (#77 #15): `image` must name a warm base (`create --from`); an EROFS base of that name is never
    /// booted instead (`400 unknown_image`).
    pub warm_only: bool,
    /// `isolated` only (`400 invalid_input` otherwise): home-relative paths [`ISOLATE_SCRIPT`] also scrubs in every
    /// home, at most 32 ([`storage::validate_isolate_lists`]). Both lists empty on an isolated create: the daemon's
    /// `SBX_ISOLATE_SCRUB_EXTRA` / `SBX_ISOLATE_PRESERVE` (P1-3).
    pub isolate_scrub_extra: Vec<String>,
    /// `isolated` only: paths strictly inside an `isolate_scrub_extra` entry kept (as real directories) by its scrub.
    pub isolate_preserve: Vec<String>,
    /// OSS Phase 2: a unique human name ([`storage::valid_sandbox_name`]), usable wherever an id is.
    pub name: Option<String>,
    /// OSS Phase 2: free-form labels ([`storage::valid_labels`]; the API refuses a client's reserved ones,
    /// [`storage::unreserved_labels`]).
    pub labels: BTreeMap<String, String>,
    /// OSS Phase 2: a persistent sandbox (journaled upper, pinned base, never reaped or evicted; see the module docs).
    pub persistent: bool,
}

/// OSS Phase 2 `PATCH /v1/sandboxes/{id}`: every field optional; `name` / `ttl_s` `Some(None)` clear them, `labels`
/// replaces the whole map.
#[derive(Clone, Debug, Default)]
pub struct PatchReq {
    pub persistent: Option<bool>,
    pub name: Option<Option<String>>,
    pub labels: Option<BTreeMap<String, String>>,
    pub ttl_s: Option<Option<u64>>,
    /// The caller's label selector: the sandbox must match it (else `404`, as if it were not there) and still match it
    /// after the change (else `403 forbidden`). Checked under the sandbox's lock, against the labels being replaced.
    pub selector: Option<Selector>,
}

/// OSS Phase 2: what [`Manager::graceful_shutdown_persistent`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Stopped cleanly (`stopped`, `needs_fsck = 0`).
    pub clean: Vec<String>,
    /// Not down before the deadline: left live for the next startup reconcile (`stopped`, `needs_fsck = 1`).
    pub left: Vec<String>,
}

/// `POST /v1/sandboxes/bulk-kill`, validated.
#[derive(Clone, Debug, Default)]
pub struct BulkKillReq {
    /// Every one of these labels (at least one).
    pub labels: Selector,
    /// In one of these states; empty: in any.
    pub states: Vec<String>,
    pub dry_run: bool,
    /// Persistent sandboxes too.
    pub force: bool,
}

/// A sandbox a bulk kill matched and left alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BulkKillSkipped {
    pub id: String,
    pub name: Option<String>,
    pub persistent: bool,
    pub state: String,
    pub reason: &'static str,
}

/// A sandbox a bulk kill could not destroy, with the [`Fail`] code and message to act on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BulkKillFailed {
    pub id: String,
    pub code: &'static str,
    pub message: &'static str,
}

/// The answer to a bulk kill. Every matched sandbox is in exactly one list, each sorted by id.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BulkKillReport {
    pub dry_run: bool,
    pub matched: usize,
    pub killed_count: usize,
    pub would_kill_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub killed: Vec<String>,
    pub would_kill: Vec<String>,
    pub skipped: Vec<BulkKillSkipped>,
    pub failed: Vec<BulkKillFailed>,
}

/// What became of one sandbox of a bulk kill.
enum BulkKillOne {
    Killed(String),
    WouldKill(String),
    Skipped(BulkKillSkipped),
    Failed(BulkKillFailed),
}

impl BulkKillOne {
    fn skipped(row: &Row, reason: &'static str) -> BulkKillOne {
        BulkKillOne::Skipped(BulkKillSkipped {
            id: row.id.clone(),
            name: row.name.clone(),
            persistent: row.persistent,
            state: row.state.clone(),
            reason,
        })
    }

    fn failed(id: String, code: &'static str, message: &'static str) -> BulkKillOne {
        BulkKillOne::Failed(BulkKillFailed { id, code, message })
    }
}

impl BulkKillReport {
    fn new(dry_run: bool, all: Vec<BulkKillOne>) -> BulkKillReport {
        let mut r = BulkKillReport {
            dry_run,
            matched: all.len(),
            ..BulkKillReport::default()
        };
        for one in all {
            match one {
                BulkKillOne::Killed(id) => r.killed.push(id),
                BulkKillOne::WouldKill(id) => r.would_kill.push(id),
                BulkKillOne::Skipped(s) => r.skipped.push(s),
                BulkKillOne::Failed(f) => r.failed.push(f),
            }
        }
        r.killed.sort_unstable();
        r.would_kill.sort_unstable();
        r.skipped.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        r.failed.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        r.killed_count = r.killed.len();
        r.would_kill_count = r.would_kill.len();
        r.skipped_count = r.skipped.len();
        r.failed_count = r.failed.len();
        r
    }
}

struct Proc {
    exited: watch::Receiver<bool>,
    /// Which VMM of this sandbox it is (Phase 4: a resumed sandbox boots a new one under the same id).
    gen: u64,
    /// The signal that killed it (0: none), set before `exited` turns true.
    exit_signal: Arc<std::sync::atomic::AtomicI32>,
    /// Nothing is ever sent: it is dropped with this entry, which wakes an exit monitor waiting for the sandbox lock
    /// ([`Manager::on_exit`]) as soon as a teardown took the entry out of `procs`.
    removed: watch::Sender<()>,
}

impl Proc {
    fn died_of_sigterm(&self) -> bool {
        self.exit_signal.load(Ordering::SeqCst) == libc::SIGTERM
    }
}

/// What an exit monitor finds when it tries its sandbox's lock ([`Manager::try_exit_lock`]).
enum ExitLock {
    /// Its VMM is still the sandbox's current one, and nobody can change that while this guard lives.
    Held(tokio::sync::OwnedMutexGuard<()>),
    /// Its VMM is still the current one, but another operation holds the sandbox lock.
    Busy,
    /// A teardown already dealt with its VMM: nothing left to do.
    Gone,
}

/// How often an exit monitor tries a busy sandbox lock again: doubling between these two.
const EXIT_LOCK_BACKOFF_MIN: Duration = Duration::from_millis(1);
const EXIT_LOCK_BACKOFF_MAX: Duration = Duration::from_millis(25);

/// Tests: where the exit monitors are, and a way to hold them there.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ExitProbe {
    /// Calls that found their VMM current.
    pub current: AtomicU64,
    /// Each of those holds this (read) for a moment before it first tries the sandbox lock.
    pub gate: tokio::sync::RwLock<()>,
    /// Tries that found the sandbox lock busy.
    pub busy: AtomicU64,
    /// Sandbox locks acquired, each then held for `hold_ms` before anything else.
    pub acquired: AtomicU64,
    pub hold_ms: AtomicU64,
    /// Exit monitors (spawned by a boot) that are over.
    pub finished: AtomicU64,
}

/// What an upper is checked for ([`Manager::check_upper`]): a resume is also refused while the daemon is paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FsckFor {
    Resume,
    Rebase,
}

/// Every VMM launch gets the next number, so an exit monitor acts on its own VMM only.
static PROC_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub struct Manager {
    pub cfg: Config,
    db: Mutex<Db>,
    /// Records when scoped tokens were last used, without `db`.
    pub(crate) token_uses: TokenUses,
    pub probe: Arc<dyn Probe>,
    pub runner: Arc<dyn Runner>,
    backend: Arc<dyn Backend>,
    user: VmUser,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    procs: Mutex<HashMap<String, Proc>>,
    /// False while the pool is below its floor (watchdog): `/v1/health` says `ok: false`, creates and
    /// syncs are refused.
    pool_ok: AtomicBool,
    /// At most `max_concurrent_syncs` spools at once.
    pub syncs: Arc<Semaphore>,
    /// File writes whose bytes may be in memory at once (each at most 16 MiB), and reads of file contents.
    pub(crate) uploads: crate::guest::Turns,
    pub(crate) reads: crate::guest::Turns,
    /// The cold snapshot store (warm bases).
    pub store: Arc<Store>,
    /// At most `max_concurrent_snapshots` saves at once.
    snap_saves: Arc<Semaphore>,
    /// SHA-256 of base images, keyed by path and invalidated by device/inode/size/mtime.
    base_sums: Mutex<HashMap<PathBuf, (SumKey, String)>>,
    /// Warm bases pinned from `create` until their upper is restored (eviction, replace and delete skip them).
    restore_pins: Mutex<HashMap<String, NamePin>>,
    /// Phase 4 HTTPS endpoints (revoked on every teardown).
    pub endpoints: Arc<Endpoints>,
    /// Phase 5f: the page-cache reclaim controller ([`crate::balloon`]).
    pub balloon: Arc<BalloonCtl>,
    /// Sandboxes whose TTL stop task is running (the watchdog starts at most one each).
    ttl_stopping: Mutex<HashSet<String>>,
    /// Phase 5g: the serialized unlink worker of evicted uppers (`@vms/.trash`).
    pub trash: Arc<TrashQueue>,
    /// Phase 5g: `stopped` sandboxes evicted by the watchdog's proactive tier-2 pass since startup.
    proactive_evictions_total: AtomicU64,
    /// Phase 5g (Review 1 P2-1): this episode of an infeasible proactive pass (tier 2 above its high watermark even
    /// with every candidate evicted) was logged; cleared once tier 2 is back at or below high, or a pass is feasible.
    pub(crate) proactive_infeasible_logged: AtomicBool,
    /// `e2fsck` runs on stopped uppers, for `/v1/health`.
    pub fsck: Arc<storage::FsckCounters>,
    /// At most `max_concurrent_fsck` of [`Self::fsck_upper`] at once. Closed when the daemon shuts down, so whoever still
    /// waits is refused at once.
    fsck_slots: Semaphore,
    /// Sandboxes whose last `e2fsck` verdict was a timeout: the next one in a row is final ([`Self::fsck_upper`]).
    /// In memory only: a restart allows one more retry.
    fsck_timeouts: Mutex<HashSet<String>>,
    /// Tests: `evict_stopped` calls (attempts, whatever their outcome).
    #[cfg(test)]
    pub(crate) evict_attempts: AtomicU64,
    /// Phase 5d (#255 P2-A): the unit is stopping (SIGTERM/SIGINT reached the daemon). VMMs that die now leave their
    /// rows live for the next startup reconcile to destroy, never `stopped` on an upper cut mid-write.
    shutting_down: AtomicBool,
    /// Tests: a save holds this (read) between its capture and its fsck, so a test can keep one in flight.
    #[cfg(test)]
    pub(crate) save_gate: tokio::sync::RwLock<()>,
    /// Tests: a resume holds this (read) for a moment between its base hash and its final admission.
    #[cfg(test)]
    pub(crate) resume_gate: tokio::sync::RwLock<()>,
    #[cfg(test)]
    pub(crate) exit_probe: ExitProbe,
    /// Tests: bytes an upper reports as allocated, instead of its `st_blocks` (a GiB-sized allocation without writing
    /// GiBs).
    #[cfg(test)]
    pub(crate) fake_allocated: Mutex<HashMap<String, u64>>,
    /// Tests: uppers whose `lstat` "fails" (left out of `upper_allocations()`, as an EIO would leave them).
    #[cfg(test)]
    pub(crate) fake_unmeasured: Mutex<HashSet<String>>,
    /// An isolated create's scrub lists, from `create` until its boot takes them (every return path: no leak).
    pub(crate) isolate_lists: Mutex<HashMap<String, IsolateLists>>,
    /// OSS Phase 2: serializes `.store` pinning, base alias updates and the store's GC, so a pin and a GC never race
    /// (a sandbox's `base_sha256` is recorded before it is released).
    pub base_lock: Arc<tokio::sync::Mutex<()>>,
    /// P2-5: `.store` SHA-256s pinned by an operation still in flight (a rebase: pinned under [`Self::base_lock`],
    /// committed to its row minutes later), with how many hold each. Registered under `base_lock` together with the
    /// pin and honoured by the store's GC, so the lock need not be held across the operation's I/O. See
    /// [`crate::bases::PendingPin`].
    pub(crate) pending_base_pins: Arc<Mutex<HashMap<String, usize>>>,
    /// At most `max_concurrent_base_builds` builder VMs at once ([`crate::base_build`]).
    pub(crate) base_builds: Arc<Semaphore>,
    /// What the daemon counts for `GET /metrics`.
    pub metrics: Arc<Metrics>,
}

fn internal(e: String) -> Fail {
    Fail::Internal(e)
}

impl Manager {
    pub fn new(
        cfg: Config,
        db: Db,
        probe: Arc<dyn Probe>,
        runner: Arc<dyn Runner>,
        backend: Arc<dyn Backend>,
        user: VmUser,
        store: Arc<Store>,
    ) -> Arc<Manager> {
        let cfg_syncs = cfg.max_concurrent_syncs as usize;
        let snaps = cfg.max_concurrent_snapshots as usize;
        let fscks = cfg.max_concurrent_fsck as usize;
        let builds = cfg.max_concurrent_base_builds as usize;
        let endpoints = Endpoints::new(&cfg);
        let balloon = BalloonCtl::new(&cfg);
        let trash = TrashQueue::new(storage::trash_dir(&cfg));
        Arc::new(Manager {
            cfg,
            token_uses: TokenUses::new(db.path()),
            db: Mutex::new(db),
            probe,
            runner,
            backend,
            user,
            locks: Mutex::new(HashMap::new()),
            procs: Mutex::new(HashMap::new()),
            pool_ok: AtomicBool::new(true),
            syncs: Arc::new(Semaphore::new(cfg_syncs)),
            uploads: crate::files::uploads(),
            reads: crate::files::reads(),
            store,
            snap_saves: Arc::new(Semaphore::new(snaps)),
            base_sums: Mutex::new(HashMap::new()),
            restore_pins: Mutex::new(HashMap::new()),
            endpoints,
            balloon,
            ttl_stopping: Mutex::new(HashSet::new()),
            trash,
            proactive_evictions_total: AtomicU64::new(0),
            proactive_infeasible_logged: AtomicBool::new(false),
            fsck: Arc::default(),
            fsck_slots: Semaphore::new(fscks),
            fsck_timeouts: Mutex::new(HashSet::new()),
            #[cfg(test)]
            evict_attempts: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            #[cfg(test)]
            save_gate: tokio::sync::RwLock::new(()),
            #[cfg(test)]
            resume_gate: tokio::sync::RwLock::new(()),
            #[cfg(test)]
            exit_probe: ExitProbe::default(),
            #[cfg(test)]
            fake_allocated: Mutex::new(HashMap::new()),
            #[cfg(test)]
            fake_unmeasured: Mutex::new(HashSet::new()),
            isolate_lists: Mutex::new(HashMap::new()),
            base_lock: Arc::new(tokio::sync::Mutex::new(())),
            pending_base_pins: Arc::new(Mutex::new(HashMap::new())),
            base_builds: Arc::new(Semaphore::new(builds)),
            metrics: Arc::default(),
        })
    }

    /// One `statvfs` of the pool off the async workers, bounded.
    pub async fn disk_now(&self) -> Result<DiskStat, String> {
        let (probe, root) = (self.probe.clone(), self.cfg.pool_root.clone());
        match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || probe.disk(&root)),
        )
        .await
        {
            Ok(Ok(Ok(d))) => Ok(d),
            Ok(Ok(Err(e))) => Err(e.to_string()),
            _ => Err("pool statvfs timed out".into()),
        }
    }

    /// The SHA-256 of `path` when the cache still describes the file as it is now, without hashing anything; `None`
    /// when the file is gone or its device, inode, size or mtime changed since it was last hashed.
    fn cached_base_sha256(&self, path: &Path) -> Option<String> {
        let m = std::fs::metadata(path).ok()?;
        self.base_sums
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(path)
            .filter(|(k, _)| *k == sum_key(&m))
            .map(|(_, sum)| sum.clone())
    }

    /// Tests: the cached SHA-256 of `path` still describes the file as it is now (no hash would run).
    #[cfg(test)]
    pub(crate) fn base_sum_cached(&self, path: &Path) -> bool {
        self.cached_base_sha256(path).is_some()
    }

    /// Tests: TTL stop tasks running now.
    #[cfg(test)]
    pub(crate) fn ttl_stops_in_flight(&self) -> usize {
        self.ttl_stopping.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// SHA-256 of a base image (cached until its device, inode, size or mtime changes).
    pub async fn base_sha256(&self, path: &Path) -> Result<String, Fail> {
        Ok(self.base_identity(path).await?.1)
    }

    /// The identity (`SumKey`) and SHA-256 of a base image. The file is hashed through one open fd and its identity
    /// read from that same fd, so the two always describe the same inode.
    async fn base_identity(&self, path: &Path) -> Result<(SumKey, String), Fail> {
        let m = std::fs::metadata(path).map_err(|e| Fail::Internal(format!("{}: {e}", path.display())))?;
        let key = sum_key(&m);
        if let Some((k, sum)) = self.base_sums.lock().unwrap_or_else(|p| p.into_inner()).get(path) {
            if *k == key {
                return Ok((key, sum.clone()));
            }
        }
        let p = path.to_path_buf();
        let (key, sum) = tokio::task::spawn_blocking(move || {
            let f = std::fs::File::open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let key = sum_key(&f.metadata().map_err(|e| format!("{}: {e}", p.display()))?);
            let sum = storage::sha256_reader(f).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok::<_, String>((key, sum))
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))?
        .map_err(Fail::Internal)?;
        self.base_sums
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(path.to_path_buf(), (key, sum.clone()));
        Ok((key, sum))
    }

    /// The SHA-256 of a store image just written, so nothing hashes it again.
    pub(crate) fn remember_base_sum(&self, path: &Path, sum: &str) {
        if let Ok(m) = std::fs::metadata(path) {
            self.base_sums
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(path.to_path_buf(), (sum_key(&m), sum.to_string()));
        }
    }

    pub fn pool_ok(&self) -> bool {
        self.pool_ok.load(Ordering::SeqCst)
    }

    /// Phase 5d (#255 P2-A): SIGTERM or SIGINT reached the daemon: the unit is being stopped (deploy, egress restart
    /// via `Requires=`, reboot). systemd signals the VMMs too, without a guest shutdown.
    pub fn begin_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            eprintln!(
                "home-sandboxd: shutting down: VMMs that exit now stay as they are for the next startup reconcile"
            );
        }
        self.fsck_slots.close();
        // Phase 5g: the unlink worker stops after the unlink in flight; the startup reconcile sweeps the rest.
        self.trash.shutdown();
    }

    /// Phase 5g: start the serialized unlink worker of evicted uppers (`main.rs`; a test `Manager` starts it lazily).
    pub fn spawn_trash_worker(&self) {
        self.trash.spawn_worker();
    }

    /// Phase 5g: evicted uppers queued for unlinking or being unlinked.
    pub fn trash_pending(&self) -> usize {
        self.trash.pending()
    }

    /// Phase 5g: evicted uppers unlinked since startup.
    pub fn trash_unlinked_total(&self) -> u64 {
        self.trash.unlinked_total()
    }

    /// Phase 5g: `stopped` sandboxes the watchdog evicted proactively since startup.
    pub fn proactive_evictions_total(&self) -> u64 {
        self.proactive_evictions_total.load(Ordering::SeqCst)
    }

    pub fn shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// The current VMM of `id` died of SIGTERM. The daemon and the OOM killer only ever SIGKILL; a SIGTERM is almost
    /// always systemd stopping the unit, which signals the daemon (the main PID) first, so [`Self::unit_is_stopping`]
    /// waits a moment for the daemon's own SIGTERM to be handled.
    fn died_of_sigterm(&self, id: &str) -> bool {
        self.procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .is_some_and(Proc::died_of_sigterm)
    }

    /// #271 m-A: is the unit stopping? True at once when the daemon is shutting down; otherwise waits up to
    /// [`UNIT_STOP_GRACE`] for its SIGTERM to arrive (a VMM SIGTERMed by systemd may be reaped a moment before the
    /// daemon handles its own). False: a SIGTERM from someone else (an operator's `kill`), not a unit stop.
    async fn unit_is_stopping(&self) -> bool {
        let t = Instant::now();
        while !self.shutting_down() {
            if t.elapsed() >= UNIT_STOP_GRACE {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        true
    }

    /// The operator pause sentinel exists (one `lstat`, no lock).
    pub fn paused(&self) -> bool {
        std::fs::symlink_metadata(&self.cfg.pause_file).is_ok()
    }

    fn refuse_if_paused(&self) -> Result<(), Fail> {
        if self.paused() {
            return Err(coded(
                503,
                "provider_paused",
                "home-sandboxd is paused by operator",
            ));
        }
        Ok(())
    }

    pub(crate) fn refuse_if_shutting_down(&self) -> Result<(), Fail> {
        if self.shutting_down() {
            return Err(Fail::Capacity("home-sandboxd is shutting down".into()));
        }
        Ok(())
    }

    /// No boot once the operator paused the daemon or it is going down. A resume asks again after everything that takes
    /// time: a pause followed by a restart must not find a VM it booted meanwhile (the reconcile would destroy it).
    pub(crate) fn refuse_boots(&self) -> Result<(), Fail> {
        self.refuse_if_shutting_down()?;
        self.refuse_if_paused()
    }

    /// Lock-map size (tests: entries are pruned on destroy/reap).
    pub fn lock_entries(&self) -> usize {
        self.locks.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Phase 5f: someone holds `id`'s sandbox lock right now (never creates a lock entry).
    fn lock_busy(&self, id: &str) -> bool {
        self.locks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .is_some_and(|l| l.try_lock().is_err())
    }

    /// `id`'s sandbox lock, its `locks` entry made if there is none. Its caller must not leave that entry behind for a
    /// destroyed sandbox (nobody would ever remove it): [`Self::lock_sandbox`] sees to that.
    pub(crate) fn lock_for(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    /// Wait for `id`'s sandbox lock. When the sandbox was destroyed by then (a `DELETE` that finished before a create's
    /// boot task, or any request that had already looked the row up, first asked for the lock), the `locks` entry this
    /// made anew goes again: ids are never reused, so nobody needs it. The caller still reads the row itself.
    pub(crate) async fn lock_sandbox(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let guard = self.lock_for(id).lock_owned().await;
        // Bind first: the DB guard must be gone before `locks` is taken.
        let row = self.db().get(id);
        // An unreadable row may be a live one: its entry stays.
        let gone = match row {
            Ok(Some(r)) => r.state == "destroyed",
            Ok(None) => true,
            Err(_) => false,
        };
        if gone {
            self.forget_lock(id);
        }
        guard
    }

    /// Drop the `locks` entry of `id`, whose row is `destroyed` or gone (never of any other: see the lock order above).
    fn forget_lock(&self, id: &str) {
        self.locks.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
    }

    fn check_id(id: &str) -> Result<(), Fail> {
        if storage::valid_id(id) {
            Ok(())
        } else {
            Err(Fail::BadRequest("malformed sandbox id".into()))
        }
    }

    pub fn get(&self, id: &str) -> Result<Row, Fail> {
        Self::check_id(id)?;
        match self.db().get(id).map_err(internal)? {
            Some(r) if r.state != "destroyed" => Ok(r),
            _ => Err(Self::no_sandbox(id)),
        }
    }

    /// `404 not_found` for a sandbox `r` (an id or a name) that is not there, or not there for this caller: the two
    /// must read the same.
    pub(crate) fn no_sandbox(r: &str) -> Fail {
        let named = if storage::valid_id(r) { "" } else { "named " };
        Fail::NotFound(format!("no sandbox {named}{r}"))
    }

    /// [`Self::no_sandbox`] when `row` is outside `sel`, the caller's label selector. Whoever waits for a sandbox's
    /// lock asks this of the row it reads once it holds it: labels change only under that lock, so an operation queued
    /// behind a relabel never acts on a sandbox its caller no longer sees.
    pub(crate) fn within(sel: Option<&Selector>, row: &Row) -> Result<(), Fail> {
        match sel {
            Some(sel) if !crate::auth::labels_match(sel, &row.labels) => Err(Self::no_sandbox(&row.id)),
            _ => Ok(()),
        }
    }

    /// The vsock socket of a running sandbox.
    pub fn agent_uds(&self, id: &str) -> Result<PathBuf, Fail> {
        let r = self.get(id)?;
        if r.state != "running" {
            return Err(Fail::Conflict(format!("sandbox {id} is {}", r.state)));
        }
        Ok(storage::run_dir(&self.cfg, id).join("vsock.sock"))
    }

    /// The rows whose upper counts against the active disk tier: every row that holds one by state (`HOLDS_DISK`),
    /// plus a `failed` row whose upper is still on disk (a failed resume keeps it until the reap; #77 #7). Phase 5g: a
    /// `failed` row whose kept upper was measured when it failed is one without an `lstat`; an unmeasured one is
    /// `lstat`ed as before.
    pub fn disk_holders(&self, db: &Db) -> Result<Vec<DiskHolder>, String> {
        let mut h: Vec<DiskHolder> = db
            .disk_holders()?
            .into_iter()
            .map(|(id, disk_gib, state, alloc)| {
                let stopped = state == "stopped";
                DiskHolder {
                    id,
                    disk_gib,
                    kind: if stopped {
                        UpperKind::Stopped
                    } else {
                        UpperKind::Live
                    },
                    // A live row never carries one (insert and resume clear it); belt and braces.
                    upper_alloc_bytes: alloc.filter(|_| stopped),
                }
            })
            .collect();
        for (id, disk_gib, alloc) in db.failed_rows()? {
            let kept = alloc.is_some() || {
                let upper = storage::vm_dir(&self.cfg, &id).join("upper.ext4");
                std::fs::symlink_metadata(&upper).is_ok_and(|m| m.is_file())
            };
            if kept {
                h.push(DiskHolder {
                    id,
                    disk_gib,
                    kind: UpperKind::FailedKept,
                    upper_alloc_bytes: alloc,
                });
            }
        }
        Ok(h)
    }

    /// The bytes each disk holder's upper already allocates. The per-upper `stat`s run after the DB lock is released.
    /// An upper whose `lstat` fails (other than `NotFound`) is left out: [`disk_accounting`] then counts a dormant one at
    /// its cap and [`Self::eviction_plan`] never evicts it on a guess (Phase 5e Minor 1).
    ///
    /// Phase 5g: only live uppers (a VMM may grow them) are `lstat`ed every time. A dormant one (`stopped`, or `failed`
    /// and kept) is frozen `0600 root` and cannot change, so the allocation measured when it went dormant (cached on its
    /// row) is used as it is; an unmeasured one (a pre-5g row before the startup reconcile, or a failed measurement) is
    /// `lstat`ed as before.
    pub(crate) fn upper_allocations(&self) -> Result<HashMap<String, u64>, Fail> {
        let holders = self.disk_holders(&self.db()).map_err(internal)?;
        #[allow(unused_mut)]
        let mut m: HashMap<String, u64> = holders
            .iter()
            .filter_map(|h| {
                let cached = match h.kind {
                    UpperKind::Live => None,
                    UpperKind::Stopped | UpperKind::FailedKept => h.upper_alloc_bytes,
                };
                cached
                    .or_else(|| storage::upper_allocated(&self.cfg, &h.id))
                    .map(|b| (h.id.clone(), b))
            })
            .collect();
        #[cfg(test)]
        for (id, b) in self
            .fake_allocated
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            if let Some(v) = m.get_mut(id) {
                *v = *b;
            }
        }
        #[cfg(test)]
        for id in self
            .fake_unmeasured
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            m.remove(id);
        }
        Ok(m)
    }

    /// Phase 5e: [`disk_accounting`] of the holders as they are now (under the caller's DB lock), with the
    /// allocations read before it.
    pub(crate) fn disk_accounting_now(
        &self,
        db: &Db,
        allocated: &HashMap<String, u64>,
    ) -> Result<DiskAccounting, String> {
        Ok(disk_accounting(&self.disk_holders(db)?, allocated))
    }

    /// The host state for admission, with the active-tier disk bytes (live caps + dormant allocations, and the live
    /// uppers' not-yet-allocated commitments) of the holders as they are now, under the DB lock: a row inserted
    /// meanwhile counts in full.
    fn host_state_with_disks(
        &self,
        db: &Db,
        allocated: &HashMap<String, u64>,
    ) -> Result<admission::HostState, Fail> {
        let mut hs = db.host_state().map_err(internal)?;
        let acct = self.disk_accounting_now(db, allocated).map_err(internal)?;
        hs.active_disk_bytes = acct.uppers_bytes();
        hs.committed_disk_bytes = acct.committed_bytes;
        Ok(hs)
    }

    /// Admission with tier-2 LRU eviction, for `create` and (Phase 5e) `resume`'s final admission (step 6). Each round
    /// reads the uppers' allocations and the probes before the DB lock, sizes the request from those allocations
    /// (`req_for`), and decides under the DB lock; `on_admit` runs under that same lock (lease + row update), so the
    /// decision and what it admits are atomic. On a tier-2 refusal (`ActiveBudget`, a positive match), the least
    /// recently used `stopped` sandboxes not in `skipped` are evicted ([`Self::eviction_plan`]): none when all of them
    /// together could not cover the shortfall, else at most [`MAX_EVICTIONS_PER_ADMISSION`], none once
    /// [`EVICT_DEADLINE`] has passed, then admission runs again (`503` at once when it is still short: the next request
    /// carries on from the next LRU victims). Nothing here awaits.
    fn admit_evicting<T>(
        &self,
        mode: admission::AdmitMode,
        skipped: &mut HashSet<String>,
        mut req_for: impl FnMut(&HashMap<String, u64>) -> admission::Resources,
        on_admit: impl FnOnce(&Db, admission::Resources) -> Result<T, Fail>,
    ) -> Result<T, Fail> {
        let t0 = Instant::now();
        let mut evicted = 0usize;
        let mut on_admit = Some(on_admit);
        loop {
            // M4: probes and per-upper stats run before the DB lock. Uppers first, statvfs second: growth in
            // between can only make the decision more conservative.
            let allocated = self.upper_allocations()?;
            let readings = admission::read_probes(&self.cfg, self.probe.as_ref());
            let res = req_for(&allocated);
            let refusal = {
                let db = self.db();
                let hs = self.host_state_with_disks(&db, &allocated)?;
                match admission::admit_gated_for(&self.cfg, &readings, hs, res, mode) {
                    Ok(()) => {
                        let f = on_admit
                            .take()
                            .expect("on_admit runs once: the loop returns right after");
                        return f(&db, res);
                    }
                    Err(r) => r,
                }
            };
            // The DB lock is released before any eviction. Every round evicts at least one victim or skips at least
            // one busy one (the plan never repeats a skipped one), so the loop is bounded by the evictions, the
            // candidates and the deadline. A round whose space a concurrent create or resume took is still progress
            // (#271 m-B): the next round plans the next LRU victims.
            if !refusal.gate.evictable()
                || evicted >= MAX_EVICTIONS_PER_ADMISSION
                || t0.elapsed() >= EVICT_DEADLINE
            {
                return Err(Fail::Capacity(refusal.msg));
            }
            let plan = self.eviction_plan(
                &refusal,
                &allocated,
                skipped,
                MAX_EVICTIONS_PER_ADMISSION - evicted,
            )?;
            if plan.victims.is_empty() {
                return Err(Fail::Capacity(refusal.msg));
            }
            if plan.capped() {
                // P2-2: the LRU head is many small uppers. Evict this bounded batch; a later request goes on from
                // there, so retries converge instead of wedging on the same head.
                eprintln!(
                    "home-sandboxd: tier-2 eviction capped ({mode}): {} victims free {} MiB of the {} MiB short \
                     ({} MiB evictable in all); evicting this batch, the request is refused if still short",
                    plan.victims.len(),
                    plan.planned_bytes.div_ceil(1 << 20),
                    plan.short_bytes.div_ceil(1 << 20),
                    plan.evictable_bytes.div_ceil(1 << 20)
                );
            }
            let why = format!(
                "LRU, Tier-2 active budget, for a {mode}; short={} MiB",
                refusal.short_bytes.div_ceil(1 << 20)
            );
            for victim in plan.victims {
                if t0.elapsed() >= EVICT_DEADLINE {
                    break;
                }
                // Synchronous and O(1) on disk (a rename): nothing here can be cancelled halfway or wait on I/O
                // proportional to the upper's size.
                match self.evict_stopped(&victim, &why) {
                    Ok(true) => evicted += 1,
                    Ok(false) => {
                        skipped.insert(victim);
                    }
                    Err(e) => {
                        eprintln!("home-sandboxd: {victim}: eviction failed: {e:?}");
                        skipped.insert(victim);
                    }
                }
            }
        }
    }

    fn refuse_below_floor(&self) -> Result<(), Fail> {
        if self.pool_ok() {
            return Ok(());
        }
        Err(Fail::Capacity(format!(
            "pool watchdog: {} is below its {}% free floor",
            self.cfg.pool_root.display(),
            self.cfg.disk_floor_pct
        )))
    }

    /// Validate, admit (fail fast), lease, record `starting`, and boot in the background.
    ///
    /// Phase 5d: when admission refuses on tier 2 (`active budget`, a positive match: never on VM count, vCPU, RAM,
    /// host memory, the pool floor or, Phase 5e, the disk commitments), the least recently used `stopped` sandboxes
    /// are evicted (destroyed and expired, so their `resume` is `409 snapshot_expired`) and admission runs again: at
    /// most [`MAX_EVICTIONS_PER_ADMISSION`] of them, only as many as the shortfall needs by what each frees at once
    /// ([`Self::eviction_plan`]), and none when evicting every candidate could not cover it (e.g. tier 2 is held by
    /// running sandboxes): then it is `503` at once. A sandbox whose lock is held (resume, stop, save capture, destroy
    /// in flight) is skipped. Each eviction is a rename plus one SQL statement; the upper is unlinked in the
    /// background. Nothing in `create` awaits ([`Self::admit_evicting`]).
    pub async fn create(self: &Arc<Self>, req: CreateReq) -> Result<Row, Fail> {
        let t0 = Instant::now();
        let r = self.create_uncounted(req).await;
        let outcome = r.as_ref().map_or_else(Outcome::of, |_| Outcome::Admitted);
        self.metrics.admission(Mode::Create, outcome, t0.elapsed());
        if let Ok(row) = &r {
            let warm = row.base.is_some();
            self.metrics
                .created(if warm { Source::WarmBase } else { Source::Base });
        }
        r
    }

    /// [`Self::create`], but for its metrics.
    async fn create_uncounted(self: &Arc<Self>, mut req: CreateReq) -> Result<Row, Fail> {
        self.refuse_if_paused()?;
        if let Some(t) = req.ttl_s {
            if !(60..=86_400).contains(&t) {
                return Err(coded(
                    400,
                    "invalid_input",
                    format!("ttl_s={t} is out of range 60..=86400"),
                ));
            }
        }
        let inbound = req.inbound.clone().unwrap_or_else(|| "home-only".into());
        if !INBOUND_MODES.contains(&inbound.as_str()) {
            return Err(coded(
                400,
                "invalid_input",
                format!("inbound must be one of {}", INBOUND_MODES.join(", ")),
            ));
        }
        if !req.isolated && !(req.isolate_scrub_extra.is_empty() && req.isolate_preserve.is_empty()) {
            return Err(coded(
                400,
                "invalid_input",
                "isolate_scrub_extra and isolate_preserve need isolated: true",
            ));
        }
        // P1-3: an isolated create that names no lists gets the daemon's (`SBX_ISOLATE_SCRUB_EXTRA` /
        // `SBX_ISOLATE_PRESERVE`, validated at config load, empty by default), so a client that predates the lists
        // is still scrubbed of what the operator configured. A request that sends either list replaces both.
        if req.isolated && req.isolate_scrub_extra.is_empty() && req.isolate_preserve.is_empty() {
            req.isolate_scrub_extra = self.cfg.isolate_scrub_extra.clone();
            req.isolate_preserve = self.cfg.isolate_preserve.clone();
        }
        storage::validate_isolate_lists(&req.isolate_scrub_extra, &req.isolate_preserve)
            .map_err(|m| coded(400, "invalid_input", m))?;
        if !storage::valid_image(&req.image) {
            return Err(Fail::BadRequest(
                "image must match [a-z0-9][a-z0-9._-]{0,63}".into(),
            ));
        }
        // OSS Phase 2: `thread` is optional (empty); a given one is validated as before.
        if !req.thread.is_empty() && !storage::valid_label(&req.thread) {
            return Err(Fail::BadRequest(
                "thread must be 1..=128 of [A-Za-z0-9._:-]".into(),
            ));
        }
        if let Some(p) = &req.project {
            if !storage::valid_label(p) {
                return Err(Fail::BadRequest(
                    "project must be 1..=128 of [A-Za-z0-9._:-]".into(),
                ));
            }
        }
        if let Some(n) = &req.name {
            Self::check_name(n)?;
            if self.db().id_by_name(n).map_err(internal)?.is_some() {
                return Err(name_taken(n));
            }
        }
        storage::valid_labels(&req.labels).map_err(|m| coded(400, ERR_INVALID_INPUT, m))?;
        // An immutable EROFS base first, then a warm base (restored onto a fresh upper of its own size); with
        // `warm_only` (`create --from`) only a warm base.
        let mut warm_base: Option<String> = None;
        let mut warm_pin: Option<NamePin> = None;
        if req.warm_only || storage::base_path(&self.cfg, &req.image).is_none() {
            let found = self.store.get(&req.image).map_err(snap_fail)?;
            self.metrics.warm_base_lookup(match found {
                Some(_) => Lookup::Hit,
                None => Lookup::Miss,
            });
            let wb = found.ok_or_else(|| {
                let what = if req.warm_only { "warm base" } else { "image" };
                coded(400, "unknown_image", format!("unknown {what} {}", req.image))
            })?;
            if storage::base_path(&self.cfg, &wb.base_image).is_none() {
                return Err(Fail::Conflict(format!(
                    "warm base {} needs base image {}, which is not installed",
                    wb.name, wb.base_image
                )));
            }
            if req.isolated {
                // Told now; the boot decides: it knows the hash of the base it runs on, this file may be another by now.
                let refused =
                    |e: String| Fail::Conflict(format!("warm base {} cannot be isolated: {e}", wb.name));
                let (store, name) = (self.store.clone(), wb.name.clone());
                let m = tokio::task::spawn_blocking(move || store.read_manifest(&name))
                    .await
                    .map_err(|e| Fail::Internal(e.to_string()))?
                    .map_err(snap_fail)?;
                crate::base_build::carried_is_current(&self.cfg, &m.scrub_targets).map_err(refused)?;
                let file = self.base_file_of(&wb.base_sha256, &wb.base_image).await?;
                crate::base_build::scrub_targets_of(&self.cfg, &wb.base_sha256, file.as_deref())
                    .map_err(refused)?;
            }
            let gib = wb.logical_bytes / GIB;
            if gib * GIB != wb.logical_bytes || gib > u64::from(u32::MAX) {
                return Err(Fail::Internal(format!(
                    "warm base {} has an upper of {} bytes, not whole GiB",
                    wb.name, wb.logical_bytes
                )));
            }
            match req.disk_gib {
                Some(d) if u64::from(d) != gib => {
                    return Err(Fail::BadRequest(format!(
                        "warm base {} has a {gib} GiB upper; disk_gib must be {gib} or left out",
                        wb.name
                    )))
                }
                _ => req.disk_gib = Some(gib as u32),
            }
            warm_pin = Some(self.store.pin_name(&wb.name));
            warm_base = Some(wb.base_image);
        } else {
            self.metrics.warm_base_lookup(Lookup::Miss);
        }
        // P2-11: what the create left out takes this daemon's defaults (`SBX_DEFAULT_*`, what `--autosize` sized).
        let res = admission::resources_for(&self.cfg, req.vcpu, req.mem_mib, req.disk_gib)
            .map_err(Fail::BadRequest)?;
        self.refuse_below_floor()?;
        // OSS Phase 2: a persistent sandbox must fit the persistent ceiling (its whole cap: a live upper may grow to
        // it), and its base is pinned in `.store` first. `base_lock` is held until its row, with the pinned SHA-256,
        // is in: the store's GC never sees the pin without its row, and every quota-increasing change (a persistent
        // create, a `PATCH` to persistent) is decided one at a time.
        let mut _base_guard = None;
        let mut persistent: Option<(String, u64, HashMap<String, u64>)> = None;
        if req.persistent {
            _base_guard = Some(self.base_lock.clone().lock_owned().await);
            let total = self.disk_now().await.map_err(Fail::Capacity)?.total_bytes;
            let allocated = self.upper_allocations()?;
            let want = u64::from(res.disk_gib) * GIB;
            self.check_persistent_quota(&self.db(), total, &allocated, want, None)?;
            let base = warm_base.clone().unwrap_or_else(|| req.image.clone());
            let (sha, _) = self.pin_base_held(&base).await?;
            persistent = Some((sha, total, allocated));
        }
        let mut skipped: HashSet<String> = HashSet::new();
        let row = self.admit_evicting(
            admission::AdmitMode::Create,
            &mut skipped,
            |_| res,
            |db, res| {
                let pinned = match &persistent {
                    Some((sha, total, allocated)) => {
                        // Again under the DB lock, atomically with the insert.
                        self.check_persistent_quota(
                            db,
                            *total,
                            allocated,
                            u64::from(res.disk_gib) * GIB,
                            None,
                        )?;
                        Some(sha.clone())
                    }
                    None => None,
                };
                self.insert_starting(db, &req, res, &inbound, &warm_base, pinned)
            },
        )?;
        if let Some(pin) = warm_pin {
            self.restore_pins
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(row.id.clone(), pin);
        }
        if req.isolated && !req.isolate_scrub_extra.is_empty() {
            self.isolate_lists
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(
                    row.id.clone(),
                    IsolateLists {
                        extra: std::mem::take(&mut req.isolate_scrub_extra),
                        preserve: std::mem::take(&mut req.isolate_preserve),
                    },
                );
        }
        let me = self.clone();
        let id = row.id.clone();
        tokio::spawn(async move { me.boot(id, false).await });
        Ok(row)
    }

    /// Lease an IP and a CID and insert the `starting` row, under the DB lock admission was decided in.
    fn insert_starting(
        &self,
        db: &Db,
        req: &CreateReq,
        res: admission::Resources,
        inbound: &str,
        warm_base: &Option<String>,
        pinned_sha256: Option<String>,
    ) -> Result<Row, Fail> {
        let ip = db
            .free_ip(&self.cfg)
            .map_err(internal)?
            .ok_or_else(|| Fail::Capacity("sandbox IPv4 pool exhausted".into()))?;
        let cid = db
            .free_cid(&self.cfg)
            .map_err(internal)?
            .ok_or_else(|| Fail::Capacity("vsock CID pool exhausted".into()))?;
        let mut last = String::new();
        for _ in 0..8 {
            let id = storage::new_id();
            let row = Row {
                tap: Some(net::tap_name(&id)),
                id,
                thread: req.thread.clone(),
                project: req.project.clone(),
                image: req.image.clone(),
                state: "starting".into(),
                vcpu: res.vcpu,
                mem_mib: res.mem_mib,
                disk_gib: res.disk_gib,
                ip: Some(ip),
                cid: Some(cid),
                pid: None,
                created_at: now(),
                started_at: None,
                error: None,
                base: warm_base.clone(),
                // OSS Phase 2: a persistent sandbox boots on exactly the base it was pinned to.
                base_sha256: pinned_sha256.clone(),
                ttl_s: req.ttl_s.map(|t| t as i64),
                inbound: inbound.to_string(),
                isolated: req.isolated,
                expired_at: None,
                upper_alloc_bytes: None,
                persistent: req.persistent,
                needs_fsck: false,
                name: req.name.clone(),
                labels: req.labels.clone(),
                // A warm base's come with its disk, at the first boot.
                scrub_targets: String::new(),
            };
            match db.insert(&row) {
                Ok(()) => return Ok(row),
                Err(e) if e.starts_with(crate::db::NAME_CONFLICT) => {
                    return Err(name_taken(req.name.as_deref().unwrap_or_default()))
                }
                Err(e) => last = e, // TAP-name clash with a live sandbox: draw a new id
            }
        }
        Err(Fail::Internal(last))
    }

    /// The least recently used `stopped` sandboxes (not in `skipped`) to evict for a tier-2 refusal.
    ///
    /// Feasibility and the batch cap are separate (Phase 5e P2-2): every `stopped` row is credited, and when all of them
    /// together (`evictable_bytes`) could not cover `refusal.short_bytes` the plan is empty (nothing is evicted in vain,
    /// e.g. tier 2 is held by live sandboxes). Otherwise it is the oldest ones until the shortfall is covered, at most
    /// `budget` of them: a plan that stops at `budget` first is [`EvictionPlan::capped`] (bounded progress past an LRU
    /// head of tiny uppers). Empty for any gate but `ActiveBudget`, the only evictable one.
    ///
    /// What an eviction frees at once, exactly: tier 2 counts a dormant upper at what it allocates, so a victim is
    /// credited `allocated[victim]` (0 when it was not measured: never evicted on a guess). A victim that frees nothing
    /// (an empty upper) is passed over.
    fn eviction_plan(
        &self,
        refusal: &admission::Refusal,
        allocated: &HashMap<String, u64>,
        skipped: &HashSet<String>,
        budget: usize,
    ) -> Result<EvictionPlan, Fail> {
        let mut plan = EvictionPlan {
            short_bytes: refusal.short_bytes,
            ..EvictionPlan::default()
        };
        if refusal.gate != admission::Gate::ActiveBudget {
            return Ok(plan);
        }
        let candidates = self.db().oldest_stopped(u32::MAX).map_err(internal)?;
        let short = refusal.short_bytes;
        for (id, _gib) in candidates {
            if skipped.contains(&id) {
                continue;
            }
            let credit = allocated.get(&id).copied().unwrap_or(0);
            if credit == 0 {
                continue;
            }
            plan.evictable_bytes = plan.evictable_bytes.saturating_add(credit);
            if plan.victims.len() < budget && plan.planned_bytes < short {
                plan.planned_bytes = plan.planned_bytes.saturating_add(credit);
                plan.victims.push(id);
            }
            if plan.evictable_bytes >= short && (plan.planned_bytes >= short || plan.victims.len() >= budget)
            {
                break;
            }
        }
        if plan.evictable_bytes < short {
            plan.victims.clear();
            plan.planned_bytes = 0;
        }
        Ok(plan)
    }

    /// Phase 5d: evict one `stopped` sandbox for tier 2, synchronously and in O(1) on disk. Never waits for its lock:
    /// `Ok(false)` when another transition (resume, stop, a warm save's capture, destroy) holds it, or the row is no
    /// longer `stopped`. Under the lock: endpoints revoked, any stale TAP and run dir removed, `@vms/<id>` renamed into
    /// `@vms/.trash` (a failed rename leaves the row untouched), then the row becomes `destroyed` + expired in one
    /// statement (a later `resume` is `409 snapshot_expired`). The upper is unlinked by the serialized background worker
    /// (Phase 5g, [`crate::trash`]); whatever a crash leaves in `.trash` goes at the next startup reconcile. `why` is
    /// logged (the reactive admission or the proactive watchdog pass, and its shortfall).
    pub(crate) fn evict_stopped(&self, id: &str, why: &str) -> Result<bool, Fail> {
        let t0 = Instant::now();
        #[cfg(test)]
        self.evict_attempts.fetch_add(1, Ordering::SeqCst);
        let lock = self.lock_for(id);
        let Ok(_g) = lock.try_lock() else {
            return Ok(false);
        };
        // Bind first (#255 m4): the DB guard must be gone before `locks` is taken below.
        let row = self.db().get(id).map_err(internal)?;
        let row = match row {
            // OSS Phase 2: a persistent sandbox is never evicted (never a candidate; belt and braces).
            Some(row) if row.state == "stopped" && !row.persistent => row,
            Some(row) if row.state != "destroyed" => return Ok(false),
            _ => {
                self.forget_lock(id);
                return Ok(false);
            }
        };
        self.endpoints.revoke(id);
        // A stopped sandbox has no VMM, TAP or run dir; these are only belt and braces (all cheap).
        let proc = self.procs.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
        if proc.is_some_and(|p| !*p.exited.borrow()) {
            self.backend.kill(id);
        }
        if let Some(tap) = &row.tap {
            net::teardown_tap(self.runner.as_ref(), tap, row.ip, &self.cfg.bridge);
        }
        match std::fs::remove_dir_all(storage::run_dir(&self.cfg, id)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("home-sandboxd: {id}: cleanup: {e}"),
        }
        // Phase 5g: the trash sweep leaves `.trash/<id>` alone until the row update below has settled its fate.
        let staging = self.trash.staging(id);
        let staged = storage::stage_vm_dir_for_removal(&self.cfg, id).map_err(internal)?;
        let flipped = self.db().expire_and_destroy(id, None);
        if !matches!(flipped, Ok(true)) {
            // #255 m1: the row is still `stopped`: put its upper back (best effort) so it stays resumable.
            if let Some(path) = &staged {
                if let Err(e) = std::fs::rename(path, storage::vm_dir(&self.cfg, id)) {
                    eprintln!(
                        "home-sandboxd: {id}: eviction failed and its upper could not be put back from {} ({e}): \
                         the next startup reconcile removes it",
                        path.display()
                    );
                }
            }
            return Err(match flipped {
                Err(e) => Fail::Internal(e),
                Ok(_) => Fail::Internal(format!("sandbox {id} changed while it was evicted")),
            });
        }
        drop(staging);
        self.metrics.destroyed(Trigger::Eviction);
        self.forget_fsck_timeout(id);
        self.forget_lock(id);
        eprintln!(
            "home-sandboxd: {id}: evicted ({why}) in {} ms",
            t0.elapsed().as_millis()
        );
        if let Some(path) = staged {
            // Phase 5g: queued (O(1)) for the one serialized unlink worker; only `.trash/<id>` itself, never `.trash`.
            self.trash.enqueue(id.to_string(), path);
        }
        Ok(true)
    }

    /// Phase 5g: one proactive tier-2 pass (the watchdog's, after its TTL stops and reaps). When tier 2, counted exactly
    /// as admission counts it (live caps + dormant allocations + bases + the OCI reserve), is above
    /// `SBX_TIER2_EVICT_HIGH_PCT` of its budget, the least recently used `stopped` sandboxes are evicted (as a `create`
    /// would: [`Self::evict_stopped`], never waiting for a lock; a busy, empty or unmeasured one is passed over) until
    /// it is back at `SBX_TIER2_EVICT_LOW_PCT`, at most [`PROACTIVE_EVICT_MAX_PER_TICK`] of them. Unlike an admission,
    /// partial progress is still worth it: there is no request to refuse. Live and `failed` rows are never touched.
    ///
    /// Review 1 fixes: the pass is skipped (logged once per episode) when even evicting every candidate could not bring
    /// tier 2 back to its high watermark (P2-1: held by live caps, failed or unmeasured uppers; never evict in vain); it
    /// stops at the first failed eviction (one is almost always systemic) and once it has spent
    /// [`PROACTIVE_EVICT_DEADLINE`] (P2-2); nothing is evicted while the operator pause sentinel exists (M9). Blocking
    /// (SQLite, Btrfs renames): the watchdog runs it on the blocking pool. Returns how many were evicted.
    /// `total_bytes`: the pool's size (`statvfs`).
    pub(crate) fn proactive_tier2_evict(&self, total_bytes: u64) -> usize {
        if !self.cfg.tier2_evict_enabled() || self.shutting_down() || self.paused() {
            return 0;
        }
        let budget = admission::active_budget_bytes(&self.cfg, total_bytes);
        let high_bytes = (budget as f64 * (self.cfg.tier2_evict_high_pct / 100.0)) as u64;
        let low_bytes = (budget as f64 * (self.cfg.tier2_evict_low_pct / 100.0)) as u64;
        let allocated = match self.upper_allocations() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("home-sandboxd: proactive tier-2 eviction: {e:?}");
                return 0;
            }
        };
        let bases = storage::bases_bytes(&self.cfg);
        let (acct, candidates) = {
            let db = self.db();
            match (
                self.disk_accounting_now(&db, &allocated),
                db.oldest_stopped(u32::MAX),
            ) {
                (Ok(a), Ok(c)) => (a, c),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("home-sandboxd: proactive tier-2 eviction: {e}");
                    return 0;
                }
            }
        };
        let used = acct
            .uppers_bytes()
            .saturating_add(bases)
            .saturating_add(self.cfg.oci_cache_reserve_gib.saturating_mul(GIB));
        if used <= high_bytes {
            self.proactive_infeasible_logged.store(false, Ordering::SeqCst);
            return 0;
        }
        // P2-1: what every candidate together frees at once (busy ones included: a later tick may get them).
        let evictable_total = candidates.iter().fold(0u64, |acc, (id, _)| {
            acc.saturating_add(allocated.get(id).copied().unwrap_or(0))
        });
        if used.saturating_sub(evictable_total) > high_bytes {
            if !self.proactive_infeasible_logged.swap(true, Ordering::SeqCst) {
                eprintln!(
                    "home-sandboxd: proactive tier-2 eviction skipped: {:.1} of {:.1} GiB > {}%, and still {:.1} GiB with \
                     every stopped sandbox evicted ({:.1} GiB): tier 2 is held by live caps, bases, the OCI reserve and \
                     failed or unmeasured uppers",
                    used as f64 / GIB as f64,
                    budget as f64 / GIB as f64,
                    self.cfg.tier2_evict_high_pct,
                    used.saturating_sub(evictable_total) as f64 / GIB as f64,
                    evictable_total as f64 / GIB as f64
                );
            }
            return 0;
        }
        self.proactive_infeasible_logged.store(false, Ordering::SeqCst);
        let short_bytes = used.saturating_sub(low_bytes);
        let why = format!(
            "LRU, proactive Tier-2 watermark: {:.1} of {:.1} GiB > {}%, {} MiB above {}%",
            used as f64 / GIB as f64,
            budget as f64 / GIB as f64,
            self.cfg.tier2_evict_high_pct,
            short_bytes.div_ceil(1 << 20),
            self.cfg.tier2_evict_low_pct
        );
        let t0 = Instant::now();
        let (mut freed, mut evicted) = (0u64, 0usize);
        for (id, _gib) in candidates {
            if freed >= short_bytes
                || evicted >= PROACTIVE_EVICT_MAX_PER_TICK
                || t0.elapsed() >= PROACTIVE_EVICT_DEADLINE
                || self.shutting_down()
            {
                break;
            }
            // Exactly what it frees at once; never evicted on a guess (unmeasured) or for nothing (empty).
            let credit = allocated.get(&id).copied().unwrap_or(0);
            if credit == 0 {
                continue;
            }
            // M9: paused mid-pass (one `lstat`, only before a real attempt).
            if self.paused() {
                break;
            }
            match self.evict_stopped(&id, &why) {
                Ok(true) => {
                    freed = freed.saturating_add(credit);
                    evicted += 1;
                }
                Ok(false) => {}
                // P2-2: almost always systemic (a read-only state DB, a broken `@vms/.trash`): stop here, the next
                // tick tries again, instead of renaming every stopped upper in and back out.
                Err(e) => {
                    eprintln!(
                        "home-sandboxd: {id}: proactive eviction failed: {e:?}: pass stopped after {evicted} evictions"
                    );
                    break;
                }
            }
        }
        if evicted > 0 {
            self.proactive_evictions_total
                .fetch_add(evicted as u64, Ordering::SeqCst);
            eprintln!(
                "home-sandboxd: proactive tier-2 eviction: {evicted} stopped sandboxes evicted, {} MiB freed of the {} MiB \
                 above {}% ({:.1} GiB tier 2, {}% high), in {} ms",
                freed.div_ceil(1 << 20),
                short_bytes.div_ceil(1 << 20),
                self.cfg.tier2_evict_low_pct,
                used as f64 / GIB as f64,
                self.cfg.tier2_evict_high_pct,
                t0.elapsed().as_millis()
            );
        }
        evicted
    }

    /// Tests: hold sandbox `id`'s transition lock (as a resume or a warm save's capture would).
    #[cfg(test)]
    pub(crate) async fn hold_lock(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.lock_for(id).lock_owned().await
    }

    /// Tests: which VMM of sandbox `id` is the current one.
    #[cfg(test)]
    pub(crate) fn proc_gen(&self, id: &str) -> Option<u64> {
        self.procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map(|p| p.gen)
    }

    /// Tests: run sandbox `id`'s boot in the foreground (a `starting` row that already holds its leases), as
    /// `create` / `resume` spawn it.
    #[cfg(test)]
    pub(crate) async fn boot_now(self: &Arc<Self>, id: &str, resume: bool) {
        self.clone().boot(id.to_string(), resume).await
    }

    async fn boot(self: Arc<Self>, id: String, resume: bool) {
        // P2-4: the warm base pin from `create` is ours from the first moment, so it is released on every return
        // path (a DELETE or stop that won the sandbox lock first included).
        let _restore_pin = self
            .restore_pins
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
        // Likewise an isolated create's scrub lists: taken here, so none outlives its boot.
        let isolate = self
            .isolate_lists
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id)
            .unwrap_or_default();
        let _g = self.lock_sandbox(&id).await;
        let row = match self.db().get(&id) {
            Ok(Some(r)) if r.state == "starting" => r,
            _ => return,
        };
        let t0 = Instant::now();
        let r = self.boot_inner(&row, resume, &isolate).await;
        let mode = if resume { Mode::Resume } else { Mode::Create };
        match &r {
            Ok(()) => self.metrics.booted(mode, t0.elapsed()),
            Err(_) => self.metrics.boot_failed(),
        }
        if resume {
            self.metrics.resumed(match &r {
                Ok(()) => ResumeResult::Ok,
                Err(_) => ResumeResult::Error,
            });
        }
        if let Err(e) = r {
            eprintln!("home-sandboxd: {id}: boot failed: {e}");
            // M5: keep the row as `failed` with its error (GET shows it); no leases. A fresh sandbox's files go; a
            // resumed one keeps its upper, owned by root again (`teardown` reclaims it).
            // Review 1 M2: reaped first, so a resumed upper kept as `failed` is measured once its VMM is gone.
            // OSS Phase 2: a resumed persistent sandbox is never `failed` (terminal, reaped): it goes back to
            // `stopped` with its upper and is checked before its next boot.
            if row.persistent && resume {
                self.teardown_and_reap_ex(&row, "stopped", false, Some(true), Some(&e))
                    .await;
            } else {
                self.teardown_and_reap(&row, "failed", !resume, Some(&e)).await;
            }
        }
    }

    async fn boot_inner(
        self: &Arc<Self>,
        row: &Row,
        resume: bool,
        isolate: &IsolateLists,
    ) -> Result<(), String> {
        let id = row.id.clone();
        let t_boot = Instant::now();
        let (ip, cid, tap) = match (row.ip, row.cid, row.tap.clone()) {
            (Some(i), Some(c), Some(t)) => (i, c, t),
            _ => return Err("row has no leases".into()),
        };
        let rootfs = self.rootfs_for(row).ok_or("base image disappeared")?;
        if !self.cfg.kernel_path.is_file() {
            return Err(format!("kernel {} is missing", self.cfg.kernel_path.display()));
        }
        // P1-1: the base this VM boots on, by content, recorded before its VMM opens it. A save later checks the
        // installed base against exactly this.
        let (base_key, base_sum) = self.base_identity(&rootfs).await.map_err(|e| format!("{e:?}"))?;
        if resume {
            // #431 PE-2: a resumed VM's upper was written on exactly the base it first booted on, so that base's
            // SHA-256 is write-once: checked again here (the base may have been replaced between `resume()`'s check
            // and this boot), never overwritten, and before the upper is handed over or a VMM opens anything. A
            // mismatch leaves the row `failed`, which `resume` answers `409 snapshot_expired` (PE-1).
            let booted = row
                .base_sha256
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!(
                        "sandbox {id} booted before its base's SHA-256 was recorded: it cannot be resumed"
                    )
                })?;
            if base_sum != booted {
                return Err(format!(
                    "base image {} was replaced during resume (sha256 {booted}, now {base_sum})",
                    row.base_image()
                ));
            }
        } else if let Some(pinned) = row.base_sha256.as_deref().filter(|s| !s.is_empty()) {
            // OSS Phase 2: a persistent create recorded its pinned base with its row.
            if base_sum != pinned {
                return Err(format!(
                    "base image {} changed since it was pinned (sha256 {pinned}, now {base_sum})",
                    row.base_image()
                ));
            }
        } else {
            self.db().set_base_sha256(&id, &base_sum)?;
        }
        // Before anything of the warm base is restored: an isolated sandbox must know everything it has to scrub.
        let targets = if row.isolated && row.base.is_some() && !resume {
            crate::base_build::scrub_targets_of(&self.cfg, &base_sum, Some(&rootfs))
                .map_err(|e| format!("isolated: {e}"))?
        } else {
            ScrubTargets::default()
        };
        // What the warm base's disk carries from bases it was on before.
        let mut carried = ScrubTargets::default();
        let (uid, gid) = self.user.ids(cid);
        let (cfg, runner, gib) = (self.cfg.clone(), self.runner.clone(), row.disk_gib);
        let id2 = id.clone();
        let upper = if resume {
            // Phase 4 `resume`: the kept upper (root's `0600` in a root `0700` dir since the stop) goes to this VM's
            // fresh uid, upper first, then its dir (M3).
            let cfg2 = cfg.clone();
            tokio::task::spawn_blocking(move || storage::hand_over_upper(&cfg2, &id2, uid, gid))
                .await
                .map_err(|e| e.to_string())??
        } else if row.base.is_some() {
            // Warm base (P2-1): pin it and read its manifest once; the EROFS base must be the very image it was
            // saved on and the upper the size admission counted, then exactly that manifest is rebuilt from verified
            // chunks into a fresh root-owned dir and handed to this VM's uid.
            let (store, name, base, sum) = (
                self.store.clone(),
                row.image.clone(),
                row.base_image().to_string(),
                base_sum.clone(),
            );
            let want_bytes = u64::from(gib) * GIB;
            let isolated = row.isolated;
            let t0 = Instant::now();
            let (st, old) = tokio::task::spawn_blocking(move || {
                let pm = store.pin_manifest(&name).map_err(|e| e.to_string())?;
                let m = &pm.manifest;
                if m.base_image != base || m.base_sha256 != sum {
                    return Err(format!(
                        "base image {base} changed since warm base {name} was saved (sha256 {sum}, saved on {} {})",
                        m.base_image, m.base_sha256
                    ));
                }
                if m.logical_bytes != want_bytes {
                    return Err(format!(
                        "warm base {name} changed since this sandbox was admitted: its upper is {} bytes, {want_bytes} \
                         were admitted",
                        m.logical_bytes
                    ));
                }
                if !crate::base_build::valid_carried(&m.scrub_targets) {
                    return Err(format!(
                        "warm base {name}: what its disk carries from earlier bases is not valid"
                    ));
                }
                if isolated {
                    crate::base_build::carried_is_current(&cfg, &m.scrub_targets)
                        .map_err(|e| format!("isolated: warm base {name}: {e}"))?;
                }
                let dir = storage::create_vm_dir(&cfg, &id2)?;
                let st = store
                    .restore_manifest(&pm, &dir.join("upper.ext4"))
                    .map_err(|e| e.to_string())?;
                storage::hand_over_upper(&cfg, &id2, uid, gid)?;
                Ok::<_, String>((st, m.scrub_targets.clone()))
            })
            .await
            .map_err(|e| e.to_string())??;
            // On the row before the disk is anyone's: a save or a rebase of this sandbox passes it on.
            let text = crate::base_build::carried_to_row(&old)?;
            if !old.is_empty() && !self.db().set_scrub_targets(&id, &text)? {
                return Err("state changed during boot".into());
            }
            carried = old;
            eprintln!(
                "home-sandboxd: {id}: restored warm base {} ({} chunks, {} data bytes) in {} ms",
                row.image,
                st.chunks,
                st.data_bytes,
                t0.elapsed().as_millis()
            );
            storage::vm_dir(&self.cfg, &id).join("upper.ext4")
        } else {
            tokio::task::spawn_blocking(move || {
                storage::create_upper(&cfg, runner.as_ref(), &id2, gib, uid, gid)
            })
            .await
            .map_err(|e| e.to_string())??
        };
        let upper_ms = t_boot.elapsed().as_millis();
        let rdir = storage::create_run_dir(&self.cfg, &id, uid, gid)?;
        net::setup_tap(
            self.runner.as_ref(),
            &tap,
            &self.cfg.bridge,
            self.cfg.mtu,
            uid,
            ip,
        )?;
        let spec = VmSpec {
            id: id.clone(),
            vcpu: row.vcpu,
            mem_mib: row.mem_mib,
            kernel: self.cfg.kernel_path.clone(),
            boot_args: boot_args(ip, &self.cfg),
            rootfs,
            upper,
            mac: net::guest_mac(ip),
            tap,
            cid,
            run_dir: rdir,
            uid,
            gid,
            kvm_gid: self.user.kvm_gid,
            free_page_reporting: self.cfg.balloon_free_page_reporting,
        };
        let t_launch = Instant::now();
        let launched = self.backend.launch(&spec).await?;
        let launch_ms = t_launch.elapsed().as_millis();
        let mut exited = launched.exited.clone();
        let gen = PROC_GEN.fetch_add(1, Ordering::SeqCst);
        self.procs.lock().unwrap_or_else(|p| p.into_inner()).insert(
            id.clone(),
            Proc {
                exited: launched.exited,
                gen,
                exit_signal: launched.exit_signal,
                removed: watch::Sender::new(()),
            },
        );
        self.db().set_pid(&id, launched.pid)?;
        let me = self.clone();
        let id3 = id.clone();
        let mut mon = exited.clone();
        tokio::spawn(async move {
            if mon.wait_for(|v| *v).await.is_ok() {
                me.on_exit(&id3, gen).await;
                #[cfg(test)]
                me.exit_probe.finished.fetch_add(1, Ordering::SeqCst);
            }
        });
        // P1-1: the file the VMM opened is still the one that was hashed (a reinstall renames a new inode over the
        // path); otherwise the recorded SHA-256 would describe another image.
        match std::fs::metadata(&spec.rootfs) {
            Ok(m) if sum_key(&m) == base_key => {}
            _ => {
                return Err(format!(
                    "base image {} was replaced while this VM booted",
                    spec.rootfs.display()
                ))
            }
        }
        let timeout = Duration::from_secs(self.cfg.boot_timeout_s);
        let uds = spec.vsock_uds();
        tokio::select! {
            r = vsock::wait_ready(&uds, timeout) => r?,
            _ = exited.wait_for(|v| *v) => return Err("VM exited during boot".into()),
        }
        // Phase 4: an isolated sandbox from a warm base runs only once the base's credential files and environment
        // are gone, and their blocks discarded from the upper (#77 #3): the script ends with `fstrim /mnt/rw`, and
        // nothing else of the base is cleaned (#80 Minor #1: no Phase 3 hygiene).
        if row.isolated && row.base.is_some() && !resume {
            let root = self.cfg.isolate_root.to_string_lossy().into_owned();
            let argv = isolate_argv(&root, &isolate.extra, &isolate.preserve, &targets, &carried);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            // The removal is quick; the bound is for `fstrim` of a large (up to 256 GiB), freshly written upper, so it is
            // the warm save's own FITRIM bound (SBX_SNAP_PREPARE_TIMEOUT_S, 300 s by default), never under 60 s.
            let to = Duration::from_secs(self.cfg.snap_prepare_timeout_s.max(60));
            let (code, err) = vsock::exec_simple(&uds, &argv, to).await.map_err(|e| {
                format!("isolated: removing the warm base's credential files and trimming: {e}")
            })?;
            if code != 0 {
                return Err(format!(
                    "isolated: removing the warm base's credential files and trimming exited {code}: {}",
                    err.trim()
                ));
            }
            eprintln!(
                "home-sandboxd: {id}: isolated: credential files and environment removed, upper trimmed (trim only)"
            );
        }
        eprintln!(
            "home-sandboxd: {id}: {} {} ms after admission (upper {upper_ms} ms, VMM configured {launch_ms} ms, \
             guest agent {} ms later)",
            if resume { "resumed" } else { "running" },
            t_boot.elapsed().as_millis(),
            t_launch.elapsed().as_millis() - launch_ms
        );
        if self.db().set_running(&id)? {
            Ok(())
        } else {
            Err("state changed during boot".into())
        }
    }

    /// Kill the VMM, delete the TAP (and its L2 chain and pinned neighbour), drop leases; optionally
    /// delete the disks. `error` (why it ended) is written in the same statement as the final state, so no reader and
    /// no crash ever sees one without the other; `None` keeps the error the row has.
    fn teardown(&self, row: &Row, final_state: &str, remove_files: bool, error: Option<&str>) -> bool {
        self.teardown_ex(row, final_state, remove_files, None, error)
    }

    /// [`Self::teardown`]; with `needs_fsck` the row's flag is set in the same statement as its final
    /// state, and a persistent sandbox's upper is never removed because its reclaim failed (only `remove_files`, a
    /// forced destroy, removes it).
    ///
    /// `false` when the final state could not be written (logged): the VMM, TAP and files are dealt with, but the row
    /// is as it was, leases included.
    fn teardown_ex(
        &self,
        row: &Row,
        final_state: &str,
        remove_files: bool,
        needs_fsck: Option<bool>,
        error: Option<&str>,
    ) -> bool {
        // Phase 5g: what the kept upper allocates once dormant (`None`: no kept upper, or not measured).
        let mut alloc: Option<u64> = None;
        // Phase 4: no endpoint outlives a running VM, whatever ends it.
        self.endpoints.revoke(&row.id);
        let proc = self
            .procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&row.id);
        // M2: a VMM that already exited is never signalled (its pid may have been reused).
        let exited = proc.as_ref().is_some_and(|p| *p.exited.borrow());
        if !exited {
            self.backend.kill(&row.id);
        }
        if let Some(tap) = &row.tap {
            net::teardown_tap(self.runner.as_ref(), tap, row.ip, &self.cfg.bridge);
        }
        if remove_files {
            if let Err(e) = storage::remove_vm_files(&self.cfg, &row.id) {
                eprintln!("home-sandboxd: {}: cleanup: {e}", row.id);
            }
        } else {
            match std::fs::remove_dir_all(storage::run_dir(&self.cfg, &row.id)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("home-sandboxd: {}: cleanup: {e}", row.id),
            }
            // #36 m6 / m1: the kept upper is root's again before the CID (and with it the uid) can be reused, whatever
            // happened to the run dir. If that fails, the upper goes: a stopped sandbox without its disk is safe.
            match storage::reclaim_upper(&self.cfg, &row.id) {
                // Phase 5g: its VMM is gone and it is root's 0600 again: dormant, it can no longer change, so what it
                // allocates now is what tier 2 counts it at until it is resumed or destroyed.
                Ok(()) => alloc = dormant_upper_allocated(&self.cfg, &row.id),
                Err(e) if row.persistent => eprintln!(
                    "home-sandboxd: {}: reclaiming the persistent upper failed ({e}): kept as it is",
                    row.id
                ),
                Err(e) => {
                    eprintln!(
                        "home-sandboxd: {}: reclaiming the upper failed ({e}): removing it",
                        row.id
                    );
                    if let Err(e) = std::fs::remove_dir_all(storage::vm_dir(&self.cfg, &row.id)) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            eprintln!("home-sandboxd: {}: cleanup: {e}", row.id);
                        }
                    }
                }
            }
        }
        let released = match needs_fsck {
            Some(f) => self.db().release_dormant(&row.id, final_state, alloc, f, error),
            None => self.db().release_with_alloc(&row.id, final_state, alloc, error),
        };
        if let Err(e) = &released {
            // The row does not say why it ended, so the journal must.
            eprintln!(
                "home-sandboxd: {}: could not be recorded as {final_state} (error {error:?}): {e}",
                row.id
            );
        }
        released.is_ok()
    }

    /// Try `id`'s sandbox lock for the exit monitor of its VMM `gen`, never waiting and never creating a lock entry.
    /// Both maps stay locked for the try: a teardown takes its `Proc` out of `procs` before it lets go of the sandbox
    /// lock, so while the `Proc` is still there the lock is either its holder's (`Busy`) or free because nobody tore
    /// this VMM down (`Held`). A monitor therefore never holds the lock of a sandbox that a stop already settled. A
    /// current `Proc` without a lock entry is a bug, and its exit is lost until the next startup reconcile: logged.
    fn try_exit_lock(&self, id: &str, gen: u64) -> ExitLock {
        let procs = self.procs.lock().unwrap_or_else(|p| p.into_inner());
        if procs.get(id).map(|p| p.gen) != Some(gen) {
            return ExitLock::Gone;
        }
        let locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        // Every current VMM was booted under its sandbox's lock, whose entry goes only after its `Proc`, once the row
        // is `destroyed`.
        let Some(lock) = locks.get(id).cloned() else {
            eprintln!(
                "home-sandboxd: {id}: its VMM exited but the sandbox has no lock entry: left for the startup reconcile"
            );
            return ExitLock::Gone;
        };
        match lock.try_lock_owned() {
            Ok(guard) => ExitLock::Held(guard),
            Err(_) => ExitLock::Busy,
        }
    }

    /// The VMM `gen` of sandbox `id` exited. Only the sandbox's current VMM counts: the monitor of a VMM that a stop
    /// already tore down may run late, after a `resume` booted a new VMM under the same id, and must not touch it.
    ///
    /// Nor may it touch the sandbox lock then: a stop's caller may evict or reap the sandbox at once, and both pass
    /// over a busy one ([`Self::try_exit_lock`]). So it never queues on that lock; while another operation holds it,
    /// it waits for its own VMM to be torn down or tries again shortly.
    pub(crate) async fn on_exit(&self, id: &str, gen: u64) {
        let (mut removed, sigterm) = {
            let procs = self.procs.lock().unwrap_or_else(|p| p.into_inner());
            match procs.get(id) {
                Some(p) if p.gen == gen => (p.removed.subscribe(), p.died_of_sigterm()),
                _ => return, // already torn down
            }
        };
        #[cfg(test)]
        {
            self.exit_probe.current.fetch_add(1, Ordering::SeqCst);
            drop(self.exit_probe.gate.read().await);
        }
        // A SIGTERM: wait (before taking the sandbox lock) for the daemon's own, if the unit is stopping; no longer than
        // a stop or destroy takes to tear this VMM down.
        if sigterm {
            tokio::select! {
                _ = self.unit_is_stopping() => {}
                _ = removed.changed() => {}
            }
        }
        // #255 P2-A: a VMM that went down with the unit leaves its row live: the next startup reconcile destroys it,
        // as it does every starting/running/stopping sandbox. Asked before every try, so a monitor neither polls for
        // nor takes a lock it has no use for, and once more with the lock held.
        let left_for_reconcile = || {
            let left = self.shutting_down();
            if left {
                eprintln!(
                    "home-sandboxd: {id}: VMM exited while the unit stops: left for the startup reconcile"
                );
            }
            left
        };
        let mut backoff = EXIT_LOCK_BACKOFF_MIN;
        let _g = loop {
            if left_for_reconcile() {
                return;
            }
            match self.try_exit_lock(id, gen) {
                ExitLock::Held(guard) => break guard,
                ExitLock::Gone => return,
                ExitLock::Busy => {}
            }
            #[cfg(test)]
            self.exit_probe.busy.fetch_add(1, Ordering::SeqCst);
            tokio::select! {
                _ = removed.changed() => {}
                _ = tokio::time::sleep(backoff) => backoff = (backoff * 2).min(EXIT_LOCK_BACKOFF_MAX),
            }
        };
        #[cfg(test)]
        {
            self.exit_probe.acquired.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(
                self.exit_probe.hold_ms.load(Ordering::SeqCst),
            ))
            .await;
        }
        if left_for_reconcile() {
            return;
        }
        // Bind first: an `if let` scrutinee would keep the DB guard alive through teardown (deadlock).
        let row = self.db().get(id);
        if let Ok(Some(row)) = row {
            if matches!(row.state.as_str(), "starting" | "running" | "stopping") {
                if first_boot_unfinished(&row) {
                    // Step 4 round 2 M2: the startup reconcile's rule, live: never `stopped` (a resume would boot an
                    // upper its first boot never finished), `failed` with its files kept and flagged.
                    self.teardown_ex(&row, "failed", false, Some(true), Some(FIRST_BOOT_EXITED));
                } else if row.persistent {
                    // OSS Phase 2: an unexpected exit (OOM kill, a crash, an outside SIGTERM) never makes a persistent
                    // sandbox `failed` (terminal, reaped): `stopped`, its upper kept, checked before its next boot.
                    let why = if sigterm {
                        SIGTERM_OUTSIDE_UNIT_STOP
                    } else {
                        "VM exited"
                    };
                    self.teardown_ex(&row, "stopped", false, Some(true), Some(why));
                } else if sigterm {
                    // #271 m-A: killed from outside a unit stop (its upper cut mid-write): `failed`, never resumed;
                    // the TTL reap or the next reconcile removes it.
                    self.teardown(&row, "failed", false, Some(SIGTERM_OUTSIDE_UNIT_STOP));
                } else {
                    // Its upper was cut mid-write too: checked before its next boot.
                    self.teardown_ex(&row, "stopped", false, Some(true), Some("VM exited"));
                }
            }
        }
    }

    /// `stop` (graceful: guest syncs its disks and powers off) or `kill` (now). Keeps the upper disk until
    /// destroy. `sel`: the caller's label selector ([`Self::within`]).
    pub async fn stop(&self, id: &str, graceful: bool, sel: Option<&Selector>) -> Result<Row, Fail> {
        self.get(id)?; // unknown ids never get a lock entry
                       // Phase 5f (#554 M1): no balloon pulse starts on it from here on, and one in flight stops (and deflates).
        let _no_pulse = self.balloon.freeze(id);
        self.balloon.cancel(id);
        let _g = self.lock_sandbox(id).await;
        let row = self.get(id)?;
        Self::within(sel, &row)?;
        if matches!(row.state.as_str(), "stopped" | "failed") {
            return Ok(row);
        }
        // #255 P2-A: no sandbox is stopped while the unit goes down (systemd is killing its VMM without a guest
        // shutdown); the startup reconcile destroys it.
        if self.shutting_down() {
            return Err(Fail::Capacity("home-sandboxd is shutting down".into()));
        }
        // OSS Phase 2: the guest acknowledged the shutdown and its VMM then exited on its own (no signal) in time.
        let mut clean = false;
        if graceful && row.state == "running" {
            self.db().set_state(id, "stopping").map_err(internal)?;
            let uds = storage::run_dir(&self.cfg, id).join("vsock.sock");
            if vsock::shutdown(&uds).await.is_ok() {
                let rx = self
                    .procs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(id)
                    .map(|p| p.exited.clone());
                if let Some(mut rx) = rx {
                    let _ = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|v| *v)).await;
                }
                clean = self.exited_cleanly(id);
            }
        }
        if self.shutting_down() {
            return Err(Fail::Capacity("home-sandboxd is shutting down".into()));
        }
        if self.died_of_sigterm(id) {
            if self.unit_is_stopping().await {
                return Err(Fail::Capacity("home-sandboxd is shutting down".into()));
            }
            // #271 m-A: as `on_exit`: never `stopped` on an upper cut mid-write. OSS Phase 2: a persistent one is,
            // with `needs_fsck`, never `failed` (unless its first boot never finished, M2).
            if first_boot_unfinished(&row) {
                self.teardown_and_reap_ex(&row, "failed", false, Some(true), Some(FIRST_BOOT_EXITED))
                    .await;
                return self.get(id);
            }
            let why = Some(SIGTERM_OUTSIDE_UNIT_STOP);
            if row.persistent {
                self.teardown_and_reap_ex(&row, "stopped", false, Some(true), why)
                    .await;
            } else {
                self.teardown_and_reap(&row, "failed", false, why).await;
            }
            return self.get(id);
        }
        // Step 4 round 2 M2: a persistent sandbox stopped before its first boot finished (a stop that won the sandbox
        // lock before the create's boot) has no upper worth resuming, perhaps none at all: `failed`, as the startup
        // reconcile would make it, never `stopped` (a resume would fail on it, back to `stopped`, forever).
        if first_boot_unfinished(&row) {
            self.teardown_and_reap_ex(&row, "failed", false, Some(true), Some(FIRST_BOOT_STOPPED))
                .await;
            return self.get(id);
        }
        // A sandbox killed (or not down within the graceful window) needs an `e2fsck` before its next boot, ephemeral or
        // persistent; a clean guest shutdown does not.
        self.teardown_and_reap_ex(&row, "stopped", false, Some(!clean), None)
            .await;
        self.get(id)
    }

    /// OSS Phase 2: sandbox `id`'s current VMM has exited, and not of a signal (the guest powered off).
    fn exited_cleanly(&self, id: &str) -> bool {
        self.procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .is_some_and(|p| *p.exited.borrow() && p.exit_signal.load(Ordering::SeqCst) == 0)
    }

    /// `teardown`, then wait (at most 10 s) for the VMM to really exit: its guest RAM is only back in
    /// `MemAvailable` then, and the next create's admission reads exactly that. `false` as for [`Self::teardown_ex`].
    async fn teardown_and_reap(
        &self,
        row: &Row,
        final_state: &str,
        remove_files: bool,
        error: Option<&str>,
    ) -> bool {
        self.teardown_and_reap_ex(row, final_state, remove_files, None, error)
            .await
    }

    /// [`Self::teardown_and_reap`] with [`Self::teardown_ex`]'s `needs_fsck`.
    async fn teardown_and_reap_ex(
        &self,
        row: &Row,
        final_state: &str,
        remove_files: bool,
        needs_fsck: Option<bool>,
        error: Option<&str>,
    ) -> bool {
        let exited = self
            .procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&row.id)
            .map(|p| p.exited.clone());
        let recorded = self.teardown_ex(row, final_state, remove_files, needs_fsck, error);
        if let Some(mut rx) = exited {
            if tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|v| *v))
                .await
                .is_err()
            {
                eprintln!("home-sandboxd: {}: VMM still running 10 s after SIGKILL", row.id);
            } else if !remove_files {
                // Phase 5g: the VMM is reaped now, so no write of its can still land: measure the kept upper again
                // (the caller still holds the sandbox lock; only a row teardown measured, still in `final_state`).
                if let Some(b) = dormant_upper_allocated(&self.cfg, &row.id) {
                    if let Err(e) = self.db().refresh_upper_alloc(&row.id, final_state, b) {
                        eprintln!("home-sandboxd: {}: {e}", row.id);
                    }
                }
            }
        }
        recorded
    }

    /// Idempotent: unknown or already destroyed is success. OSS Phase 2: a persistent sandbox is refused
    /// (`409 persistent_sandbox`, nothing stopped); see [`Self::destroy_with`].
    pub async fn destroy(&self, id: &str) -> Result<(), Fail> {
        self.destroy_inner(id, false, None).await
    }

    /// OSS Phase 2 `DELETE /v1/sandboxes/{id}?force=`: [`Self::destroy`]; with `force` a persistent sandbox is
    /// destroyed too (stopped, its files removed, its name freed; its base pin goes with its row). `sel`: the caller's
    /// label selector ([`Self::within`]).
    pub async fn destroy_with(&self, id: &str, force: bool, sel: Option<&Selector>) -> Result<(), Fail> {
        self.destroy_inner(id, force, sel).await
    }

    /// `destroy`: a persistent row only with `force`.
    async fn destroy_inner(&self, id: &str, force: bool, sel: Option<&Selector>) -> Result<(), Fail> {
        Self::check_id(id)?;
        let _no_pulse = self.balloon.freeze(id);
        self.balloon.cancel(id);
        let _g = self.lock_sandbox(id).await;
        self.destroy_held(id, false, force, sel).await
    }

    /// P2-4: the watchdog's reap of `id` (`destroy` with `expire`), but never waiting for its sandbox lock: `Ok(false)`
    /// at once when another operation holds it (a stopped export streaming at its client's pace, a resume, a save),
    /// and the next tick tries again. One busy sandbox never holds back the TTL stops, the other reaps or the tier-2
    /// eviction of a tick.
    pub(crate) async fn reap_if_idle(&self, id: &str) -> Result<bool, Fail> {
        Self::check_id(id)?;
        let Ok(_g) = self.lock_for(id).try_lock_owned() else {
            return Ok(false);
        };
        let _no_pulse = self.balloon.freeze(id);
        self.balloon.cancel(id);
        self.destroy_held(id, true, false, None).await.map(|()| true)
    }

    /// [`Self::destroy_inner`] once `id`'s sandbox lock is held. With `expire`, a `stopped` row is marked expired (its
    /// kept upper was reaped by the watchdog, so a later `resume` is `snapshot_expired`), under the same lock. An error
    /// leaves the row, and with it the `locks` entry, so the destroy can be asked for again (a reap: at the next tick).
    async fn destroy_held(
        &self,
        id: &str,
        expire: bool,
        force: bool,
        sel: Option<&Selector>,
    ) -> Result<(), Fail> {
        let row = self.db().get(id).map_err(internal)?;
        if let Some(row) = row {
            if row.state != "destroyed" {
                Self::within(sel, &row)?;
                if row.persistent && !force {
                    return Err(coded(
                        409,
                        ERR_PERSISTENT_SANDBOX,
                        format!("sandbox {id} is persistent: DELETE it with ?force=true to destroy it and its disk"),
                    ));
                }
                self.destroy_locked(&row, expire).await?;
                self.metrics
                    .destroyed(if expire { Trigger::Reap } else { Trigger::Api });
            }
        }
        self.forget_fsck_timeout(id);
        self.forget_lock(id);
        Ok(())
    }

    /// Destroy `row` (its lock held by the caller). With `expire`, a `stopped` row is marked expired first, so no
    /// reader ever sees it `destroyed` without `expired_at` (that would be a `404`, not `409 snapshot_expired`).
    async fn destroy_locked(&self, row: &Row, expire: bool) -> Result<(), Fail> {
        if expire && row.state == "stopped" {
            self.db().set_expired(&row.id).map_err(internal)?;
        }
        if self.teardown_and_reap(row, "destroyed", true, None).await {
            Ok(())
        } else {
            Err(internal(format!(
                "sandbox {} was torn down but could not be recorded as destroyed: destroy it again",
                row.id
            )))
        }
    }

    /// `POST /v1/sandboxes/bulk-kill`: destroy every sandbox `filter` matches, as [`Self::destroy_with`] does each.
    /// `filter` is `req`'s labels and states narrowed to what `who` sees; all of its matches are taken, by id, and each
    /// ends up in one list of the report. A persistent one is left alone without `force`. With `dry_run` that is all:
    /// one read, no lock, nothing touched.
    ///
    /// Otherwise at most [`BULK_KILL_CONCURRENCY`] of them are worked on at a time ([`Self::bulk_kill_one`]), in a task
    /// of its own: a client that hangs up does not leave the rest standing.
    pub async fn bulk_kill(
        self: &Arc<Self>,
        who: &Principal,
        filter: &ListFilter,
        req: BulkKillReq,
    ) -> Result<BulkKillReport, Fail> {
        self.metrics.bulk_kill(req.dry_run);
        let mut rows = self.db().list_all_filtered(filter).map_err(internal)?;
        // A base build's sandbox is no scoped token's to touch, here as by its id.
        rows.retain(|r| who.is_root() || !crate::base_build::is_builder(&r.labels));
        if req.dry_run {
            let all = rows.into_iter().map(|r| {
                if r.persistent && !req.force {
                    BulkKillOne::skipped(&r, ERR_PERSISTENT_SANDBOX)
                } else {
                    BulkKillOne::WouldKill(r.id)
                }
            });
            return Ok(BulkKillReport::new(true, all.collect()));
        }
        let (me, who, req) = (self.clone(), who.clone(), Arc::new(req));
        tokio::spawn(async move {
            let all = futures_util::stream::iter(rows)
                .map(|row| {
                    let (me, who, req) = (me.clone(), who.clone(), req.clone());
                    async move { me.bulk_kill_one(&who, &req, row).await }
                })
                .buffer_unordered(BULK_KILL_CONCURRENCY)
                .collect()
                .await;
            BulkKillReport::new(false, all)
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))
    }

    /// Destroy one sandbox of a bulk kill; `was`: its row when it was matched. It may have changed since, so once its
    /// lock is held it must still be one `who` sees and `req` asks for, and `who`'s token still be good. A sandbox
    /// `who` no longer sees is reported as it was, never as it is now.
    async fn bulk_kill_one(self: &Arc<Self>, who: &Principal, req: &BulkKillReq, was: Row) -> BulkKillOne {
        if was.persistent && !req.force {
            return BulkKillOne::skipped(&was, ERR_PERSISTENT_SANDBOX);
        }
        let id = was.id.clone();
        let inactive = |id| BulkKillOne::failed(id, "unauthorized", "token is no longer active");
        if auth::still_authentic(self, who).is_none() {
            return inactive(id);
        }
        let _no_pulse = self.balloon.freeze(&id);
        self.balloon.cancel(&id);
        let Ok(_g) = tokio::time::timeout(BULK_KILL_LOCK_TIMEOUT, self.lock_sandbox(&id)).await else {
            return BulkKillOne::failed(id, "conflict", "sandbox lock busy; retry or destroy individually");
        };
        let unread = |id: String, e: String| {
            eprintln!("home-sandboxd: {id}: bulk kill: {e}");
            BulkKillOne::failed(id, "internal", "the state database could not be read")
        };
        // Bind first: the DB guard must be gone before `locks` is taken below.
        let row = self.db().get(&id);
        let row = match row {
            Err(e) => return unread(id, e),
            Ok(Some(r)) if r.state != "destroyed" => r,
            Ok(_) => {
                self.forget_lock(&id);
                let gone = Row {
                    state: "destroyed".into(),
                    ..was
                };
                return BulkKillOne::skipped(&gone, "already_destroyed");
            }
        };
        if auth::still_authentic(self, who).is_none() {
            return inactive(id);
        }
        // Again under the lock: a base may be being built in it, as [`Self::bulk_kill`] asked before.
        let seen =
            who.sees(&row.id, &row.labels) && (who.is_root() || !crate::base_build::is_builder(&row.labels));
        let asked = auth::labels_match(&req.labels, &row.labels)
            && (req.states.is_empty() || req.states.contains(&row.state));
        if !(seen && asked) {
            return BulkKillOne::skipped(if seen { &row } else { &was }, "selector_changed");
        }
        if row.persistent && !req.force {
            return BulkKillOne::skipped(&row, ERR_PERSISTENT_SANDBOX);
        }
        // A teardown runs `ip` and `nft` and deletes files before it first waits: on the blocking pool, so a batch of
        // them never holds up the workers that answer everyone else.
        let me = self.clone();
        let done = tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(me.destroy_locked(&row, false))
        })
        .await;
        // A teardown whose state could not be recorded is an error, and leaves the row and the `locks` entry.
        let after = self.db().get(&id);
        match (done, after) {
            (Ok(Ok(())), Ok(r)) if !r.as_ref().is_some_and(|r| r.state != "destroyed") => {}
            (_, Err(e)) => return unread(id, e),
            (done, _) => {
                eprintln!("home-sandboxd: {id}: bulk kill: not destroyed: {done:?}");
                return BulkKillOne::failed(id, "internal", "the sandbox could not be destroyed");
            }
        }
        self.metrics.destroyed(Trigger::BulkKill);
        self.forget_fsck_timeout(&id);
        self.forget_lock(&id);
        BulkKillOne::Killed(id)
    }

    /// Phase 4 `POST /v1/sandboxes/{id}/resume`. `running` and `starting` answer at once; `stopping` is
    /// `409 sandbox_stopping` (never waited for here: the plugin asks again); a reaped sandbox is `409 snapshot_expired`,
    /// a destroyed or unknown one `404`, a failed one `409 snapshot_expired` with its error (#431 PE-1: terminal). A
    /// `stopped` one is checked (pause sentinel, kept upper, its base's SHA-256, admission without counting its disk
    /// twice), takes fresh leases and boots again on its upper in the background (`Accepted`). A stopped one whose base was removed, replaced (an EROFS rebuild)
    /// or never hashed can never be resumed either: `409 snapshot_expired` too (Phase 5 P1), so the client expires it and
    /// carries the thread to a fresh sandbox instead of leaving it asleep; the row itself is left `stopped` as it was.
    ///
    /// Runs in its own task, as a rebase does: an `e2fsck` of the upper may outlast the caller (a client may give
    /// this call 5 s), and a request dropped halfway would free the sandbox lock with that `e2fsck` still writing.
    ///
    /// `sel`: the caller's label selector ([`Self::within`]).
    pub async fn resume(self: &Arc<Self>, id: &str, sel: Option<&Selector>) -> Result<Resumed, Fail> {
        let (me, id, sel) = (self.clone(), id.to_string(), sel.cloned());
        tokio::spawn(async move {
            let t0 = Instant::now();
            let r = me.resume_task(&id, sel.as_ref()).await;
            let outcome = match &r {
                Ok(Resumed::Accepted) => Some(Outcome::Admitted),
                // It runs already: nothing was decided.
                Ok(_) => None,
                Err(f) => Some(Outcome::of(f)),
            };
            if let Some(o) = outcome {
                me.metrics.admission(Mode::Resume, o, t0.elapsed());
            }
            // An accepted one is counted by its boot.
            if r.is_err() {
                me.metrics.resumed(ResumeResult::Error);
            }
            r
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))?
    }

    async fn resume_task(self: &Arc<Self>, id: &str, sel: Option<&Selector>) -> Result<Resumed, Fail> {
        Self::check_id(id)?;
        // Read without the lock first: a stop holds it for its whole graceful shutdown, and destroyed rows never get a
        // lock entry.
        let row = self.db().get(id).map_err(internal)?;
        let row = row.ok_or_else(|| Self::no_sandbox(id))?;
        Self::within(sel, &row)?;
        match row.state.as_str() {
            "running" => return Ok(Resumed::Running),
            "starting" => return Ok(Resumed::Starting),
            "stopped" => {}
            other => return Err(Self::not_resumable(id, other, &row)),
        }
        let _g = self.lock_sandbox(id).await;
        // Not `get`: a sandbox evicted or reaped while we waited is `snapshot_expired`, not `404`.
        let row = self.db().get(id).map_err(internal)?;
        let row = row.ok_or_else(|| Self::no_sandbox(id))?;
        Self::within(sel, &row)?;
        match row.state.as_str() {
            "running" => return Ok(Resumed::Running),
            "starting" => return Ok(Resumed::Starting),
            "stopped" => {}
            other => return Err(Self::not_resumable(id, other, &row)),
        }
        // 0. An isolated sandbox whose first boot never finished (its VM died, was killed or the daemon crashed
        // before the isolation pass and `set_running`: `started_at` is still unset) never ran isolated, and a resume
        // never runs the pass (its scrub lists are not kept). Booting it would hand the guest the warm base's
        // credential files, so it is permanently unresumable. Persistent sandboxes reach `stopped` on every such
        // path, so this is their only guard.
        if row.isolated && row.base.is_some() && row.started_at.is_none() {
            return Err(coded(
                409,
                "snapshot_expired",
                format!("sandbox {id} is isolated but its first boot never finished its isolation pass: it cannot be resumed"),
            ));
        }
        // 1. The pause sentinel (and a daemon going down), before anything else that costs.
        self.refuse_boots()?;
        // 2. The kept upper.
        let upper = storage::vm_dir(&self.cfg, id).join("upper.ext4");
        if !std::fs::symlink_metadata(&upper).is_ok_and(|m| m.is_file()) {
            return Err(coded(
                409,
                "snapshot_expired",
                format!("sandbox {id} no longer has its disk: it cannot be resumed"),
            ));
        }
        // 3. The base it booted on, where no hash is needed (#431 m-1). Any mismatch is permanent, so
        // `snapshot_expired` (Phase 5 P1), not `resume_failed`: the client treats only `snapshot_expired` / `not_found` as
        // unresumable. Checked before admission, so a full host never answers a dead sandbox `503` (which the client retries
        // forever while its upper keeps holding disk).
        // Its `.store/<sha256>.erofs` first, so it resumes whatever its alias now points to (or whether it still exists).
        let base = row.base_image().to_string();
        let path = self.rootfs_for(&row).ok_or_else(|| {
            coded(
                409,
                "snapshot_expired",
                format!("base image {base} was removed since sandbox {id} stopped"),
            )
        })?;
        let booted = row.base_sha256.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
            coded(
                409,
                "snapshot_expired",
                format!("sandbox {id} booted before its base's SHA-256 was recorded: it cannot be resumed"),
            )
        })?;
        let replaced = |installed: &str| {
            coded(
                409,
                "snapshot_expired",
                format!("base image {base} was replaced since sandbox {id} booted on it (sha256 {booted}, now {installed})"),
            )
        };
        // Replaced, when the base's current hash is already cached (a cache miss never hashes here: #77 #5).
        if let Some(installed) = self.cached_base_sha256(&path) {
            if installed != booted {
                return Err(replaced(&installed));
            }
        }
        // OSS Phase 2: a persistent sandbox over the persistent ceiling resumes only with
        // `SBX_PERSISTENT_ALLOW_RESUME_OVER_CAP` (the default: its data can always be rescued); the disk floor and
        // tier 2 below bind it either way.
        if row.persistent && !self.cfg.persistent_allow_resume_over_cap {
            let total = self.disk_now().await.map_err(Fail::Capacity)?.total_bytes;
            let allocated = self.upper_allocations()?;
            let cap = u64::from(row.disk_gib) * GIB;
            self.check_persistent_quota(&self.db(), total, &allocated, cap, Some(id))?;
        }
        // An upper cut mid-write (kill, OOM, unclean exit, daemon crash), or whose superblock shows damage, is repaired by
        // the unprivileged `e2fsck -p -f` before anything boots on it, and before admission, so a corrupt one costs no
        // other sandbox its disk. One it cannot repair is kept: `409 upper_corrupt` (persistent), or `failed` and
        // `409 snapshot_expired` (ephemeral), so the client carries its thread to a fresh sandbox. Not on a pool below
        // its floor: a write that fails there must not pass for damage.
        self.refuse_below_floor()?;
        self.check_upper(&row, FsckFor::Resume).await?;
        self.refuse_boots()?;
        // 4. Admission (#77 #5) under the resume reserve (Phase 5e): its RAM and vCPUs count again, and its disk by
        // what its dormant upper has not allocated yet (tier 2 already counts the rest). Eviction-free (P2-1): a tier-2
        // refusal passes on only when evicting older `stopped` sandboxes (never itself) could cover it, and nothing is
        // evicted before the base is known good. A capacity refusal never waits for a cold base hash; the decision is
        // taken again, with any evictions, atomically with the leases, after it.
        let mode = admission::AdmitMode::Resume;
        let req_for = |allocated: &HashMap<String, u64>| {
            admission::Resources::for_resume(
                row.vcpu,
                row.mem_mib,
                row.disk_gib,
                allocated.get(id).copied().unwrap_or(0),
            )
        };
        let mut skipped: HashSet<String> = HashSet::from([id.to_string()]);
        self.refuse_below_floor()?;
        {
            let allocated = self.upper_allocations()?;
            let readings = admission::read_probes(&self.cfg, self.probe.as_ref());
            let refused = {
                let db = self.db();
                let hs = self.host_state_with_disks(&db, &allocated)?;
                admission::admit_gated_for(&self.cfg, &readings, hs, req_for(&allocated), mode).err()
            };
            if let Some(refusal) = refused {
                // A dry run (the DB lock is released): could step 6 evict its way in? Nothing changes here.
                let feasible = refusal.gate.evictable()
                    && !self
                        .eviction_plan(&refusal, &allocated, &skipped, MAX_EVICTIONS_PER_ADMISSION)?
                        .victims
                        .is_empty();
                if !feasible {
                    return Err(Fail::Capacity(refusal.msg));
                }
            }
        }
        // 5. The base by content, hashing it when the cache is cold.
        let installed = self.base_sha256(&path).await?;
        if installed != booted {
            return Err(replaced(&installed));
        }
        #[cfg(test)]
        drop(self.resume_gate.read().await);
        // 6. Admission again (the hash may have taken a while), evicting on tier 2 under one `EVICT_DEADLINE`, fresh
        // leases and `stopped -> starting` in one statement. Paused or shutting down by now: refused before anything is
        // evicted, and once more under the DB lock, so whoever pauses and then reads `active_vms` counts this one or it
        // never starts.
        self.refuse_boots()?;
        self.refuse_below_floor()?;
        self.admit_evicting(mode, &mut skipped, req_for, |db, _| {
            self.refuse_boots()?;
            let ip = db
                .free_ip(&self.cfg)
                .map_err(internal)?
                .ok_or_else(|| Fail::Capacity("sandbox IPv4 pool exhausted".into()))?;
            let cid = db
                .free_cid(&self.cfg)
                .map_err(internal)?
                .ok_or_else(|| Fail::Capacity("vsock CID pool exhausted".into()))?;
            if !db
                .resume_lease(id, ip, cid, &net::tap_name(id))
                .map_err(internal)?
            {
                return Err(Fail::Conflict(format!("sandbox {id} changed during resume")));
            }
            Ok(())
        })?;
        let me = self.clone();
        let id2 = id.to_string();
        tokio::spawn(async move { me.boot(id2, true).await });
        Ok(Resumed::Accepted)
    }

    fn not_resumable(id: &str, state: &str, row: &Row) -> Fail {
        match state {
            "stopping" => coded(
                409,
                "sandbox_stopping",
                format!("sandbox {id} is still stopping: resume it once it has stopped"),
            ),
            "destroyed" if row.expired_at.is_some() => coded(
                409,
                "snapshot_expired",
                format!("sandbox {id} was stopped too long and its disk was reaped: it cannot be resumed"),
            ),
            "destroyed" => Fail::NotFound(format!("no sandbox {id}")),
            // #431 PE-1: `failed` is terminal (it never becomes `stopped` again), so `snapshot_expired`: the client then
            // expires and destroys it and carries the thread to a fresh sandbox at once, instead of retrying a dead
            // row (and holding its upper's disk) until `SBX_FAILED_TTL_S`. The row stays `failed`; its reason is kept.
            "failed" => coded(
                409,
                "snapshot_expired",
                row.error
                    .clone()
                    .unwrap_or_else(|| format!("sandbox {id} failed")),
            ),
            other => Fail::Internal(format!("sandbox {id} is in unknown state {other}")),
        }
    }

    /// Phase 4 `POST /v1/sandboxes/{id}/endpoints`: an HTTPS URL for guest `port` of a running sandbox, private (a
    /// `_token` key) unless `public` (only for an `open` sandbox). Under the sandbox's lock, so a stop that follows
    /// always revokes it. `sel`: the caller's label selector ([`Self::within`]).
    pub async fn open_endpoint(
        &self,
        id: &str,
        port: u16,
        public: bool,
        sel: Option<&Selector>,
    ) -> Result<Opened, Fail> {
        if port == 0 {
            return Err(coded(400, "invalid_input", "port must be 1..=65535"));
        }
        self.get(id)?;
        let _g = self.lock_sandbox(id).await;
        let row = self.get(id)?;
        Self::within(sel, &row)?;
        if row.state != "running" {
            return Err(coded(
                409,
                "not_running",
                format!("sandbox {id} is {}", row.state),
            ));
        }
        match (row.inbound.as_str(), public) {
            ("closed", _) => {
                return Err(coded(
                    403,
                    "inbound_closed",
                    "sandbox inbound is closed; it takes no endpoints",
                ))
            }
            ("home-only", true) => {
                return Err(coded(
                    403,
                    "inbound_closed",
                    "sandbox inbound is home-only; public endpoints are disabled",
                ))
            }
            _ => {}
        }
        self.endpoints.open(id, port, public).map_err(|e| match e {
            EpErr::Unconfigured(m) => coded(503, "endpoint_unconfigured", m),
            EpErr::NoPort(m) => Fail::Capacity(m),
        })
    }

    /// `DELETE /v1/sandboxes/{id}/endpoints/{port}`: revoke one endpoint of a sandbox and nothing else of it. `true`
    /// when it was open. Idempotent in every state but `destroyed` (`404`): what is not open is already revoked,
    /// whatever the state, the inbound mode or the endpoint configuration. Under the sandbox's lock, so it never
    /// interleaves with an open or a teardown.
    pub async fn revoke_endpoint(
        &self,
        id: &str,
        port: u16,
        public: bool,
        sel: Option<&Selector>,
    ) -> Result<bool, Fail> {
        if port == 0 {
            return Err(coded(400, "invalid_input", "port must be 1..=65535"));
        }
        // Before the lock: an unknown id never gets a `locks` entry.
        self.get(id)?;
        let _g = self.lock_sandbox(id).await;
        Self::within(sel, &self.get(id)?)?;
        Ok(self.endpoints.revoke_port(id, port, public))
    }

    /// One watchdog pass (P2-3): re-check the pool floor (statvfs outside every lock, with a timeout),
    /// reap `stopped`/`failed` rows older than the TTL, and forget long-destroyed rows.
    pub async fn watchdog_tick(self: &Arc<Self>) {
        let (probe, root) = (self.probe.clone(), self.cfg.pool_root.clone());
        let disk = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || probe.disk(&root)),
        )
        .await;
        let ok = matches!(&disk, Ok(Ok(Ok(d))) if d.free_pct() >= self.cfg.disk_floor_pct);
        if self.pool_ok.swap(ok, Ordering::SeqCst) != ok {
            eprintln!(
                "home-sandboxd: pool watchdog: {} {}",
                self.cfg.pool_root.display(),
                if ok {
                    "is back above its floor"
                } else {
                    "is below its floor (or unreadable): refusing creates and syncs"
                }
            );
        }
        // Tier 1: keep the cold store inside its budget (LRU; each eviction collects the chunks it released). The
        // full sweep of the store runs only at startup (P2-5).
        if let Ok(Ok(Ok(d))) = &disk {
            let budget = admission::snap_budget_bytes(&self.cfg, d.total_bytes);
            let store = self.store.clone();
            match tokio::task::spawn_blocking(move || store.evict_to(budget, &[])).await {
                Ok(Ok(ev)) if !ev.is_empty() => eprintln!("home-sandboxd: snapshot watchdog: evicted {ev:?}"),
                Ok(Err(e)) => eprintln!("home-sandboxd: snapshot watchdog: {e}"),
                _ => {}
            }
        }
        // Phase 4: a sandbox past its own `ttl_s` is stopped (gracefully; its upper is kept and it can be resumed).
        // Each stop runs in a task of its own (#77 #6): a graceful stop can take ~20 s, and a batch of them must not
        // hold back the reaping below or the next pool check. A sandbox whose TTL stop is still running is skipped.
        let due = self.db().ttl_due(now()).unwrap_or_default();
        for id in due {
            if !self
                .ttl_stopping
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone())
            {
                continue;
            }
            eprintln!("home-sandboxd: {id}: stopping: its ttl_s ran out");
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.stop(&id, true, None).await {
                    eprintln!("home-sandboxd: {id}: ttl stop: {e:?}");
                }
                me.ttl_stopping
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
            });
        }
        // Phase 5: stopped (sleeping) threads keep their upper for SBX_STOPPED_TTL_S (14 days on the thread tier);
        // failed rows, whose uppers count against tier 2 too, only for SBX_FAILED_TTL_S (24 h).
        let cutoff = now() - self.cfg.stopped_ttl_s as i64;
        let failed_cutoff = now() - self.cfg.failed_ttl_s as i64;
        let ids = self.db().reapable(cutoff, failed_cutoff).unwrap_or_default();
        for id in ids {
            match self.reap_if_idle(&id).await {
                Ok(true) => eprintln!(
                    "home-sandboxd: {id}: reaped (stopped TTL {} s, failed TTL {} s)",
                    self.cfg.stopped_ttl_s, self.cfg.failed_ttl_s
                ),
                Ok(false) => {
                    eprintln!("home-sandboxd: {id}: due for reaping but busy: retried at the next tick")
                }
                Err(e) => eprintln!("home-sandboxd: {id}: reap: {e:?}"),
            }
        }
        // Phase 5g: then, with the expired rows gone, LRU eviction toward the low watermark when tier 2 is above the
        // high one (so a burst of resumes finds headroom instead of evicting synchronously on its hot path).
        // P2-2: synchronous SQLite and Btrfs renames, so on the blocking pool, never on a runtime worker.
        if let Ok(Ok(Ok(d))) = &disk {
            let (me, total) = (self.clone(), d.total_bytes);
            if let Err(e) = tokio::task::spawn_blocking(move || me.proactive_tier2_evict(total)).await {
                eprintln!("home-sandboxd: proactive tier-2 eviction: {e}");
            }
        }
        let _ = self.db().prune_destroyed(cutoff);
    }

    /// Save sandbox `req.sandbox_id`'s upper as warm base `req.name` (running: quiesced and frozen for the
    /// instant of the reflink; stopped: cloned as it is).
    ///
    /// Running sandboxes get pre-snapshot hygiene first (m9): the guest empties `/tmp` and `/var/tmp`, prunes stopped
    /// containers and the Docker build cache, and trims its upper. Call it at a clean checkpoint, not mid-task.
    ///
    /// Requests are validated and admitted here (a save slot is taken, or `503`); everything after that runs in its
    /// own task that owns the slot, the private clone and the freeze (P2-2): a client that hangs up or times out
    /// never frees the slot early, never orphans a clone, and the save still finishes (and is listed) on its own.
    pub async fn save_warm(self: &Arc<Self>, req: SaveReq) -> Result<Value, Fail> {
        let t0 = Instant::now();
        let name = req.name.clone();
        if !sbx_snapstore::valid_name(&name) {
            return Err(snap_fail(SnapError::BadName(name)));
        }
        if storage::base_path(&self.cfg, &name).is_some() {
            return Err(Fail::Conflict(format!(
                "{name} is a built-in EROFS base: pick another warm base name"
            )));
        }
        Self::check_id(&req.sandbox_id)?;
        self.get(&req.sandbox_id)?;
        if !req.replace && self.store.get(&name).map_err(snap_fail)?.is_some() {
            return Err(Fail::Conflict(format!(
                "warm base {name} already exists (DELETE it, or save with \"replace\": true)"
            )));
        }
        // P2-1: a warm base being restored is never replaced under the restore (checked again at commit).
        if req.replace && self.store.is_name_pinned(&name) {
            return Err(Fail::Conflict(format!(
                "warm base {name} is being restored; retry in a moment"
            )));
        }
        let permit = self.snap_saves.clone().try_acquire_owned().map_err(|_| {
            Fail::Capacity(format!(
                "{} snapshot saves are already running; retry later",
                self.cfg.max_concurrent_snapshots
            ))
        })?;
        let me = self.clone();
        tokio::spawn(async move { me.save_detached(req, permit, t0).await })
            .await
            .map_err(|e| Fail::Internal(format!("snapshot save task: {e}")))?
    }

    async fn save_detached(
        self: Arc<Self>,
        req: SaveReq,
        _permit: OwnedSemaphorePermit,
        t0: Instant,
    ) -> Result<Value, Fail> {
        let name = req.name.clone();
        let disk = self.disk_now().await.map_err(Fail::Capacity)?;
        if !self.pool_ok() || disk.free_pct() < self.cfg.disk_floor_pct {
            return Err(Fail::Capacity(format!(
                "{} has {:.1}% free, below its {}% floor",
                self.cfg.pool_root.display(),
                disk.free_pct(),
                self.cfg.disk_floor_pct
            )));
        }
        let id = req.sandbox_id.as_str();
        // P1-1: the upper fits only the base its VM booted on. Refuse when that base is gone or was replaced, and
        // never stamp another image's SHA-256 onto it.
        let booted = self.get(id)?;
        let base = booted.base_image().to_string();
        let base_sha = booted.base_sha256.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
            Fail::Conflict(format!(
                "sandbox {id} booted before its base image's SHA-256 was recorded: it cannot be saved (start a new \
                 sandbox)"
            ))
        })?;
        let base_path = storage::base_path(&self.cfg, &base).ok_or_else(|| {
            Fail::Conflict(format!(
                "base image {base} was removed after sandbox {id} booted on it: its upper cannot be saved"
            ))
        })?;
        let installed = self.base_sha256(&base_path).await?;
        if installed != base_sha {
            return Err(Fail::Conflict(format!(
                "base image {base} was replaced after sandbox {id} booted on it (booted on sha256 {base_sha}, \
                 installed now {installed}): its upper only fits the old base and cannot be saved"
            )));
        }
        let budget = admission::snap_budget_bytes(&self.cfg, disk.total_bytes);
        std::fs::create_dir_all(&self.cfg.spool_dir)
            .map_err(|e| Fail::Internal(format!("spool dir: {e}")))?;
        let clone = self
            .cfg
            .spool_dir
            .join(format!("snap-{}.ext4", &storage::new_id()[4..]));
        let _clone_guard = RemoveOnDrop(clone.clone());
        // Capture under the sandbox lock; it is released as soon as the private clone exists.
        let (row, carried, prep, freeze_ms, reflinked, alloc_before, alloc_after) = {
            let _g = self.lock_sandbox(id).await;
            let row = self.get(id)?;
            Self::within(req.selector.as_ref(), &row)?;
            if row.base_sha256.as_deref() != Some(base_sha.as_str()) {
                return Err(Fail::Conflict(format!("sandbox {id} changed during the save")));
            }
            // With the disk goes what has to be scrubbed on it. The present base's part is looked up again by whoever
            // needs it, and a record that cannot be read refuses them then: it is no reason to refuse the save.
            let carried = crate::base_build::carried_from_row(&row.scrub_targets)
                .and_then(|old| {
                    let now = crate::base_build::scrub_targets_of(&self.cfg, &base_sha, Some(&base_path))
                        .unwrap_or_else(|e| {
                            eprintln!("home-sandboxd: warm base {name}: {e}");
                            ScrubTargets::default()
                        });
                    crate::base_build::union(old, now)
                })
                .map_err(|e| Fail::Conflict(format!("sandbox {id} cannot be saved: {e}")))?;
            let upper = storage::vm_dir(&self.cfg, id).join("upper.ext4");
            let before = storage::upper_allocated(&self.cfg, id).unwrap_or(0);
            let (u, c) = (upper.clone(), clone.clone());
            match row.state.as_str() {
                "running" => {
                    // OSS Phase 2: without reflink the clone is a sparse copy taken while the guest is frozen, so a
                    // big upper would stall the guest (and its fsfreeze deadline) for seconds per GiB. Refused unless
                    // the caller accepts that; an unmeasurable upper is refused too (fail closed).
                    let alloc = storage::upper_allocated(&self.cfg, id);
                    let too_big = match alloc {
                        Some(b) => b > storage::SLOW_FREEZE_LIMIT_BYTES,
                        None => true,
                    };
                    if too_big && !req.allow_slow_freeze && !storage::pool_can_reflink(&self.cfg) {
                        return Err(slow_freeze_refusal(id, alloc));
                    }
                    // Phase 5f: no balloon may be inflated over the freeze: no pulse starts from here until after the
                    // thaw, one in flight is cancelled and deflated, and a balloon a failed deflate left inflated is
                    // deflated now, or the save fails closed (#554 P1-1).
                    let _no_pulse = self.balloon.freeze(id);
                    if !self
                        .balloon
                        .ensure_deflated_for_freeze(self.backend.as_ref(), id)
                        .await
                    {
                        return Err(Fail::Capacity(format!(
                            "sandbox {id}'s memory balloon could not be deflated; its guest was not frozen (retry the \
                             save)"
                        )));
                    }
                    let uds = storage::run_dir(&self.cfg, id).join("vsock.sock");
                    let to = Duration::from_secs(self.cfg.snap_prepare_timeout_s);
                    let (prep, held) = vsock::prepare_snapshot(&uds, true, to)
                        .await
                        .map_err(Fail::Agent)?;
                    let held =
                        held.ok_or_else(|| Fail::Agent("the guest did not freeze its upper".into()))?;
                    let tf = Instant::now();
                    let cloned = tokio::task::spawn_blocking(move || storage::clone_file(&u, &c)).await;
                    // Thaw first, whatever the clone did: the guest must never stay frozen on our account.
                    let thawed = vsock::thaw(held).await;
                    let freeze_ms = tf.elapsed().as_millis() as u64;
                    let reflinked = cloned
                        .map_err(|e| Fail::Internal(e.to_string()))?
                        .map_err(Fail::Internal)?;
                    match thawed {
                        Ok(false) => {}
                        Ok(true) => return Err(Fail::Agent(
                            "the guest thawed itself (10 s deadline) before the clone was taken: discarded"
                                .into(),
                        )),
                        Err(e) => return Err(Fail::Agent(format!("thaw: {e}"))),
                    }
                    let after = storage::upper_allocated(&self.cfg, id).unwrap_or(0);
                    (row, carried, prep, freeze_ms, reflinked, before, after)
                }
                "stopped" => {
                    let reflinked = tokio::task::spawn_blocking(move || storage::clone_file(&u, &c))
                        .await
                        .map_err(|e| Fail::Internal(e.to_string()))?
                        .map_err(Fail::Internal)?;
                    (
                        row,
                        carried,
                        sbx_proto::SnapshotPrep::default(),
                        0,
                        reflinked,
                        before,
                        before,
                    )
                }
                other => {
                    return Err(Fail::Conflict(format!(
                        "sandbox {id} is {other}: only a running or stopped sandbox can be saved"
                    )))
                }
            }
        };
        #[cfg(test)]
        let _gate = self.save_gate.read().await;
        // P1-2: the guest built this file system: e2fsck runs as the fsck uid (root daemon), with no capabilities,
        // an empty environment and a deadline.
        let (bin, c) = (self.cfg.e2fsck_bin.clone(), clone.clone());
        let policy = storage::UserPolicy::for_daemon(self.cfg.fsck_uid());
        let fsck_to = Duration::from_secs(self.cfg.fsck_timeout_s);
        let fsck = tokio::task::spawn_blocking(move || storage::fsck_clone(&bin, &c, policy, fsck_to))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
            .map_err(|e| Fail::Internal(e.to_string()))?;
        let (store, probe, root, floor) = (
            self.store.clone(),
            self.probe.clone(),
            self.cfg.pool_root.clone(),
            self.cfg.disk_floor_pct,
        );
        let (level, threads, replace, c) = (
            self.cfg.snap_zstd_level,
            self.cfg.snap_threads,
            req.replace,
            clone.clone(),
        );
        let (n2, b2) = (name.clone(), base.clone());
        let (base_lock, cfg) = (self.base_lock.clone(), self.cfg.clone());
        let saved = tokio::task::spawn_blocking(move || {
            let check = move || -> Result<(), String> {
                let d = probe.disk(&root).map_err(|e| e.to_string())?;
                if d.free_pct() < floor {
                    return Err(format!(
                        "{} fell to {:.1}% free, below its {floor}% floor",
                        root.display(),
                        d.free_pct()
                    ));
                }
                Ok(())
            };
            // A base of this name may have been built while this ran: decided again, under the lock its install holds, and
            // that lock kept until the warm base is committed.
            let guard = || -> Result<Box<dyn std::any::Any>, SnapError> {
                let held = base_lock.clone().blocking_lock_owned();
                match storage::base_path(&cfg, &n2) {
                    None => Ok(Box::new(held)),
                    Some(_) => Err(SnapError::Busy(format!(
                        "{n2} is an EROFS base by now: pick another warm base name"
                    ))),
                }
            };
            let opts = SaveOpts {
                name: &n2,
                base_image: &b2,
                base_sha256: &base_sha,
                scrub_targets: carried,
                level,
                max_compressed: Some(budget),
                check: Some(&check),
                threads,
                replace,
                commit_guard: Some(&guard),
            };
            // A failed save collects the chunks it wrote itself (P2-5).
            store.save(&c, &opts)
        })
        .await
        .map_err(|e| Fail::Internal(e.to_string()))?;
        let (m, st) = saved.map_err(snap_fail)?;
        drop(_clone_guard);
        // m3: the save is committed; trouble evicting afterwards is logged, never turned into an error.
        let store = self.store.clone();
        let n3 = name.clone();
        let evicted = match tokio::task::spawn_blocking(move || store.evict_to(budget, &[n3.as_str()])).await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                eprintln!("home-sandboxd: warm base {name} saved; evicting afterwards failed: {e}");
                vec![]
            }
            Err(e) => {
                eprintln!("home-sandboxd: warm base {name} saved; evicting afterwards failed: {e}");
                vec![]
            }
        };
        eprintln!(
            "home-sandboxd: warm base {name} saved from {id}: {} data bytes -> {} compressed ({} new), freeze {freeze_ms} ms",
            st.data_bytes, st.compressed_bytes, st.new_bytes
        );
        let ratio = |a: u64, b: u64| {
            if b == 0 {
                0.0
            } else {
                (a as f64 / b as f64 * 100.0).round() / 100.0
            }
        };
        Ok(json!({
            "name": m.name,
            "base_image": m.base_image,
            "base_sha256": m.base_sha256,
            "sandbox_id": id,
            "state": row.state,
            "logical_bytes": m.logical_bytes,
            "allocated_before_hygiene_bytes": alloc_before,
            "allocated_bytes": m.allocated_bytes,
            "allocated_after_trim_bytes": alloc_after,
            "cleaned_bytes": prep.cleaned_bytes,
            "trimmed_bytes": prep.trimmed_bytes,
            "frozen": prep.frozen,
            "freeze_ms": freeze_ms,
            "reflinked": reflinked,
            "fsck_exit": fsck.code,
            "fsck_uid": fsck.uid,
            "data_bytes": st.data_bytes,
            "compressed_bytes": st.compressed_bytes,
            "new_bytes": st.new_bytes,
            "new_chunks": st.new_chunks,
            "unique_chunks": st.unique_chunks,
            "total_chunks": st.total_chunks,
            "zstd_level": m.zstd_level,
            "compression_ratio": ratio(st.data_bytes, st.compressed_bytes),
            "dedup_ratio": ratio(st.compressed_bytes, st.new_bytes.max(1)),
            "store_ratio": ratio(alloc_before, st.new_bytes.max(1)),
            "chunk_ms": st.elapsed_ms,
            "elapsed_ms": t0.elapsed().as_millis() as u64,
            "evicted": evicted,
            "snapshots_bytes": self.store.used_bytes(),
            "snapshots_budget_bytes": budget,
        }))
    }

    /// Idempotent: `Ok(false)` when there was nothing to delete.
    pub async fn delete_warm(&self, name: &str) -> Result<bool, Fail> {
        if !sbx_snapstore::valid_name(name) {
            return Err(snap_fail(SnapError::BadName(name.into())));
        }
        if self.store.is_name_pinned(name) {
            return Err(Fail::Conflict(format!(
                "warm base {name} is being restored; retry in a moment"
            )));
        }
        let (store, n) = (self.store.clone(), name.to_string());
        tokio::task::spawn_blocking(move || store.delete(&n))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
            .map_err(snap_fail)
    }

    /// Phase 5f: one reclaim tick. Reads the running rows (the DB lock is dropped before any socket I/O) and hands
    /// them, with whether their sandbox lock is held, to the controller.
    pub async fn balloon_tick(self: &Arc<Self>) -> crate::balloon::TickReport {
        let mem = self.probe.mem_available_mib();
        let rows = self.db().running_sandboxes();
        let rows = match rows {
            Ok(r) => r,
            Err(e) => {
                self.balloon.counters.errors_total.fetch_add(1, Ordering::SeqCst);
                eprintln!("home-sandboxd: balloon reclaim: {e}");
                return Default::default();
            }
        };
        let t = now();
        let candidates = rows
            .into_iter()
            .map(|r| Candidate {
                busy: self.lock_busy(&r.id),
                mem_mib: u64::from(r.mem_mib),
                age_s: t - r.started_at.unwrap_or(r.created_at),
                id: r.id,
            })
            .collect();
        self.balloon.tick(&self.backend, mem, candidates).await
    }

    /// Phase 5f: the reclaim controller's loop (only with `SBX_BALLOON_RECLAIM=1`).
    pub fn spawn_balloon_reclaim(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(me.cfg.balloon_reclaim_interval_s));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                t.tick().await;
                if me.shutting_down() {
                    return;
                }
                me.balloon_tick().await;
            }
        });
    }

    pub fn spawn_watchdog(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(me.cfg.watchdog_s));
            loop {
                t.tick().await;
                me.watchdog_tick().await;
            }
        });
    }
}

/// OSS Phase 2: persistent sandboxes, names and labels, the `.store` base pins, the persistent ceiling, `PATCH`, the
/// `needs_fsck` repair and the clean `SIGTERM` shutdown.
impl Manager {
    fn check_name(name: &str) -> Result<(), Fail> {
        if storage::valid_sandbox_name(name) {
            return Ok(());
        }
        Err(coded(
            400,
            ERR_INVALID_INPUT,
            format!(
                "name must match [a-z0-9][a-z0-9._-]{{0,63}}, must not start with sbx_ and must not be {}",
                storage::RESERVED_SANDBOX_NAMES.join(" or ")
            ),
        ))
    }

    /// A sandbox id (`sbx_<16 hex>`, as it is) or the name of a non-destroyed sandbox (its id; `404 not_found` when no
    /// such sandbox); anything else is the `400 bad_request` of [`Self::get`]. Every `/v1/sandboxes/{id}...` route
    /// takes either.
    pub fn resolve_id(&self, s: &str) -> Result<String, Fail> {
        if storage::valid_sandbox_name(s) {
            return self
                .db()
                .id_by_name(s)
                .map_err(internal)?
                .ok_or_else(|| Self::no_sandbox(s));
        }
        Self::check_id(s).map(|()| s.to_string())
    }

    /// The EROFS file `row` boots on: the `.store/<base_sha256>.erofs` it was pinned to or first booted on when that is
    /// there (an alias moved to a newer build or removed strands no sandbox: the GC keeps what a row names), else its
    /// base by name ([`storage::base_path`]).
    pub fn rootfs_for(&self, row: &Row) -> Option<PathBuf> {
        row.base_sha256
            .as_deref()
            .and_then(|sha| storage::store_base_path(&self.cfg, sha))
            .or_else(|| storage::base_path(&self.cfg, row.base_image()))
    }

    /// How this daemon's VMMs are confined, for `/v1/health`.
    pub fn confinement(&self) -> crate::backend::Confinement {
        self.backend.confinement()
    }

    /// The persistent ceiling for a pool of `total` bytes, and what the persistent sandboxes hold against it as
    /// admission counts them ([`admission::persistent_used_bytes`]), `exclude` left out. Under the caller's DB lock.
    pub fn persistent_quota(
        &self,
        db: &Db,
        total: u64,
        allocated: &HashMap<String, u64>,
        exclude: Option<&str>,
    ) -> Result<(u64, u64), Fail> {
        let rows: Vec<_> = db
            .persistent_rows()
            .map_err(internal)?
            .into_iter()
            .filter(|(id, ..)| Some(id.as_str()) != exclude)
            .collect();
        Ok((
            admission::persistent_used_bytes(&rows, allocated, true),
            admission::persistent_cap_bytes(&self.cfg, total),
        ))
    }

    /// `507 persistent_quota_exceeded` unless `add` more bytes fit the persistent ceiling (always refused when the
    /// ceiling is `0`: persistent sandboxes off).
    fn check_persistent_quota(
        &self,
        db: &Db,
        total: u64,
        allocated: &HashMap<String, u64>,
        add: u64,
        exclude: Option<&str>,
    ) -> Result<(), Fail> {
        let (used, cap) = self.persistent_quota(db, total, allocated, exclude)?;
        if cap > 0 && used.saturating_add(add) <= cap {
            return Ok(());
        }
        Err(Fail::Quota {
            used_bytes: used,
            cap_bytes: cap,
            message: admission::persistent_quota_message(&self.cfg, used, add, cap),
        })
    }

    /// `(persistent_vms, persistent_used_bytes)` for `/v1/health`: the non-destroyed persistent sandboxes and what
    /// their uppers physically allocate now.
    pub fn persistent_usage(&self, db: &Db, allocated: &HashMap<String, u64>) -> Result<(u32, u64), Fail> {
        let rows = db.persistent_rows().map_err(internal)?;
        Ok((
            rows.len() as u32,
            admission::persistent_used_bytes(&rows, allocated, false),
        ))
    }

    /// Pin base `image` (by name) into `.store/<sha256>.erofs`; returns its SHA-256 and store path. The caller holds
    /// [`Self::base_lock`] and records the SHA-256 on its row before releasing it.
    pub async fn pin_base_held(&self, image: &str) -> Result<(String, PathBuf), Fail> {
        let path = storage::base_path(&self.cfg, image)
            .ok_or_else(|| Fail::Conflict(format!("base image {image} is not installed")))?;
        let (key, sum) = self.base_identity(&path).await?;
        let dst = self.pin_file(&path, key, &sum).await?;
        Ok((sum, dst))
    }

    /// Pin the base `row` booted on (`base_sha256`) for a sandbox becoming persistent: already in `.store`, or its
    /// installed base when that still is exactly the image it booted on. The caller holds [`Self::base_lock`].
    async fn pin_row_base(&self, row: &Row) -> Result<String, Fail> {
        let id = &row.id;
        let sha = row.base_sha256.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
            Fail::Conflict(format!(
                "sandbox {id} booted before its base's SHA-256 was recorded: it cannot be made persistent"
            ))
        })?;
        if storage::store_base_path(&self.cfg, &sha).is_some() {
            return Ok(sha);
        }
        let base = row.base_image();
        let path = storage::base_path(&self.cfg, base).ok_or_else(|| {
            Fail::Conflict(format!(
                "base image {base} was removed since sandbox {id} booted on it: it cannot be pinned"
            ))
        })?;
        let (key, installed) = self.base_identity(&path).await?;
        if installed != sha {
            return Err(Fail::Conflict(format!(
                "base image {base} was replaced since sandbox {id} booted on it (sha256 {sha}, now {installed}): it \
                 cannot be pinned"
            )));
        }
        self.pin_file(&path, key, &sha).await?;
        Ok(sha)
    }

    /// [`storage::pin_base`] off the async workers. A hard link must be the very inode that was hashed (`key`): a
    /// base replaced in between is unlinked again and refused. The store entry's hash is cached as known.
    async fn pin_file(&self, path: &Path, key: SumKey, sum: &str) -> Result<PathBuf, Fail> {
        let (cfg, src, sha) = (self.cfg.clone(), path.to_path_buf(), sum.to_string());
        let (dst, how) = tokio::task::spawn_blocking(move || storage::pin_base(&cfg, &src, &sha))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?
            .map_err(Fail::Internal)?;
        let m = std::fs::metadata(&dst).map_err(|e| Fail::Internal(format!("{}: {e}", dst.display())))?;
        if how == storage::Pinned::Linked && sum_key(&m) != key {
            let _ = std::fs::remove_file(&dst);
            return Err(Fail::Conflict(format!(
                "base {} was replaced while it was pinned: retry",
                path.display()
            )));
        }
        if how != storage::Pinned::Existing {
            eprintln!(
                "home-sandboxd: base {} pinned as {} ({})",
                path.display(),
                dst.display(),
                if how == storage::Pinned::Linked {
                    "hard link"
                } else {
                    "verified copy"
                }
            );
            self.base_sums
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(dst.clone(), (sum_key(&m), sum.to_string()));
        }
        Ok(dst)
    }

    /// [`Self::fsck_upper`] on `row`'s upper when it needs one ([`storage::upper_fsck_reason`]); a healthy upper costs
    /// one small read. `row` is `stopped` and its lock the caller's.
    pub(crate) async fn check_upper(&self, row: &Row, what: FsckFor) -> Result<(), Fail> {
        let (upper, flagged) = (
            storage::vm_dir(&self.cfg, &row.id).join("upper.ext4"),
            row.needs_fsck,
        );
        let why = tokio::task::spawn_blocking(move || storage::upper_fsck_reason(&upper, flagged))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?;
        match why {
            Some(why) => self.fsck_upper(row, why, what).await,
            None => {
                self.forget_fsck_timeout(&row.id);
                Ok(())
            }
        }
    }

    fn fsck_timeouts(&self) -> MutexGuard<'_, HashSet<String>> {
        self.fsck_timeouts.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Tests: sandboxes whose next `e2fsck` timeout would be final.
    #[cfg(test)]
    pub(crate) fn fsck_timeouts_remembered(&self) -> usize {
        self.fsck_timeouts().len()
    }

    fn forget_fsck_timeout(&self, id: &str) {
        self.fsck_timeouts().remove(id);
    }

    /// The unprivileged `e2fsck -p -f` ([`storage::fsck_clone`]: the fsck uid, `/dev/fd/3` opened `O_NOFOLLOW`, no
    /// privileges, a deadline) on stopped sandbox `row`'s own upper, under its lock (the caller's) and in one of the
    /// `SBX_MAX_CONCURRENT_FSCK` slots. `needs_fsck` is set before it starts, so one cut short is always repeated.
    ///
    /// * Exit `0..=3` clears `needs_fsck` and records the repaired upper's allocation.
    /// * Damage it cannot repair ([`storage::FsckError::Uncorrected`]), or a second timeout in a row, is final: a
    ///   persistent row stays `stopped` and the answer is `409 upper_corrupt` with the tail of the output; an ephemeral
    ///   one becomes `failed` (terminal, reaped after `SBX_FAILED_TTL_S`) and the answer is `409 snapshot_expired`, as
    ///   for every later `resume`.
    /// * Anything else (the host could not run it to its end, or a first timeout) says nothing about the disk: `503`, the
    ///   row `stopped`, the next `resume` tries again.
    ///
    /// The upper is kept in every case.
    async fn fsck_upper(&self, row: &Row, why: storage::FsckReason, what: FsckFor) -> Result<(), Fail> {
        let (id, why) = (row.id.as_str(), why.as_str());
        // An error here is a closed semaphore: the daemon is shutting down.
        let slot = self.fsck_slots.acquire().await;
        // The wait may have been long.
        match what {
            FsckFor::Resume => self.refuse_boots()?,
            FsckFor::Rebase => self.refuse_if_shutting_down()?,
        }
        let _slot = slot.map_err(|e| Fail::Internal(e.to_string()))?;
        if !row.needs_fsck {
            self.db().set_needs_fsck(id, true).map_err(internal)?;
        }
        let upper = storage::vm_dir(&self.cfg, id).join("upper.ext4");
        let (bin, policy, to) = (
            self.cfg.e2fsck_bin.clone(),
            storage::UserPolicy::for_daemon(self.cfg.fsck_uid()),
            Duration::from_secs(self.cfg.fsck_timeout_s),
        );
        let t0 = Instant::now();
        let r = tokio::task::spawn_blocking(move || storage::fsck_clone(&bin, &upper, policy, to))
            .await
            .map_err(|e| Fail::Internal(e.to_string()))?;
        self.fsck.record(&r);
        let ms = t0.elapsed().as_millis();
        let changed = || Fail::Conflict(format!("sandbox {id} changed during its e2fsck"));
        let e = match r {
            Ok(run) => {
                self.forget_fsck_timeout(id);
                let alloc = dormant_upper_allocated(&self.cfg, id);
                if !self.db().fsck_passed(id, alloc).map_err(internal)? {
                    return Err(changed());
                }
                eprintln!(
                    "home-sandboxd: {id}: e2fsck ({why}) exited {} in {ms} ms: needs_fsck cleared",
                    run.code
                );
                return Ok(());
            }
            Err(e) => e,
        };
        let last = match e {
            storage::FsckError::Uncorrected(_) => true,
            storage::FsckError::TimedOut(_) => !self.fsck_timeouts().insert(id.to_string()),
            storage::FsckError::Host(_) => false,
        };
        // Only an ephemeral sandbox ends here; `needs_fsck` stays set in every case.
        let failed = (last && !row.persistent).then(|| format!("upper filesystem corrupt ({why}): {e}"));
        eprintln!(
            "home-sandboxd: {id}: e2fsck ({why}) failed in {ms} ms: {e}: upper kept, {}",
            match (&failed, last) {
                (Some(_), _) => "sandbox failed",
                (None, true) => "needs_fsck set",
                (None, false) => "needs_fsck set, the next resume tries again",
            }
        );
        if !self.db().fsck_failed(id, failed.as_deref()).map_err(internal)? {
            return Err(changed());
        }
        Err(match failed {
            Some(msg) => {
                self.forget_fsck_timeout(id);
                coded(409, "snapshot_expired", msg)
            }
            None if last => coded(409, ERR_UPPER_CORRUPT, e.to_string()),
            None => Fail::Capacity(format!(
                "the disk check of sandbox {id} did not complete, try again: {e}"
            )),
        })
    }

    /// `PATCH /v1/sandboxes/{id}`: change a sandbox's persistence, name, labels and TTL; returns the updated row.
    /// Unknown or destroyed: `404`; `failed`: `409`. Becoming persistent (`false -> true`, under the sandbox lock and
    /// [`Self::base_lock`]) must fit the persistent ceiling (`507 persistent_quota_exceeded`; a live upper at its cap,
    /// a dormant one at what it allocates) and pins the base it booted on into `.store`. Its existing upper stays as it
    /// was made: a journal-less one (created up to v1.0.1) is repaired by `e2fsck -p -f` after any unclean stop
    /// (`needs_fsck`) all the same. Becoming ephemeral (`true -> false`) makes it reapable, evictable and deletable
    /// without `force` again; its pin is released with it (the store's GC counts persistent rows only).
    pub async fn update(&self, id: &str, p: PatchReq) -> Result<Row, Fail> {
        Self::check_id(id)?;
        if let Some(Some(n)) = &p.name {
            Self::check_name(n)?;
        }
        if let Some(l) = &p.labels {
            storage::valid_labels(l).map_err(|m| coded(400, ERR_INVALID_INPUT, m))?;
        }
        if let Some(Some(t)) = p.ttl_s {
            if !(60..=86_400).contains(&t) {
                return Err(coded(
                    400,
                    ERR_INVALID_INPUT,
                    format!("ttl_s={t} is out of range 60..=86400"),
                ));
            }
        }
        self.get(id)?; // unknown ids never get a lock entry
        let _g = self.lock_sandbox(id).await;
        let row = self.get(id)?;
        Self::within(p.selector.as_ref(), &row)?;
        if let Some(sel) = &p.selector {
            if p.labels
                .as_ref()
                .is_some_and(|l| !crate::auth::labels_match(sel, l))
            {
                return Err(coded(
                    403,
                    ERR_FORBIDDEN,
                    "labels must keep every key=value of this token's label selector",
                ));
            }
        }
        if row.state == "failed" {
            return Err(Fail::Conflict(format!(
                "sandbox {id} is failed: only DELETE applies"
            )));
        }
        let meta = crate::db::Meta {
            persistent: p.persistent.unwrap_or(row.persistent),
            name: p.name.clone().unwrap_or_else(|| row.name.clone()),
            labels: p.labels.clone().unwrap_or_else(|| row.labels.clone()),
            ttl_s: match p.ttl_s {
                Some(t) => t.map(|t| t as i64),
                None => row.ttl_s,
            },
        };
        if let Some(n) = meta.name.as_deref().filter(|n| row.name.as_deref() != Some(*n)) {
            if self
                .db()
                .id_by_name(n)
                .map_err(internal)?
                .is_some_and(|other| other != id)
            {
                return Err(name_taken(n));
            }
        }
        let mut _base_guard = None;
        if meta.persistent && !row.persistent {
            _base_guard = Some(self.base_lock.clone().lock_owned().await);
            let total = self.disk_now().await.map_err(Fail::Capacity)?.total_bytes;
            let allocated = self.upper_allocations()?;
            let cap = u64::from(row.disk_gib) * GIB;
            let add = if ACTIVE_STATES.contains(&row.state.as_str()) {
                cap
            } else {
                allocated
                    .get(id)
                    .copied()
                    .or(row.upper_alloc_bytes)
                    .unwrap_or(cap)
            };
            self.check_persistent_quota(&self.db(), total, &allocated, add, None)?;
            self.pin_row_base(&row).await?;
        }
        match self.db().update_meta(id, &meta) {
            Ok(true) => {}
            Ok(false) => return Err(Fail::Conflict(format!("sandbox {id} changed during the update"))),
            Err(e) if e.starts_with(crate::db::NAME_CONFLICT) => {
                return Err(name_taken(meta.name.as_deref().unwrap_or_default()))
            }
            Err(e) => return Err(Fail::Internal(e)),
        }
        if meta.persistent != row.persistent {
            eprintln!(
                "home-sandboxd: {id}: now {}",
                if meta.persistent {
                    "persistent (base pinned)"
                } else {
                    "ephemeral"
                }
            );
        }
        self.get(id)
    }

    /// OSS Phase 2 clean `SIGTERM` (after [`Self::begin_shutdown`]): every `running` persistent sandbox is shut down
    /// in parallel, all within `SBX_SHUTDOWN_GRACE_S`. Each takes its sandbox lock, goes `stopping`, asks its guest to
    /// sync and power off, and waits for its VMM. One whose VMM exits on its own in time is torn down `stopped` with
    /// `needs_fsck = 0`; one that does not (or was `starting`, or whose VMM died of a signal) is left as it is: systemd
    /// kills its VMM, and the next startup reconcile makes it `stopped` with `needs_fsck = 1` (`failed` when its first
    /// boot never finished). Ephemeral sandboxes are never waited for.
    pub async fn graceful_shutdown_persistent(self: &Arc<Self>) -> ShutdownReport {
        let ids = match self.db().running_persistent() {
            Ok(ids) => ids,
            Err(e) => {
                eprintln!("home-sandboxd: shutdown: listing persistent sandboxes: {e}");
                return ShutdownReport::default();
            }
        };
        let mut rep = ShutdownReport::default();
        if ids.is_empty() {
            return rep;
        }
        let grace = Duration::from_secs(self.cfg.shutdown_grace_s);
        let deadline = tokio::time::Instant::now() + grace;
        eprintln!(
            "home-sandboxd: shutdown: stopping {} running persistent sandboxes cleanly (at most {} s)",
            ids.len(),
            grace.as_secs()
        );
        let tasks: Vec<_> = ids
            .into_iter()
            .map(|id| {
                let me = self.clone();
                tokio::spawn(async move {
                    let ok = tokio::time::timeout_at(deadline, me.shutdown_persistent_one(&id))
                        .await
                        .unwrap_or(false);
                    (id, ok)
                })
            })
            .collect();
        for t in tasks {
            if let Ok((id, ok)) = t.await {
                if ok {
                    rep.clean.push(id);
                } else {
                    rep.left.push(id);
                }
            }
        }
        eprintln!(
            "home-sandboxd: shutdown: {} persistent sandboxes stopped cleanly, {} left for the startup reconcile {:?}",
            rep.clean.len(),
            rep.left.len(),
            rep.left
        );
        rep
    }

    /// One sandbox of [`Self::graceful_shutdown_persistent`]; `true` when it ended `stopped` cleanly. Cancelled at the
    /// deadline at any await: everything before the teardown leaves the row live (`stopping`), and the teardown
    /// itself does not await.
    async fn shutdown_persistent_one(&self, id: &str) -> bool {
        let _g = self.lock_sandbox(id).await;
        let row = match self.db().get(id) {
            Ok(Some(r)) if r.state == "running" && r.persistent => r,
            _ => return false,
        };
        let rx = self
            .procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .map(|p| p.exited.clone());
        let Some(mut rx) = rx else { return false };
        if self.db().set_state(id, "stopping").is_err() {
            return false;
        }
        let uds = storage::run_dir(&self.cfg, id).join("vsock.sock");
        if let Err(e) = vsock::shutdown(&uds).await {
            eprintln!("home-sandboxd: {id}: shutdown: {e}: left for the startup reconcile");
            return false;
        }
        if rx.wait_for(|v| *v).await.is_err() || !self.exited_cleanly(id) {
            return false;
        }
        self.teardown_and_reap_ex(&row, "stopped", false, Some(false), None)
            .await;
        true
    }

    /// OSS Phase 2 (Step 4 P1-2): `SIGTERM`/`SIGINT` (after [`Self::begin_shutdown`]) SIGKILLs every live VMM of a
    /// sandbox that is not persistent, now, and returns their ids (sorted). Under `KillMode=mixed` systemd signals only
    /// the daemon, so without this an ephemeral VMM would live until the daemon exits, and the `/exec`, `/sync` and
    /// `/export` streams it feeds would hold axum's graceful drain open until `TimeoutStopSec`. Nothing of them is worth
    /// waiting for: the next startup reconcile destroys every live ephemeral row anyway (their rows stay as they are:
    /// [`Self::on_exit`] leaves a VMM that dies during the shutdown alone). Persistent VMMs, and any whose row cannot
    /// be read, are left to [`Self::graceful_shutdown_persistent`] and, after the daemon exits, to systemd.
    pub fn kill_ephemeral_for_shutdown(&self) -> Vec<String> {
        let live: Vec<String> = self
            .procs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| !*p.exited.borrow())
            .map(|(id, _)| id.clone())
            .collect();
        let mut killed: Vec<String> = live
            .into_iter()
            .filter(|id| {
                // Bound first: a `matches!` on the call would keep the DB guard alive through the kill.
                let row = self.db().get(id);
                matches!(row, Ok(Some(r)) if !r.persistent && ACTIVE_STATES.contains(&r.state.as_str()))
            })
            .collect();
        killed.sort();
        for id in &killed {
            self.backend.kill(id);
        }
        if !killed.is_empty() {
            eprintln!(
                "home-sandboxd: shutdown: killed {} ephemeral VMMs (the startup reconcile destroys them) {killed:?}",
                killed.len()
            );
        }
        killed
    }
}

/// OSS Phase 2 (Step 4 round 2 M2): a persistent sandbox whose first boot never finished (`started_at` is set only by
/// a finished first boot or a resume, and nothing clears it). Whatever ends its VMM before then makes it `failed`,
/// never `stopped`: a warm create restores straight into its upper, so a cut restore can leave a partial upper that
/// `e2fsck -p` passes, and a fresh one may have no upper yet. It holds no user data. One rule with the startup
/// reconcile ([`crate::reconcile::FIRST_BOOT_UNFINISHED`]).
fn first_boot_unfinished(row: &Row) -> bool {
    row.persistent && row.started_at.is_none()
}
