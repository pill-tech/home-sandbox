#!/bin/bash
# install-zot.sh: idempotent install of the Home Sandbox v2 OCI pull-through cache (zot v2.1.24, full binary).
#
#   install-zot.sh [--binary FILE]   download (or use FILE), verify the pinned sha256, install /usr/local/bin/zot,
#                                    create the unprivileged home-sandbox-oci user, own Phase 1's
#                                    /srv/sandbox/@oci-cache subvolume (0750; on a live host it must already be
#                                    a Btrfs subvolume) and cap it with a Btrfs simple-quota qgroup limit of
#                                    OCI_CACHE_MAX_GB, the empty 0555 root:root mountpoint stub
#                                    /var/lib/home-sandbox-oci/cache (zot's @-free view of @oci-cache, bind-mounted
#                                    in home-sandbox-oci-cache.service only), the config renderer, the prune
#                                    script and the units
#   install-zot.sh --check           verify; change nothing
#   install-zot.sh --dry-run         print what would change
#   --root DIR                       lay files out under DIR (tests); no useradd, no systemctl
#   --enable                         also enable + start home-sandbox-oci-cache.service and the prune timer
set -euo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
# shellcheck source=../versions-phase2.env
. "$REPO/host/versions-phase2.env"
OCI_USER=home-sandbox-oci
R=""
MODE=install
DRY=0
ENABLE=0
BINARY=""
log() { printf 'install-zot: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
run() {
  if [ "$DRY" = 1 ]; then printf 'DRY-RUN:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; return 0; fi
  "$@"
}

while [ $# -gt 0 ]; do
  case $1 in
    --check) MODE=check; shift ;;
    --dry-run) DRY=1; shift ;;
    --enable) ENABLE=1; shift ;;
    --root) R=$(realpath -m "$2"); shift 2 ;;
    --binary) BINARY=$2; shift 2 ;;
    -h | --help) sed -n '2,15p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "$R" ] || [ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || [ "$MODE" = check ] || die "run as root (or --root DIR / --dry-run)"

ZOT=$R/usr/local/bin/zot
POOL=$R/srv/sandbox
CACHE=$POOL/@oci-cache
# zot's rootDirectory: '@' breaks its regclient ocidir:// references, so home-sandbox-oci-cache.service
# bind-mounts $CACHE here (BindPaths=, its own mount namespace). On the host this stays an empty 0555 root:root
# stub: the mode blocks non-root writers (root can still write through it), and check_stub / acceptance Check 1
# verify it stays empty.
ZOT_ROOT=/var/lib/home-sandbox-oci/cache
STUB_PARENT=$R/var/lib/home-sandbox-oci
MOUNT_STUB=$R$ZOT_ROOT
ZOT_CONFIG=$R/etc/home-sandbox/zot/config.json
ENVF=$R/etc/home-sandbox/oci-cache.env
UNITS=(home-sandbox-oci-cache.service home-sandbox-oci-prune.service home-sandbox-oci-prune.timer)

check_stub() { # the BindPaths= mountpoint stub on the host, and the rendered config pointing zot at it
  local rc=0 rd
  if [ -L "$MOUNT_STUB" ] || [ ! -d "$MOUNT_STUB" ]; then
    log "$MOUNT_STUB is missing or not a plain directory (the BindPaths= mountpoint stub)"; rc=1
  else
    [ "$(stat -c %a "$MOUNT_STUB")" = 555 ] || { log "$MOUNT_STUB is $(stat -c %a "$MOUNT_STUB"), want 0555"; rc=1; }
    [ -z "$(ls -A "$MOUNT_STUB")" ] || { log "$MOUNT_STUB is not empty on the host (writes that missed the bind mount?)"; rc=1; }
    if [ -z "$R" ]; then
      [ "$(stat -c %U:%G "$MOUNT_STUB")" = root:root ] || { log "$MOUNT_STUB is not owned by root:root"; rc=1; }
    fi
  fi
  if [ -L "$STUB_PARENT" ] || [ ! -d "$STUB_PARENT" ] || [ "$(stat -c %a "$STUB_PARENT")" != 755 ]; then
    log "$STUB_PARENT must be a plain 0755 directory"; rc=1
  elif [ -z "$R" ] && [ "$(stat -c %U:%G "$STUB_PARENT")" != root:root ]; then
    log "$STUB_PARENT is not owned by root:root"; rc=1
  fi
  if [ -z "$R" ] && [ ! -f "$ZOT_CONFIG" ]; then
    log "$ZOT_CONFIG is missing"; rc=1
  elif [ -f "$ZOT_CONFIG" ]; then
    rd=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["storage"]["rootDirectory"])' "$ZOT_CONFIG" 2>/dev/null || true)
    [ "$rd" = "$ZOT_ROOT" ] || { log "$ZOT_CONFIG rootDirectory is '$rd', want $ZOT_ROOT"; rc=1; }
  fi
  return $rc
}

check() {
  local rc=0
  if [ -x "$ZOT" ] && echo "$ZOT_SHA256  $ZOT" | sha256sum -c --status; then log "ok zot $ZOT_VERSION (sha256 pinned)"; else log "zot missing or not the pinned $ZOT_VERSION build"; rc=1; fi
  [ -d "$CACHE" ] || { log "missing $CACHE"; rc=1; }
  [ ! -d "$CACHE" ] || [ "$(stat -c %a "$CACHE")" = 750 ] || { log "$CACHE is not 0750"; rc=1; }
  if check_stub; then log "ok $MOUNT_STUB: empty 0555 root mountpoint stub, zot rootDirectory $ZOT_ROOT"; else rc=1; fi
  for f in usr/local/sbin/home-sandbox-zot-config usr/local/sbin/home-sandbox-oci-prune; do
    [ -x "$R/$f" ] || { log "missing $R/$f"; rc=1; }
  done
  for u in "${UNITS[@]}"; do cmp -s "$REPO/host/systemd/$u" "$R/etc/systemd/system/$u" || { log "unit $u differs or is missing"; rc=1; }; done
  if [ -z "$R" ]; then
    id "$OCI_USER" >/dev/null 2>&1 || { log "user $OCI_USER missing"; rc=1; }
    [ ! -d "$CACHE" ] || [ "$(stat -c %U "$CACHE")" = "$OCI_USER" ] || { log "$CACHE is not owned by $OCI_USER"; rc=1; }
    btrfs subvolume show "$CACHE" >/dev/null 2>&1 || { log "$CACHE is not a Btrfs subvolume"; rc=1; }
    local lim gb
    lim=$(qgroup_limit)
    gb=$(max_gb)
    if [ "$lim" = "$((gb * 1024 * 1024 * 1024))" ]; then log "ok $CACHE qgroup limit $gb GiB"; else log "$CACHE qgroup limit is '${lim:-none}', want $gb GiB"; rc=1; fi
    # #36 m2: the limit is only cheap and reflink-friendly under simple quotas; full qgroups would rescan.
    local mode
    mode=$(quota_mode)
    if [ "$mode" = squota ]; then log "ok Btrfs quota mode squota on $POOL"; else log "Btrfs quota mode on $POOL is '${mode:-off}', want squota"; rc=1; fi
  fi
  return $rc
}

quota_mode() { # the kernel's quota mode of the pool: squota, qgroup, or empty when quotas are off
  local uuid
  uuid=$(btrfs filesystem show "$POOL" 2>/dev/null | awk '/uuid:/ {print $NF; exit}')
  [ -n "$uuid" ] && [ -r "/sys/fs/btrfs/$uuid/qgroups/mode" ] && cat "/sys/fs/btrfs/$uuid/qgroups/mode"
  return 0
}

max_gb() { # OCI_CACHE_MAX_GB from oci-cache.env (default 50: the Phase 5 thread tier's SBX_OCI_CACHE_RESERVE_GIB)
  local v
  v=$(sed -n 's/^OCI_CACHE_MAX_GB=//p' "$ENVF" 2>/dev/null | tr -d '" ' | tail -1)
  case $v in '' | *[!0-9]*) echo 50 ;; *) echo "$v" ;; esac
}

qgroup_limit() { # max_referenced in bytes of the cache subvolume's level-0 qgroup (empty when quotas are off)
  local sid uuid f
  sid=$(btrfs subvolume show "$CACHE" 2>/dev/null | awk '/Subvolume ID:/ {print $3}')
  [ -n "$sid" ] || return 0
  # The kernel's own view (sysfs) first: older btrfs-progs may not parse simple-quota status.
  uuid=$(btrfs filesystem show "$POOL" 2>/dev/null | awk '/uuid:/ {print $NF; exit}')
  f=/sys/fs/btrfs/$uuid/qgroups/0_$sid/max_referenced
  if [ -n "$uuid" ] && [ -r "$f" ]; then cat "$f"; return 0; fi
  btrfs qgroup show -re --raw "$POOL" 2>/dev/null | awk -v q="0/$sid" '$1 == q {print $4}'
}

# Hard cap on the cache (P2-3): Btrfs simple quotas (kernel >= 6.7; cheap, no rescan, reflink-friendly),
# then a referenced-bytes limit on @oci-cache. noble's btrfs-progs 6.6 has no `quota enable --simple`, so
# fall back to the BTRFS_IOC_QUOTA_CTL ioctl with BTRFS_QUOTA_CTL_ENABLE_SIMPLE_QUOTA (cmd 4).
enable_squota() {
  if btrfs quota enable --help 2>&1 | grep -q -- '--simple'; then
    run btrfs quota enable --simple "$POOL"
  elif [ "$DRY" = 1 ]; then
    log "would enable Btrfs simple quotas on $POOL (ioctl)"
  else
    python3 - "$POOL" <<'PY'
import fcntl, os, struct, sys
BTRFS_IOC_QUOTA_CTL = 0xC0109428  # _IOWR(0x94, 40, struct btrfs_ioctl_quota_ctl_args {u64 cmd, status})
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
try:
    fcntl.ioctl(fd, BTRFS_IOC_QUOTA_CTL, bytearray(struct.pack("=QQ", 4, 0)))
finally:
    os.close(fd)
PY
  fi
  if ! run btrfs qgroup limit "$(max_gb)G" "$CACHE"; then
    log "btrfs qgroup limit failed; setting the limit through BTRFS_IOC_QGROUP_LIMIT"
    python3 - "$CACHE" "$(($(max_gb) * 1024 * 1024 * 1024))" <<'PY'
import fcntl, os, struct, sys
BTRFS_IOC_QGROUP_LIMIT = 0x8030942B  # _IOR(0x94, 43, struct btrfs_ioctl_qgroup_limit_args), 48 bytes
# qgroupid 0 = the subvolume the fd is on; flags BTRFS_QGROUP_LIMIT_MAX_RFER (1); max_rfer in bytes.
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
try:
    fcntl.ioctl(fd, BTRFS_IOC_QGROUP_LIMIT, bytearray(struct.pack("=QQQQQQ", 0, 1, int(sys.argv[2]), 0, 0, 0)))
finally:
    os.close(fd)
PY
  fi
}

if [ "$MODE" = check ]; then
  if check; then log "check: OK"; exit 0; else log "check: FAIL"; exit 1; fi
fi

# Preflight, before any change: the BindPaths= mountpoint stub is never a symlink (systemd follows a symlinked
# destination when it sets up the bind, so the mount would land wherever the link points), never holds files (the
# bind mount would hide them, and they would sit on /) and is never already a mountpoint on the host.
for d in "$STUB_PARENT" "$MOUNT_STUB"; do
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then die "$d exists and is not a plain directory; refusing"; fi
done
if [ -d "$MOUNT_STUB" ] && [ -n "$(ls -A "$MOUNT_STUB")" ]; then
  die "$MOUNT_STUB is not empty on the host; refusing to hide its contents behind the bind mount (move them away first)"
fi
if [ -z "$R" ] && mountpoint -q "$MOUNT_STUB"; then die "$MOUNT_STUB is already a mountpoint on the host; refusing"; fi

if [ -z "$R" ] && ! id "$OCI_USER" >/dev/null 2>&1; then
  run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$OCI_USER"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if ! { [ -x "$ZOT" ] && echo "$ZOT_SHA256  $ZOT" | sha256sum -c --status; }; then
  if [ -n "$BINARY" ]; then cp "$BINARY" "$tmp/zot"
  elif [ "$DRY" = 1 ]; then log "would download $ZOT_URL"
  else log "downloading $ZOT_URL"; curl -fsSL --retry 3 -o "$tmp/zot" "$ZOT_URL"; fi
  if [ -f "$tmp/zot" ]; then
    echo "$ZOT_SHA256  $tmp/zot" | sha256sum -c --status || die "sha256 mismatch for zot (want $ZOT_SHA256)"
    run install -D -m 0755 "$tmp/zot" "$ZOT"
    log "installed zot $ZOT_VERSION"
  fi
fi

if [ -z "$R" ]; then
  # Phase 1 created @oci-cache; a plain directory would escape the qgroup cap and Phase 3 snapshots.
  btrfs subvolume show "$CACHE" >/dev/null 2>&1 ||
    die "$CACHE is not a Btrfs subvolume (Phase 1 creates it); refusing to create a plain directory"
fi
run install -d -m 0750 "$CACHE"
[ -n "$R" ] || run chown "$OCI_USER:$OCI_USER" "$CACHE"
# The BindPaths= mountpoint stub, created with its final modes (preflight above). 0555 root:root keeps non-root
# writers out; it does not stop root, which is why --check and Check 1 assert the host stub is still empty.
own=()
[ -n "$R" ] || own=(-o root -g root)
run install -d -m 0755 ${own[@]+"${own[@]}"} "$STUB_PARENT"
run install -d -m 0555 ${own[@]+"${own[@]}"} "$MOUNT_STUB"
run install -d -m 0755 "$R/etc/home-sandbox/zot"
run install -D -m 0755 "$HERE/render-zot-config.py" "$R/usr/local/sbin/home-sandbox-zot-config"
run install -D -m 0755 "$HERE/prune-oci-cache.sh" "$R/usr/local/sbin/home-sandbox-oci-prune"
if [ ! -f "$R/etc/home-sandbox/oci-cache.env" ]; then
  run install -D -m 0644 /dev/stdin "$R/etc/home-sandbox/oci-cache.env" <<'ENV'
# home-sandbox-oci-prune: size cap of /srv/sandbox/@oci-cache (also its Btrfs qgroup limit) and the pool
# free-space floor for emergency eviction. OCI_CACHE_MAX_GB must equal home-sandboxd's SBX_OCI_CACHE_RESERVE_GIB
# (50 on the Phase 5 thread tier: heavy Docker builds run on a separate build pool).
OCI_CACHE_MAX_GB=50
OCI_CACHE_POOL_MIN_FREE_PCT=15
ENV
fi
for u in "${UNITS[@]}"; do run install -D -m 0644 "$REPO/host/systemd/$u" "$R/etc/systemd/system/$u"; done
if [ -z "$R" ]; then
  enable_squota
  run /usr/local/sbin/home-sandbox-zot-config --out /etc/home-sandbox/zot/config.json --zot "$ZOT"
  run systemctl daemon-reload
  if [ "$ENABLE" = 1 ]; then
    run systemctl enable --now home-sandbox-oci-cache.service home-sandbox-oci-prune.timer
  fi
fi
[ "$DRY" = 1 ] || check || die "post-install check failed"
log "done"
