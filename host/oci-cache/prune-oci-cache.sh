#!/bin/bash
# prune-oci-cache.sh: keep the zot pull-through cache under its size cap and the pool above its free floor.
#
#   prune-oci-cache.sh [--dry-run] [--no-restart] [--root-dir DIR] [--pool DIR] [--env FILE]
#
# A pull-through cache can always refill, so eviction removes whole repositories, least recently used first
# (newest mtime inside the repo), with zot stopped so nothing is half-written. Settings (/etc/home-sandbox/oci-cache.env):
#   OCI_CACHE_MAX_GB=50                evict down to 90% of this when the cache is larger (= SBX_OCI_CACHE_RESERVE_GIB)
#   OCI_CACHE_POOL_MIN_FREE_PCT=15     evict (oldest first) while the pool has less free space than this
# After an eviction zot's dedupe cache index (cache.db) is dropped; zot rebuilds it on start.
set -euo pipefail

ROOT=/srv/sandbox/@oci-cache
POOL=/srv/sandbox
ENV_FILE=/etc/home-sandbox/oci-cache.env
UNIT=home-sandbox-oci-cache.service
DRY=0
RESTART=1
log() { printf 'oci-prune: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --dry-run) DRY=1; shift ;;
    --no-restart) RESTART=0; shift ;;
    --root-dir) ROOT=$2; shift 2 ;;
    --pool) POOL=$2; shift 2 ;;
    --env) ENV_FILE=$2; shift 2 ;;
    -h | --help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done

OCI_CACHE_MAX_GB=50
OCI_CACHE_POOL_MIN_FREE_PCT=15
if [ -f "$ENV_FILE" ]; then
  while IFS='=' read -r k v; do
    case $k in
      OCI_CACHE_MAX_GB | OCI_CACHE_POOL_MIN_FREE_PCT) v=${v%%#*}; v=${v//[[:space:]\"]/}; printf -v "$k" '%s' "$v" ;;
      '' | \#*) ;;
      *) die "$ENV_FILE: unknown setting $k" ;;
    esac
  done <"$ENV_FILE"
fi
case $OCI_CACHE_MAX_GB in '' | *[!0-9]*) die "OCI_CACHE_MAX_GB must be a whole number" ;; esac
case $OCI_CACHE_POOL_MIN_FREE_PCT in '' | *[!0-9]*) die "OCI_CACHE_POOL_MIN_FREE_PCT must be a whole number" ;; esac
# Tests may set PRUNE_MAX_BYTES to work in bytes instead of GB.
MAX=${PRUNE_MAX_BYTES:-$((OCI_CACHE_MAX_GB * 1024 * 1024 * 1024))}
TARGET=$((MAX * 9 / 10))
[ -d "$ROOT" ] || { log "$ROOT does not exist; nothing to do"; exit 0; }
case $(realpath "$ROOT") in / | /srv | /srv/sandbox | /srv/sandbox/@vms | /srv/sandbox/@bases) die "refusing to prune $ROOT" ;; esac

used() { du -s --block-size=1 "$ROOT" 2>/dev/null | cut -f1; }
free_pct() { df --output=avail,size -B1 "$POOL" | awk 'NR==2 { printf "%d", $1 * 100 / $2 }'; }

# Repositories (any directory holding an OCI index.json), least recently used first.
repos() {
  find "$ROOT" -name index.json -not -path '*/_*' -printf '%h\n' 2>/dev/null | sort -u | while read -r d; do
    printf '%s\t%s\n' "$(find "$d" -printf '%T@\n' | sort -n | tail -1)" "$d"
  done | sort -n | cut -f2
}

u=$(used); f=$(free_pct)
log "cache $u bytes (cap $MAX), pool free ${f}% (floor ${OCI_CACHE_POOL_MIN_FREE_PCT}%)"
if [ "$u" -le "$MAX" ] && [ "$f" -ge "$OCI_CACHE_POOL_MIN_FREE_PCT" ]; then log "within limits"; exit 0; fi

stopped=0
if [ "$DRY" = 0 ] && [ "$RESTART" = 1 ] && systemctl is-active --quiet "$UNIT" 2>/dev/null; then
  systemctl stop "$UNIT"; stopped=1
fi
trap '[ "$stopped" = 0 ] || systemctl start "$UNIT"' EXIT
evicted=0
while read -r repo; do
  [ -n "$repo" ] || continue
  u=$(used); f=$(free_pct)
  if [ "$u" -le "$TARGET" ] && [ "$f" -ge "$OCI_CACHE_POOL_MIN_FREE_PCT" ]; then break; fi
  log "evicting ${repo#"$ROOT"/}"
  if [ "$DRY" = 0 ]; then rm -rf -- "$repo"; fi
  evicted=$((evicted + 1))
done < <(repos)
if [ "$evicted" -gt 0 ] && [ "$DRY" = 0 ]; then
  rm -f -- "$ROOT/cache.db"
  find "$ROOT" -mindepth 1 -type d -empty -delete 2>/dev/null || true
fi
log "evicted $evicted repositories; cache now $(used) bytes, pool free $(free_pct)%"
