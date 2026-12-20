#!/bin/bash
# build-vmlinux.sh: reproducible Docker-ready Firecracker guest kernel (Linux 6.18.67 on Firecracker v1.18.0's
# microvm-kernel-ci-x86_64-6.18.config + kernel/docker-sandbox.fragment.config). Heavy: run it on a disposable build box or CI.
#
#   kernel/build-vmlinux.sh [--out DIR] [--jobs N]     builds inside a pinned ubuntu:24.04 container (docker)
#   kernel/build-vmlinux.sh --in-container ...          the build itself (what the container runs)
#   kernel/build-vmlinux.sh --config-only ...           stop after olddefconfig + check-kconfig (no compile)
#
# Output in DIR (default kernel/out, git-ignored): vmlinux-6.18.67-fc1.18, config-6.18.67-fc1.18, SHA256SUMS.
# Every download is checked against host/versions-phase2.env before it is used.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
# shellcheck source=../host/versions-phase2.env
. "$REPO/host/versions-phase2.env"
OUT=$REPO/kernel/out
JOBS=$(nproc 2>/dev/null || echo 4)
IN_CONTAINER=0
CONFIG_ONLY=0
log() { printf 'build-vmlinux: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --out) OUT=$(realpath -m "$2"); shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --in-container) IN_CONTAINER=1; shift ;;
    --config-only) CONFIG_ONLY=1; shift ;;
    -h | --help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
case $JOBS in '' | *[!0-9]*) die "--jobs must be a number" ;; esac

fetch() { # fetch URL SHA256 DEST: download once into the cache, refuse a checksum mismatch
  local url=$1 sum=$2 dest=$3
  if [ -f "$dest" ] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
  log "downloading $url"
  curl -fsSL --retry 3 -o "$dest.part" "$url"
  echo "$sum  $dest.part" | sha256sum -c --status || { rm -f "$dest.part"; die "sha256 mismatch for $url"; }
  mv "$dest.part" "$dest"
}

if [ "$IN_CONTAINER" = 0 ]; then
  command -v docker >/dev/null || die "docker is required (or run --in-container inside an Ubuntu 24.04 build env)"
  mkdir -p "$OUT"
  extra=()
  [ "$CONFIG_ONLY" = 1 ] && extra+=(--config-only)
  log "building in $BUILD_IMAGE with $JOBS jobs -> $OUT"
  docker run --rm \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$REPO:/src:ro" -v "$OUT:/out" \
    "$BUILD_IMAGE" bash -c '
      set -e
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq >/dev/null
      apt-get install -y -qq --no-install-recommends build-essential flex bison bc libelf-dev libssl-dev \
        xz-utils curl ca-certificates python3 cpio dwarves >/dev/null
      /src/kernel/build-vmlinux.sh --in-container --out /out --jobs "$0" "${@}"
      chown -R "$HOST_UID:$HOST_GID" /out' "$JOBS" "${extra[@]}"
  exit 0
fi

# ---- the build (inside the container) ----
mkdir -p "$OUT/cache"
SRC=$OUT/src/linux-$LINUX_VERSION
fetch "$LINUX_URL" "$LINUX_SHA256" "$OUT/cache/linux-$LINUX_VERSION.tar.xz"
fetch "$FC_KCONFIG_URL" "$FC_KCONFIG_SHA256" "$OUT/cache/microvm-kernel-ci-x86_64-6.18.config"
rm -rf "$OUT/src"
mkdir -p "$OUT/src"
log "extracting linux-$LINUX_VERSION"
tar -xJf "$OUT/cache/linux-$LINUX_VERSION.tar.xz" -C "$OUT/src"
cd "$SRC"
# Reproducible metadata: no host name, user or wall clock in the image.
export KBUILD_BUILD_USER=home-sandbox KBUILD_BUILD_HOST=build KBUILD_BUILD_TIMESTAMP="2026-12-06 00:00:00 UTC"
export KBUILD_BUILD_VERSION=1 LOCALVERSION=
cp "$OUT/cache/microvm-kernel-ci-x86_64-6.18.config" .config
./scripts/kconfig/merge_config.sh -m .config "$REPO/kernel/docker-sandbox.fragment.config" >/dev/null
make ARCH=x86_64 olddefconfig >/dev/null
# Fail before spending CPU on a kernel that would not pass.
python3 "$REPO/kernel/check-kconfig.py" --fragment "$REPO/kernel/docker-sandbox.fragment.config" .config
cp .config "$OUT/config-$LINUX_VERSION-fc1.18"
if [ "$CONFIG_ONLY" = 1 ]; then log "config only: $OUT/config-$LINUX_VERSION-fc1.18"; exit 0; fi
log "make -j$JOBS vmlinux"
make ARCH=x86_64 -j"$JOBS" vmlinux >"$OUT/build.log" 2>&1 || { tail -50 "$OUT/build.log" >&2; die "kernel build failed"; }
python3 "$REPO/kernel/check-kconfig.py" --fragment "$REPO/kernel/docker-sandbox.fragment.config" .config
cp vmlinux "$OUT/$VMLINUX_NAME"
cd "$OUT"
sha256sum "$VMLINUX_NAME" "config-$LINUX_VERSION-fc1.18" >SHA256SUMS
rm -rf "$OUT/src"
log "done:"
cat SHA256SUMS >&2
