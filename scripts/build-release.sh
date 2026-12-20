#!/bin/bash
# build-release.sh: assemble a checksummed Home Sandbox release directory (heavy: a build host or GitHub Actions).
#
#   scripts/build-release.sh --version vX.Y.Z --out DIR [--prebuilt-vmlinux FILE] [--prebuilt-bases DIR]
#                            [--prebuilt-bins DIR] [--prebuilt-iso FILE] [--skip-bases] [--skip-iso] [--native] [--sign]
#                            [--bins-only] [--release-repo OWNER/REPO] [--allow-unstamped] [--max-asset-mib N]
#   --version: a release (vX.Y.Z) must equal orchestrator/Cargo.toml's [workspace.package] version; a pre-release
#      (vX.Y.Z-pre: v0.0.0-ci, v1.1.0-rc1) may be any
#   --bins-only: steps 1-4 and 9 only (the binaries, their ELF gate and the tarball: CI's release-binary check)
#   --release-repo OWNER/REPO: the GitHub repository install.sh fetches releases from by default (default
#      $GITHUB_REPOSITORY), stamped into $OUT/install.sh and the tarball's install.sh. A full release without one fails
#      closed unless --allow-unstamped (a local test release: its install.sh then needs --release-base-url,
#      --offline-dir, --from-tarball or HSBX_RELEASE_REPO)
#   --max-asset-mib N: no release file may reach GitHub Releases' per-asset limit (2 GiB): a bare-metal ISO larger than
#      N MiB (default 1800, at most 1907; 0: never split, no size gate) ships as home-sandbox-baremetal-<ver>-amd64.iso.part-aa,
#      -ab, ... (N MiB each, `cat` them in order) plus home-sandbox-baremetal-<ver>-amd64.iso.sha256 (the whole ISO's
#      digest), and the build fails closed when any file in DIR is >= 2,000,000,000 bytes
#   HSBX_PRUNE_BUILD_CACHE=1 (a throwaway runner only): guest/build-oss-bases.sh --prune-build-cache
#
#   1. secret scan + the open-source hygiene gate (fail closed before anything is built), and the site-identifier
#      check over every file the tarball and the bare-metal ISO ship
#   2. release binaries: every bin target of the workspace except the guest agent and the site-only bridge, built for
#      x86_64-unknown-linux-gnu inside a glibc 2.34 container (--native: on this host), hsbx and sbx-guest-agent also
#      as static x86_64-unknown-linux-musl (the tarball's hsbx is the static one)
#   3. every glibc binary needs at most GLIBC_2.34; hsbx and sbx-guest-agent are static
#   4. home-sandbox-<ver>-linux-x86_64.tar.gz (deterministic: sorted, mtime 0, owner 0): bin/, libexec/ (the egress
#      scripts), installer/ (install.sh, uninstall.sh, systemd/), api/openapi.yaml, LICENSE-*, NOTICE
#   5. firecracker-<FIRECRACKER_VERSION>-x86_64 from the pinned, checksummed upstream tarball
#   6. vmlinux-<LINUX_VERSION>-fc1.18: kernel/build-vmlinux.sh, or --prebuilt-vmlinux FILE (checked by name and by
#      the SHA256SUMS beside it, which must list it)
#   7. base.erofs dev.erofs docker.erofs bases.tsv: guest/build-oss-bases.sh, or --prebuilt-bases DIR (its SHA256SUMS
#      must list all three bases and is re-checked; bases.tsv must agree with it); --skip-bases leaves them out
#   8. home-sandbox-baremetal-<ver>-amd64.iso: installer/baremetal/build-iso.sh, or --prebuilt-iso FILE (its .sha256
#      beside it re-checked); --skip-iso leaves it out; larger than --max-asset-mib: split into .iso.part-* + .iso.sha256
#   9. SHA256SUMS over every top-level file (every .iso.part-* and the .iso.sha256 included), then `sha256sum -c
#      SHA256SUMS` in DIR and the per-asset size gate; --sign: cosign keyless SHA256SUMS.sig + SHA256SUMS.pem (needs an
#      OIDC identity, e.g. GitHub Actions' id-token)
# Each step's intermediate output under the work dir (kernel build, bases, ISO) is removed once it is in DIR.
set -euo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
# shellcheck source=../host/versions-phase2.env
. "$REPO/host/versions-phase2.env"
GLIBC_MAX=2.34
# glibc 2.34 userland for the gnu build (AlmaLinux 9, the Docker Official Image's multi-arch index, digest-pinned like
# every other build image); override with HSBX_GLIBC_IMAGE.
GLIBC_IMAGE=${HSBX_GLIBC_IMAGE:-almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047}
# The Rust toolchain inside it: the standalone, SHA-256-pinned installer (RUST_URL / RUST_SHA256), never rustup.
# shellcheck source=../guest/versions-oss-toolchains.env
. "$REPO/guest/versions-oss-toolchains.env"
# Binaries that never ship: the guest agent goes into the bases. Any other bin target that is not part of the
# release is named in .release-exclude-bins (one per line, absent in the public tree: every bin target ships).
NOT_SHIPPED="sbx-guest-agent"
if [ -f "$REPO/.release-exclude-bins" ]; then NOT_SHIPPED="$NOT_SHIPPED $(grep -v '^#' "$REPO/.release-exclude-bins" | tr '\n' ' ')"; fi
VERSION="" OUT="" PRE_VMLINUX="" PRE_BASES="" PRE_BINS="" PRE_ISO="" SKIP_BASES=0 SKIP_ISO=0 NATIVE=0 SIGN=0 BINS_ONLY=0
RELEASE_REPO=${GITHUB_REPOSITORY:-} ALLOW_UNSTAMPED=0 MAX_ASSET_MIB=1800
# GitHub Releases rejects an asset of 2 GiB or more; the gate stays a margin below it.
ASSET_CEILING=2000000000
# install.sh's one stamp line (P2-8): empty in the tree, OWNER/REPO in a release.
STAMP_SUFFIX="  # stamped by scripts/build-release.sh --release-repo"

# GitHub Releases' per-asset limit (tests/sh/test_release_assets.sh runs these two from this file):
#   split_release_asset DIR NAME MIB  DIR/NAME larger than MIB MiB: DIR/NAME.sha256 (`<sha256>  NAME`, the whole file),
#                                     DIR/NAME.part-aa, -ab, ... of MIB MiB each (0644; `cat` them in glob order), and
#                                     DIR/NAME removed; at most MIB MiB: left as it is
#   asset_size_gate DIR CEILING       fails when any top-level file in DIR is >= CEILING bytes, naming them
split_release_asset() {
  local dir=$1 name=$2 mib=$3 sha parts
  [ -f "$dir/$name" ] || { echo "split_release_asset: no $dir/$name" >&2; return 1; }
  [ "$mib" -gt 0 ] || { echo "split_release_asset: MIB must be > 0" >&2; return 1; }
  [ "$(stat -c %s "$dir/$name")" -gt "$((mib * 1048576))" ] || return 0
  [ -z "$(find "$dir" -maxdepth 1 -name "$name.part-*" -print -quit)" ] || { echo "split_release_asset: $dir already has $name.part-*" >&2; return 1; }
  sha=$(sha256sum "$dir/$name" | cut -d' ' -f1)
  printf '%s  %s\n' "$sha" "$name" >"$dir/$name.sha256"
  chmod 0644 "$dir/$name.sha256"
  split -b "${mib}m" -a 2 "$dir/$name" "$dir/$name.part-" || { echo "split_release_asset: split failed" >&2; return 1; }
  chmod 0644 "$dir/$name".part-*
  parts=("$dir/$name".part-*)
  if [ "${#parts[@]}" -lt 2 ] || [ "$(cat "${parts[@]}" | sha256sum | cut -d' ' -f1)" != "$sha" ]; then
    echo "split_release_asset: $name.part-* (${#parts[@]}) do not reassemble to $name" >&2
    rm -f "${parts[@]}" "$dir/$name.sha256"
    return 1
  fi
  rm -f "$dir/$name"
  echo "split_release_asset: $name split into ${#parts[@]} parts of <= $mib MiB (sha256 $sha in $name.sha256)" >&2
}

asset_size_gate() {
  local dir=$1 ceiling=$2 big
  big=$(find "$dir" -maxdepth 1 -type f -size +$((ceiling - 1))c -printf '%f (%s bytes) ')
  [ -z "$big" ] || { echo "asset_size_gate: >= $ceiling bytes: $big" >&2; return 1; }
}
log() { printf 'build-release: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --version) VERSION=$2; shift 2 ;;
    --out) OUT=$(realpath -m "$2"); shift 2 ;;
    --prebuilt-vmlinux) PRE_VMLINUX=$(realpath "$2"); shift 2 ;;
    --prebuilt-bases) PRE_BASES=$(realpath "$2"); shift 2 ;;
    --prebuilt-bins) PRE_BINS=$(realpath "$2"); shift 2 ;;
    --skip-bases) SKIP_BASES=1; shift ;;
    --skip-iso) SKIP_ISO=1; shift ;;
    --prebuilt-iso) PRE_ISO=$(realpath "$2"); shift 2 ;;
    --native) NATIVE=1; shift ;;
    --sign) SIGN=1; shift ;;
    --bins-only) BINS_ONLY=1; shift ;;
    --release-repo) RELEASE_REPO=$2; shift 2 ;;
    --allow-unstamped) ALLOW_UNSTAMPED=1; shift ;;
    --max-asset-mib) [ $# -ge 2 ] || die "--max-asset-mib needs a value"; MAX_ASSET_MIB=$2; shift 2 ;;
    -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
[[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "--version vX.Y.Z[-pre] is required"
# A release (no pre-release suffix) must be the version its binaries report: orchestrator/Cargo.toml's
# [workspace.package] version (home-sandboxd --version, hsbx --version, /v1/health, the User-Agents). Pre-release
# tags (v0.0.0-ci, v1.1.0-rc1) are builds of whatever the workspace is.
WS_VERSION=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\([^"]*\)"$/\1/p' "$REPO/orchestrator/Cargo.toml" | head -n 1)
[ -n "$WS_VERSION" ] || die "no [workspace.package] version in orchestrator/Cargo.toml"
case $VERSION in
  *-*) ;;
  *) [ "${VERSION#v}" = "$WS_VERSION" ] ||
    die "--version $VERSION is a release, but the workspace version is $WS_VERSION (orchestrator/Cargo.toml [workspace.package]): its binaries would report $WS_VERSION" ;;
esac
[ -n "$OUT" ] || die "--out DIR is required"
[[ $MAX_ASSET_MIB =~ ^(0|[1-9][0-9]{0,3})$ ]] || die "--max-asset-mib must be a whole number of MiB (got $MAX_ASSET_MIB)"
# A part of N MiB must itself stay under the ceiling: 1907 MiB = 1,999,634,432 bytes.
[ "$((MAX_ASSET_MIB * 1048576))" -lt "$ASSET_CEILING" ] || die "--max-asset-mib $MAX_ASSET_MIB: a part would be >= $ASSET_CEILING bytes (at most 1907)"
PRUNE_BUILD_CACHE=${HSBX_PRUNE_BUILD_CACHE:-0}
case $PRUNE_BUILD_CACHE in 0 | 1) ;; *) die "HSBX_PRUNE_BUILD_CACHE must be 0 or 1 (got $PRUNE_BUILD_CACHE)" ;; esac
if [ -n "$RELEASE_REPO" ]; then
  [[ $RELEASE_REPO =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$ ]] || die "--release-repo must be OWNER/REPO (got $RELEASE_REPO)"
  case ${RELEASE_REPO#*/} in . | ..) die "--release-repo must be OWNER/REPO (got $RELEASE_REPO)" ;; esac
elif [ "$BINS_ONLY" = 0 ] && [ "$ALLOW_UNSTAMPED" = 0 ]; then
  die "no --release-repo (and no GITHUB_REPOSITORY): a release's install.sh must name where it comes from (--allow-unstamped for a local test release)"
fi
case $OUT in "$REPO" | "$REPO"/orchestrator* | /) die "--out must be a separate directory" ;; esac
mkdir -p "$OUT"
[ -z "$(ls -A "$OUT")" ] || die "--out $OUT is not empty"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$REPO"

log "1/9 secret scan + hygiene"
mapfile -t -d '' FILES < <(git ls-files -z -co --exclude-standard)
[ "${#FILES[@]}" -gt 0 ] || die "git ls-files listed nothing"
python3 -I scripts/lib/secret_scan.py "${FILES[@]}" >/dev/null || die "secret scan failed"
python3 -I scripts/lib/oss_hygiene.py --core-check >/dev/null || die "oss hygiene failed (--core-check)"
# Every source file a release ships (the tarball's libexec/ and installer/, the API, the bare-metal ISO's installer, and
# what the bases bake in: guest init, base configs, the Docker mirror config, the pins) carries no site identifier.
SHIPPED=(host/netns/sandbox-egress.sh host/netns/sbx_render.py host/netns/dns-resolver.sh installer/host
  installer/baremetal api/openapi.yaml LICENSE-APACHE LICENSE-MIT NOTICE provision/versions.env guest/rootfs/sbin/sbx-init
  guest/bases/base.Dockerfile guest/bases/dev.Dockerfile guest/bases/docker.Dockerfile guest/bases/oss-base.packages
  guest/bases/oss-dev.packages guest/bases/oss-docker.packages guest/bases/daemon.json guest/bases/profile.d
  guest/docker/certs.d)
for p in "${SHIPPED[@]}"; do [ -e "$p" ] || die "shipped path $p is missing"; done
python3 -I scripts/lib/oss_hygiene.py --site-check "${SHIPPED[@]}" >&2 || die "oss hygiene failed (--site-check over the shipped files)"

# The workspace's shipped bin targets (cargo metadata), never a hand-kept list.
bins=$(cd orchestrator && cargo metadata --format-version 1 --no-deps | python3 -I -c '
import json, sys
skip = set(sys.argv[1].split())
for p in json.load(sys.stdin)["packages"]:
    for t in p["targets"]:
        if "bin" in t["kind"] and t["name"] not in skip:
            print(p["name"], t["name"])
' "$NOT_SHIPPED")
[ -n "$bins" ] || die "no bin targets"
log "shipped binaries: $(cut -d' ' -f2 <<<"$bins" | tr '\n' ' ')"

log "2/9 release binaries"
BINS=$WORK/bins
mkdir -p "$BINS"
if [ -n "$PRE_BINS" ]; then
  cp "$PRE_BINS"/* "$BINS/"
else
  pkgs=$(cut -d' ' -f1 <<<"$bins" | sort -u | sed 's/^/-p /' | tr '\n' ' ')
  if [ "$NATIVE" = 1 ]; then
    # shellcheck disable=SC2086  # -p list
    (cd orchestrator && cargo build --release --locked $pkgs)
    GNU_T=$REPO/orchestrator/target/release
  else
    command -v docker >/dev/null || die "docker is needed for the glibc $GLIBC_MAX build (or pass --native)"
    # The target dirs exist (and are this user's) before the container, which runs as root, touches them.
    mkdir -p "$REPO/orchestrator/target/glibc"
    docker run --rm -v "$REPO:/src" -w /src/orchestrator -e CARGO_TARGET_DIR=/src/orchestrator/target/glibc \
      -e HOME=/root "$GLIBC_IMAGE" bash -euo pipefail -c "
        dnf -y -q install gcc gcc-c++ make perl-core git tar xz >/dev/null
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o /tmp/rust.tar.xz '$RUST_URL'
        echo '$RUST_SHA256  /tmp/rust.tar.xz' | sha256sum -c --status || { echo 'Rust $RUST_VERSION checksum mismatch' >&2; exit 1; }
        mkdir /tmp/rust && tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1
        /tmp/rust/install.sh --prefix=/usr/local --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null
        rustc --version
        cargo build --release --locked $pkgs
        chown -R $(id -u):$(id -g) /src/orchestrator/target/glibc"
    GNU_T=$REPO/orchestrator/target/glibc/release
  fi
  while read -r _ b; do cp "$GNU_T/$b" "$BINS/$b"; done <<<"$bins"
  rustup target add x86_64-unknown-linux-musl >/dev/null 2>&1 || true
  (cd orchestrator && cargo build --release --locked -p hsbx -p sbx-guest-agent --target x86_64-unknown-linux-musl)
  cp orchestrator/target/x86_64-unknown-linux-musl/release/hsbx "$BINS/hsbx"
  cp orchestrator/target/x86_64-unknown-linux-musl/release/sbx-guest-agent "$WORK/sbx-guest-agent"
fi

log "3/9 ELF gate (GLIBC <= $GLIBC_MAX; hsbx static)"
for f in "$BINS"/*; do
  b=$(basename "$f")
  need=$(python3 -I scripts/lib/elf_needed.py --versions "$f" | sed -n 's/^GLIBC_//p' | sort -V | tail -n 1)
  libs=$(python3 -I scripts/lib/elf_needed.py "$f" | tr '\n' ' ')
  if [ "$b" = hsbx ]; then
    [ -z "$libs" ] || die "hsbx is not static (needs: $libs)"
    log "  hsbx: static"
    continue
  fi
  if [ -n "$need" ] && [ "$(printf '%s\n' "$need" "$GLIBC_MAX" | sort -V | tail -n 1)" != "$GLIBC_MAX" ]; then
    die "$b needs GLIBC_$need > GLIBC_$GLIBC_MAX"
  fi
  grep -Eq 'libzstd|libsqlite|libssl' <<<"$libs" && die "$b links $libs (bundle them)"
  log "  $b: GLIBC_${need:-none}, needs $libs"
done
if [ -f "$WORK/sbx-guest-agent" ]; then
  [ -z "$(python3 -I scripts/lib/elf_needed.py "$WORK/sbx-guest-agent")" ] || die "sbx-guest-agent is not static"
fi

log "4/9 tarball"
T=$WORK/tar/home-sandbox-$VERSION
mkdir -p "$T/bin" "$T/libexec" "$T/installer/systemd" "$T/api"
install -m 0755 "$BINS"/* "$T/bin/"
install -m 0755 host/netns/sandbox-egress.sh host/netns/sbx_render.py host/netns/dns-resolver.sh "$T/libexec/"
# install.sh with this release's repository stamped in (P2-8): exactly one stamp line before, the value after.
stamp_install() {
  local src=installer/host/install.sh dst=$1 n
  n=$(grep -c "^DEFAULT_RELEASE_REPO=''$STAMP_SUFFIX\$" "$src" || true)
  [ "$n" = 1 ] || die "$src: expected exactly one unstamped DEFAULT_RELEASE_REPO line, found $n"
  if [ -n "$RELEASE_REPO" ]; then
    sed "s|^DEFAULT_RELEASE_REPO=''$STAMP_SUFFIX\$|DEFAULT_RELEASE_REPO='$RELEASE_REPO'$STAMP_SUFFIX|" "$src" >"$dst"
    grep -qxF "DEFAULT_RELEASE_REPO='$RELEASE_REPO'$STAMP_SUFFIX" "$dst" || die "$dst: release repo not stamped"
  else
    cp "$src" "$dst"
  fi
  chmod 0755 "$dst"
}
stamp_install "$WORK/install.sh"
[ -n "$RELEASE_REPO" ] && log "  install.sh stamped: releases from github.com/$RELEASE_REPO" || log "  install.sh UNSTAMPED (test release)"
install -m 0755 "$WORK/install.sh" installer/host/uninstall.sh "$T/installer/"
install -m 0644 installer/host/systemd/* "$T/installer/systemd/"
install -m 0644 api/openapi.yaml "$T/api/"
install -m 0644 LICENSE-APACHE LICENSE-MIT NOTICE "$T/"
TARBALL=home-sandbox-$VERSION-linux-x86_64.tar.gz
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu -C "$WORK/tar" -cf - "home-sandbox-$VERSION" |
  gzip -n -9 >"$OUT/$TARBALL"
install -m 0755 "$WORK/install.sh" "$OUT/install.sh"

if [ "$BINS_ONLY" = 1 ]; then
  log "5-8/9 skipped (--bins-only)"
else
log "5/9 firecracker $FIRECRACKER_VERSION"
curl -fsSL --retry 3 -o "$WORK/fc.tgz" "$FIRECRACKER_URL"
echo "$FIRECRACKER_SHA256  $WORK/fc.tgz" | sha256sum -c --status || die "Firecracker tarball checksum mismatch"
tar -xzf "$WORK/fc.tgz" -C "$WORK"
install -m 0755 "$WORK/release-$FIRECRACKER_VERSION-x86_64/firecracker-$FIRECRACKER_VERSION-x86_64" "$OUT/firecracker-$FIRECRACKER_VERSION-x86_64"

log "6/9 kernel $VMLINUX_NAME"
if [ -n "$PRE_VMLINUX" ]; then
  [ "$(basename "$PRE_VMLINUX")" = "$VMLINUX_NAME" ] || die "--prebuilt-vmlinux must be named $VMLINUX_NAME"
  pre_sums=$(dirname "$PRE_VMLINUX")/SHA256SUMS
  [ -f "$pre_sums" ] || die "--prebuilt-vmlinux: no SHA256SUMS beside it"
  [ "$(grep -cE "^[0-9a-f]{64} [ *]$VMLINUX_NAME\$" "$pre_sums" || true)" = 1 ] ||
    die "--prebuilt-vmlinux: $pre_sums has no single entry for $VMLINUX_NAME"
  (cd "$(dirname "$PRE_VMLINUX")" && grep -E "^[0-9a-f]{64} [ *]$VMLINUX_NAME\$" SHA256SUMS | sha256sum -c --status) ||
    die "prebuilt kernel checksum mismatch"
  install -m 0644 "$PRE_VMLINUX" "$OUT/$VMLINUX_NAME"
else
  kernel/build-vmlinux.sh --out "$WORK/kernel"
  python3 -I kernel/check-kconfig.py "$WORK/kernel/config-${VMLINUX_NAME#vmlinux-}" || die "kernel config check failed"
  install -m 0644 "$WORK/kernel/$VMLINUX_NAME" "$OUT/$VMLINUX_NAME"
  rm -rf "$WORK/kernel"
fi

log "7/9 bases"
if [ "$SKIP_BASES" = 1 ]; then
  log "  skipped (--skip-bases)"
elif [ -n "$PRE_BASES" ]; then
  [ -f "$PRE_BASES/SHA256SUMS" ] || die "--prebuilt-bases: no SHA256SUMS in $PRE_BASES"
  for b in base dev docker; do
    grep -qE "^[0-9a-f]{64} [ *]$b\.erofs\$" "$PRE_BASES/SHA256SUMS" || die "--prebuilt-bases: SHA256SUMS does not list $b.erofs"
  done
  (cd "$PRE_BASES" && sha256sum -c --status SHA256SUMS) || die "--prebuilt-bases: SHA256SUMS does not verify"
  # bases.tsv (not in that SHA256SUMS) must name the same digests.
  for b in base dev docker; do
    [ "$(awk -v b="$b" -F'\t' '$1 == b {print $4}' "$PRE_BASES/bases.tsv")" = \
      "$(awk -v f="$b.erofs" '{n = $2; sub(/^\*/, "", n)} n == f {print $1}' "$PRE_BASES/SHA256SUMS")" ] ||
      die "--prebuilt-bases: bases.tsv disagrees with SHA256SUMS for $b"
  done
  for b in base dev docker; do install -m 0644 "$PRE_BASES/$b.erofs" "$OUT/$b.erofs"; done
  install -m 0644 "$PRE_BASES/bases.tsv" "$OUT/bases.tsv"
else
  [ -f "$WORK/sbx-guest-agent" ] || die "no static sbx-guest-agent to build the bases with (--prebuilt-bins skips it)"
  prune=()
  [ "$PRUNE_BUILD_CACHE" = 1 ] && prune=(--prune-build-cache)
  guest/build-oss-bases.sh --agent "$WORK/sbx-guest-agent" --out "$WORK/bases" "${prune[@]}"
  for b in base dev docker; do install -m 0644 "$WORK/bases/$b.erofs" "$OUT/$b.erofs"; done
  install -m 0644 "$WORK/bases/bases.tsv" "$OUT/bases.tsv"
  rm -rf "$WORK/bases"
fi

log "8/9 bare-metal ISO"
if [ "$SKIP_ISO" = 1 ]; then
  log "  skipped (--skip-iso)"
elif [ -n "$PRE_ISO" ]; then
  [ "$(basename "$PRE_ISO")" = "home-sandbox-baremetal-$VERSION-amd64.iso" ] || die "--prebuilt-iso must be home-sandbox-baremetal-$VERSION-amd64.iso"
  [ -f "$PRE_ISO.sha256" ] || die "--prebuilt-iso: no $PRE_ISO.sha256 beside it"
  want=$(awk '{print $1; exit}' "$PRE_ISO.sha256")
  [ "$(sha256sum "$PRE_ISO" | cut -d' ' -f1)" = "$want" ] || die "--prebuilt-iso checksum mismatch"
  install -m 0644 "$PRE_ISO" "$OUT/"
else
  # The ISO carries this release's stamped install.sh (its first boot fetches from the same repository).
  installer/baremetal/build-iso.sh --version "$VERSION" --out "$WORK/iso" --install-sh "$WORK/install.sh"
  install -m 0644 "$WORK/iso/home-sandbox-baremetal-$VERSION-amd64.iso" "$OUT/"
  rm -rf "$WORK/iso"
fi
ISO_NAME=home-sandbox-baremetal-$VERSION-amd64.iso
if [ -f "$OUT/$ISO_NAME" ] && [ "$MAX_ASSET_MIB" -gt 0 ]; then
  # Over the per-asset limit: the whole ISO's digest in $ISO_NAME.sha256, then N MiB parts (cat in glob order).
  split_release_asset "$OUT" "$ISO_NAME" "$MAX_ASSET_MIB" || die "could not split $ISO_NAME"
fi

fi

log "9/9 SHA256SUMS"
(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | LC_ALL=C sort | xargs sha256sum >"$WORK/SHA256SUMS")
install -m 0644 "$WORK/SHA256SUMS" "$OUT/SHA256SUMS"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not verify"
if [ "$MAX_ASSET_MIB" -gt 0 ]; then
  asset_size_gate "$OUT" "$ASSET_CEILING" || die "a file is over the per-asset ceiling ($ASSET_CEILING bytes, below GitHub Releases' 2 GiB limit)"
  log "  every file < $ASSET_CEILING bytes"
fi
if [ "$SIGN" = 1 ]; then
  command -v cosign >/dev/null || die "--sign needs cosign"
  cosign sign-blob --yes --output-signature "$OUT/SHA256SUMS.sig" --output-certificate "$OUT/SHA256SUMS.pem" "$OUT/SHA256SUMS"
fi
log "release $VERSION in $OUT:"
find "$OUT" -maxdepth 1 -type f -printf '  %10s  %f\n' | LC_ALL=C sort -k2 >&2
echo "RELEASE PASS $VERSION $(wc -l <"$OUT/SHA256SUMS") files"
