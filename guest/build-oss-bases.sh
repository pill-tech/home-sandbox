#!/bin/bash
# build-oss-bases.sh: build the open-source Home Sandbox EROFS bases (base, dev, docker) from guest/bases/, each a
# zstd EROFS image verified by full extraction and by running its tools offline. Heavy: a disposable build box or CI.
#
#   guest/build-oss-bases.sh --agent PATH [--out DIR] [--only "base dev docker"] [--prune-build-cache]
#                                                              build, pack and verify (default --out guest/out/oss-bases)
#   guest/build-oss-bases.sh --verify DIR/NAME.erofs            only verify an existing image (NAME: base, dev or docker)
#   --agent: the static x86_64-unknown-linux-musl sbx-guest-agent. --only packs a subset; the images it is built on
#   are still built (base -> dev -> docker). --prune-build-cache: on a throwaway box only, drop docker's whole build
#   cache once the images exist (packing never reads it).
#
# Pins: host/versions-phase2.env (Docker's apt key fingerprint), guest/versions-oss-toolchains.env (shared: Go, Node 24,
# pnpm, bun, Rust, the digest-pinned build and packing images) and guest/versions-oss.env (uv, OSS_BASES). Every archive is
# fetched once into DIR/.dl-cache and refused unless its sha256 matches; Docker's apt key (docker.asc) is refused
# unless its one primary key has the pinned fingerprint. The Docker builds only COPY those checked files from dl/.
# Each image is `docker export`ed without /.dockerenv, packed with `mkfs.erofs --tar=f -zzstd,level=6 -T0 -U <fixed
# UUID from its name>`, extracted again with `fsck.erofs --extract` (no network) and checked: the guest contract
# (sbx-init with its dev links, nofile, hosts, binfmt_misc, docker_autostart and dockerd guard; the static agent; no
# /.dockerenv; nothing baked in /opt, /usr/local/bin or /etc/sysctl.d beyond the base's own tools), the base's own
# contract, then the extracted tree is imported as a throwaway image and every tool's --version runs in it with --network none.
# Writes DIR/NAME.erofs, DIR/SHA256SUMS and DIR/bases.tsv (name, bytes, unpacked bytes, sha256). Exit 0 only when
# every requested base passed (`OSS-BASES PASS`).
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
# shellcheck source=../host/versions-phase2.env
. "$REPO/host/versions-phase2.env"
# shellcheck source=versions-oss-toolchains.env
. "$HERE/versions-oss-toolchains.env"
# shellcheck source=versions-oss.env
. "$HERE/versions-oss.env"
export GO_VERSION NODE24_VERSION PNPM_VERSION RUST_VERSION BUN_VERSION UV_VERSION
OUT=$REPO/guest/out/oss-bases
AGENT=""
VERIFY_ONLY=""
PRUNE_CACHE=""
ONLY=$OSS_BASES
DOCKER_KEY_URL=https://download.docker.com/linux/ubuntu/gpg
# The packing / verifying tools image (pinned by digest through $PHASE3_EROFS_TOOLS_IMAGE); its tag carries a hash of
# this text, so a new pin or package list never reuses a stale tag.
TOOLS_DOCKERFILE=$(printf 'FROM %s\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends erofs-utils file python3 gnupg >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
  "$PHASE3_EROFS_TOOLS_IMAGE")
TOOLS=home-sandbox/erofs-tools:oss-$(printf '%s\n' "$TOOLS_DOCKERFILE" | sha256sum | cut -c1-12)
log() { printf 'build-oss-bases: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; echo "OSS-BASES FAIL" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --agent) [ $# -ge 2 ] || die "--agent needs a path"; AGENT=$(realpath "$2"); shift 2 ;;
    --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT=$(realpath -m "$2"); shift 2 ;;
    --only) [ $# -ge 2 ] || die "--only needs a list"; ONLY=$2; shift 2 ;;
    --verify) [ $# -ge 2 ] || die "--verify needs an image"; VERIFY_ONLY=$(realpath "$2"); shift 2 ;;
    --prune-build-cache) PRUNE_CACHE=1; shift ;;
    -h | --help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
for b in $ONLY; do
  case " $OSS_BASES " in *" $b "*) ;; *) die "unknown base '$b' (have: $OSS_BASES)" ;; esac
done
[ -n "$ONLY" ] || die "--only names no base"
if [ -z "$VERIFY_ONLY" ]; then
  [ -n "$AGENT" ] && [ -f "$AGENT" ] || die "--agent PATH (static x86_64-unknown-linux-musl sbx-guest-agent) is required"
fi
command -v docker >/dev/null || die "docker is required"

parent_of() {
  case $1 in
    base) echo "$PHASE3_BUILD_IMAGE" ;;
    dev) echo home-sandbox/oss-base ;;
    docker) echo home-sandbox/oss-dev ;;
    *) return 1 ;;
  esac
}

tools_image() { # erofs-utils (with zstd), file, python3 and gnupg, built once
  docker image inspect "$TOOLS" >/dev/null 2>&1 && return 0
  log "building $TOOLS from $PHASE3_EROFS_TOOLS_IMAGE"
  printf '%s\n' "$TOOLS_DOCKERFILE" | docker build -q -t "$TOOLS" - >/dev/null || die "building $TOOLS failed"
  docker run --rm "$TOOLS" sh -c 'mkfs.erofs --help 2>&1 | grep -qw zstd' || die "mkfs.erofs in $TOOLS has no zstd"
}

tools() { # tools DIR CMD: run CMD in the tools container (no network) with DIR at /img
  docker run --rm -i --network none -e IMG -e NAME -e REGISTRIES="docker.io ghcr.io gcr.io registry.k8s.io quay.io" \
    -e GO_VERSION -e NODE24_VERSION -e PNPM_VERSION -e RUST_VERSION -e BUN_VERSION -e UV_VERSION \
    -v "$1:/img" "$TOOLS" bash -c "set -e; $2"
}

# The checks run inside the tools container against the image extracted at /x. $NAME selects the base's own checks.
verify_script() {
  cat <<'EOS'
set -eu
fail() { echo "verify[$NAME]: FAIL $*"; exit 1; }
has() { for b in "$@"; do [ -n "$(find /x/usr/local/bin /x/usr/bin /x/usr/sbin /x/bin /x/sbin -maxdepth 1 -name "$b" 2>/dev/null | head -1)" ] || fail "$b missing"; done; }
hasnt() { for b in "$@"; do [ -z "$(find /x/usr/local/bin /x/usr/bin /x/usr/sbin /x/bin /x/sbin -maxdepth 1 -name "$b" 2>/dev/null | head -1)" ] || fail "$b must not be in $NAME"; done; }
rm -rf /x && mkdir /x
fsck.erofs --extract=/x "/img/$IMG" >/dev/null || fail "fsck.erofs could not extract $IMG"
# The guest contract: sbx-init (POSIX sh, sysctl.d, dev links, nofile, hosts and binfmt_misc before tini, docker_autostart
# with the dockerd guard).
i=/x/sbin/sbx-init
[ -f "$i" ] && [ "$(stat -c '%a %u %g' "$i")" = "755 0 0" ] && head -1 "$i" | grep -q '^#!/bin/sh' || fail "/sbin/sbx-init"
sh -n "$i" || fail "sbx-init is not valid sh"
grep -q 'sysctl.d' "$i" || fail "sbx-init does not apply /etc/sysctl.d"
sed -n '/^stage2() {$/,/^}$/p' "$i" | sed -n '/^  dev_links \/dev$/,$p' | grep -q 'exec /usr/bin/tini' || fail "Stage 2 dev_links before tini"
sed -n '/^stage2() {$/,/^}$/p' "$i" | sed -n '/^  nofile 65536$/,$p' | grep -q 'exec /usr/bin/tini' || fail "Stage 2 nofile 65536 before tini"
s3=$(sed -n '/^stage3() {$/,/^}$/p' "$i")
printf '%s\n' "$s3" | grep -q '^  if docker_autostart "$cmdline" /etc/home-sandbox/no-docker-autostart; then$' ||
  fail "stage3() does not ask docker_autostart"
printf '%s\n' "$s3" | sed -n '/docker_autostart/,$p' | sed -n '/command -v dockerd/,$p' | grep -q 'supervise dockerd dockerd' ||
  fail "stage3() supervises dockerd without the command -v dockerd guard"
[ "$(printf '%s\n' "$s3" | grep -c 'supervise dockerd')" = 1 ] || fail "stage3() supervises dockerd more than once"
w=$(mktemp -d)
sed -n '/^dev_links() {$/,/^}$/p' "$i" >"$w/dl"
sed -n '/^docker_autostart() {$/,/^}$/p' "$i" >"$w/da"
[ -s "$w/dl" ] && [ -s "$w/da" ] || fail "sbx-init lacks dev_links() or docker_autostart()"
mkdir "$w/dev"
sh -c 'log() { echo "$*" >&2; }; . "$1/dl"; dev_links "$1/dev" && dev_links "$1/dev"' _ "$w" || fail "dev_links() failed"
[ "$(ls -A "$w/dev" | sort | tr '\n' ' ')" = "fd stderr stdin stdout " ] || fail "dev_links: not exactly fd, stdin, stdout, stderr"
: >"$w/marker"
out=$(sh -c 'set -u; . "$1/da"; m=$1/marker n=$1/none
for c in "ro quiet:$n" "ro quiet:$m" "sbx.docker=1:$m" "sbx.docker=0:$n" "sbx.docker=1 sbx.docker=0:$n"; do
  if docker_autostart "${c%%:*}" "${c#*:}"; then printf "1 "; else printf "0 "; fi
done' _ "$w") || fail "docker_autostart() failed"
[ "$out" = "1 0 1 0 0 " ] || fail "docker_autostart: unexpected answers: $out"
rm -rf "$w"
# hosts: Stage 2 gives /etc/hosts localhost and the guest's own name (docker's export packs a 0-byte file). Run the
# image's own hosts() twice on each scratch file: an empty (0755, as exported) or missing one gets exactly the two
# lines, 0644; one that maps localhost is left as it is; one that does not keeps its lines and gets the two appended; a
# path it cannot write only logs. Stage 2 must call it before it execs tini.
ho=$(mktemp -d)
sed -n '/^hosts() {$/,/^}$/p' /x/sbin/sbx-init >"$ho/fn"
[ -s "$ho/fn" ] || fail "sbx-init has no hosts()"
sed -n '/^stage2() {$/,/^}$/p' /x/sbin/sbx-init | sed -n '/^  hosts \/etc\/hosts$/,$p' | grep -q 'exec /usr/bin/tini' ||
  fail "sbx-init Stage 2 does not call hosts /etc/hosts before tini"
printf '127.0.0.1 localhost sbx\n::1 localhost ip6-localhost ip6-loopback\n' >"$ho/want"
: >"$ho/empty" && chmod 0755 "$ho/empty"
printf '10.0.0.9 db\n127.0.0.1\tmybox localhost # mine\n' >"$ho/custom" && cp "$ho/custom" "$ho/custom.want"
printf '#127.0.0.1 localhost\n127.0.0.1 localhost.example\n10.0.0.9 db' >"$ho/partial"
{ cat "$ho/partial"; echo; cat "$ho/want"; } >"$ho/partial.want"
for f in empty missing custom partial; do
  out=$(sh -c 'set -u; log() { echo "LOG $*"; }; . "$1/fn"; hosts "$1/$2" && hosts "$1/$2"' _ "$ho" "$f" 2>&1) ||
    fail "hosts() failed on the $f file: $out"
  [ -z "$out" ] || fail "hosts() on the $f file said: $out"
done
for f in empty missing; do
  cmp -s "$ho/$f" "$ho/want" || fail "hosts: the $f file is not exactly the two localhost lines"
  [ -n "$(find "$ho/$f" -perm 0644)" ] || fail "hosts: the $f file is not 0644"
done
cmp -s "$ho/custom" "$ho/custom.want" || fail "hosts: a file that maps localhost was changed"
cmp -s "$ho/partial" "$ho/partial.want" || fail "hosts: a file without localhost is not its own lines + the two"
out=$(sh -c 'set -u; log() { echo "LOG $*"; }; . "$1/fn"; hosts "$1/none/hosts"' _ "$ho" 2>&1) || fail "hosts() is fatal on a failure"
[ "$out" = "LOG hosts: could not write $ho/none/hosts" ] || fail "hosts: unexpected output on a failure: $out"
rm -rf "$ho"
# hosts-end
# binfmt-misc: Stage 2 mounts binfmt_misc, so handlers a container registers (qemu for linux/arm64) outlive it. Run the
# image's own binfmt_misc() with mountpoint and mount stubbed (no privilege needed): a missing directory (a kernel
# without it) and a mounted one do nothing; an unmounted one is mounted once, with exactly these arguments; a failed
# mount only logs. Stage 2 must call it before it execs tini.
bm=$(mktemp -d)
sed -n '/^binfmt_misc() {$/,/^}$/p' /x/sbin/sbx-init >"$bm/fn"
[ -s "$bm/fn" ] || fail "sbx-init has no binfmt_misc()"
sed -n '/^stage2() {$/,/^}$/p' /x/sbin/sbx-init | sed -n '/^  binfmt_misc \/proc\/sys\/fs\/binfmt_misc$/,$p' | grep -q 'exec /usr/bin/tini' ||
  fail "sbx-init Stage 2 does not call binfmt_misc /proc/sys/fs/binfmt_misc before tini"
mkdir "$bm/dir"
bm_run() { # bm_run DIR MOUNTED MOUNT_RC: call it twice; a mount that succeeds makes DIR a mountpoint
  sh -c 'set -u; log() { echo "LOG $*"; }; . "$1/fn"; dir=$2 mounted=$3 mount_rc=$4
mountpoint() { [ "$*" = "-q $dir" ] && [ "$mounted" = 1 ]; }
mount() { echo "MOUNT $*"; [ "$mount_rc" = 0 ] || { echo "mount: denied" >&2; return "$mount_rc"; }; mounted=1; }
binfmt_misc "$dir"; echo "rc=$?"; binfmt_misc "$dir"; echo "rc=$?"' _ "$bm" "$@" 2>&1
}
bm_mount="MOUNT -n -t binfmt_misc -o nosuid,nodev,noexec binfmt_misc $bm/dir"
bm_log="LOG binfmt_misc: could not mount $bm/dir"
out=$(bm_run "$bm/none" 0 0) || fail "binfmt_misc() failed on a missing directory: $out"
[ "$out" = "$(printf 'rc=0\nrc=0')" ] || fail "binfmt_misc: a missing directory is not a silent no-op: $out"
out=$(bm_run "$bm/dir" 1 0) || fail "binfmt_misc() failed on a mounted directory: $out"
[ "$out" = "$(printf 'rc=0\nrc=0')" ] || fail "binfmt_misc: a mounted directory is not a silent no-op: $out"
out=$(bm_run "$bm/dir" 0 0) || fail "binfmt_misc() failed on an unmounted directory: $out"
[ "$out" = "$(printf '%s\nrc=0\nrc=0' "$bm_mount")" ] || fail "binfmt_misc: not mounted once with the expected arguments: $out"
out=$(bm_run "$bm/dir" 0 32) || fail "binfmt_misc() is fatal on a failed mount: $out"
[ "$out" = "$(printf '%s\n%s\nrc=0\n%s\n%s\nrc=0' "$bm_mount" "$bm_log" "$bm_mount" "$bm_log")" ] ||
  fail "binfmt_misc: a failed mount does not only log: $out"
rm -rf "$bm"
# binfmt-misc-end
a=/x/usr/local/bin/sbx-guest-agent
[ -f "$a" ] && [ "$(stat -c '%a %u %g' "$a")" = "755 0 0" ] || fail "sbx-guest-agent is not a 0755 root:root file"
file "$a" | grep -Eq 'statically linked|static-pie linked' || fail "sbx-guest-agent is not a static binary"
for d in /mnt/rw /mnt/lower /mnt/root /workspace; do [ -d "/x$d" ] || fail "$d missing"; done
# /etc/hostname, /etc/hosts and /etc/resolv.conf are docker's own (bind-mounted at build, empty in the export):
# sbx-init Stage 2 sets the hostname and writes hosts and resolv.conf at boot, as for the site bases.
[ ! -e /x/.dockerenv ] || fail "/.dockerenv was packed (a container build artifact)"
[ -z "$(ls -A /x/var/lib/docker 2>/dev/null)" ] || fail "/var/lib/docker is not empty (no images may be baked in)"
[ -z "$(ls -A /x/var/lib/containerd 2>/dev/null)" ] || fail "/var/lib/containerd is not empty (no images may be baked in)"
[ -z "$(ls -A /x/tmp 2>/dev/null)" ] || fail "/tmp is not empty"
[ -z "$(ls /x/var/lib/apt/lists 2>/dev/null | grep -v '^lock$\|^partial$' || true)" ] || fail "apt lists were packed"
# Nothing of another product: /opt holds Node alone (dev, docker) or nothing (base), /usr/local/bin only this base's
# own tools, /etc/sysctl.d no reserved-port or other added settings, /root only the shell dotfiles (+ pnpm's cache).
# (containerd.io ships an empty /opt/containerd for plugins.)
case $NAME in base) ok_opt="" ;; dev) ok_opt="node" ;; docker) ok_opt="containerd|node" ;; esac
opt=$(ls -A /x/opt 2>/dev/null | grep -vxE "${ok_opt:-^$}" || true)
[ -z "$opt" ] || fail "/opt holds unexpected entries: $(printf '%s ' $opt)"
extra=$(ls -A /x/usr/local/bin | grep -vxE 'sbx-guest-agent|fd|go|gofmt|node|npm|npx|corepack|pnpm|pnpx|bun|bunx|uv|uvx|rust[a-z-]*|cargo[a-z-]*|clippy-driver' || true)
[ -z "$extra" ] || fail "/usr/local/bin holds unexpected entries: $(printf '%s ' $extra)"
[ "$NAME" != base ] || [ "$(ls -A /x/usr/local/bin | sort | tr '\n' ' ')" = "fd sbx-guest-agent " ] || fail "base: /usr/local/bin is not fd + sbx-guest-agent"
! grep -rqs 'ip_local_reserved_ports' /x/etc/sysctl.d /x/etc/sysctl.conf || fail "/etc/sysctl.d reserves ports"
[ -z "$(find /x/etc/sysctl.d -maxdepth 1 -name '90-*.conf' -print -quit)" ] || fail "/etc/sysctl.d has added 90-* settings"
r=$(cd /x/root && find . -mindepth 1 -path ./.cache/node/corepack -prune -o -print | grep -vxE '\./(\.bashrc|\.profile|\.cache|\.cache/node)' || true)
[ -z "$r" ] || fail "/root holds more than .bashrc, .profile and .cache/node/corepack: $(printf '%s ' $r)"
mk=/x/etc/home-sandbox/no-docker-autostart
case $NAME in
  base | dev)
    [ -f "$mk" ] && [ ! -L "$mk" ] && [ "$(stat -c '%a %u %g' "$mk")" = "644 0 0" ] || fail "no-docker-autostart is not a 0644 root:root file"
    hasnt dockerd containerd docker
    [ ! -e /x/etc/docker/daemon.json ] || fail "/etc/docker/daemon.json without Docker Engine"
    ;;
  docker) [ ! -e "$mk" ] && [ ! -L "$mk" ] || fail "no-docker-autostart on docker (dockerd must autostart)" ;;
esac
has git curl wget jq rg fd rsync ssh zstd xz tar ip ping tini sudo mkfs.ext4 mkfs.erofs fsck.erofs sysctl mountpoint pivot_root chroot less file
[ -L /x/usr/local/bin/fd ] && [ "$(readlink /x/usr/local/bin/fd)" = /usr/bin/fdfind ] || fail "fd is not a link to fdfind"
case $NAME in
  dev | docker)
    has gcc g++ make cmake pkg-config python3 pip3 sqlite3 unzip go gofmt node npm npx corepack pnpm bun bunx uv uvx rustc cargo rustfmt cargo-clippy
    grep -q "^go$GO_VERSION" /x/usr/local/go/VERSION || fail "Go is not $GO_VERSION"
    grep -qx 'GOTOOLCHAIN=auto' /x/usr/local/go/go.env || fail "GOTOOLCHAIN is not auto"
    [ -x /x/opt/node/24/bin/node ] || fail "/opt/node/24"
    [ -n "$(find /x/root/.cache/node/corepack -type d -name "$PNPM_VERSION" 2>/dev/null | head -1)" ] || fail "pnpm $PNPM_VERSION not in the corepack cache"
    [ -f /x/usr/include/sqlite3.h ] || fail "libsqlite3-dev"
    [ ! -e /x/usr/local/bin/rustup ] && [ ! -e /x/root/.cargo/bin/rustup ] || fail "rustup must not be installed"
    [ -d /x/usr/local/lib/rustlib/x86_64-unknown-linux-gnu/lib ] || fail "Rust gnu std"
    [ -L /x/usr/local/bin/bunx ] && [ "$(readlink /x/usr/local/bin/bunx)" = bun ] || fail "bunx is not a link to bun"
    ;;
esac
case $NAME in
  docker)
    has dockerd docker containerd iptables nft modprobe
    [ -x /x/usr/libexec/docker/cli-plugins/docker-compose ] && [ -x /x/usr/libexec/docker/cli-plugins/docker-buildx ] || fail "compose/buildx plugins"
    python3 - <<'PY' || fail "daemon.json"
import json
d = json.load(open("/x/etc/docker/daemon.json"))
assert d["features"]["containerd-snapshotter"] is True, "containerd-snapshotter"
assert d["mtu"] == 1380, "mtu"
assert "registry-mirrors" not in d, "registry-mirrors must not be set"
assert d["log-driver"] == "json-file" and d["log-opts"] == {"max-size": "50m", "max-file": "3"}, "log opts"
assert d["default-address-pools"] == [{"base": "172.80.0.0/12", "size": 24}], "address pools"
PY
    for r in $REGISTRIES; do
      for base in /x/etc/docker/certs.d /x/etc/containerd/certs.d; do
        t=$base/$r/hosts.toml
        grep -q "^\[host.\"http://10.200.0.1:5000/v2/$r\"\]" "$t" && grep -q 'override_path = true' "$t" && grep -q '^server = "https://' "$t" || fail "$t"
      done
    done
    ;;
esac
echo "verify[$NAME]: OK ($(du -sb /x | cut -f1) bytes unpacked)"
du -sb /x | cut -f1 >"/img/.$NAME.unpacked"
rm -rf /x
EOS
}

# Every tool answers --version in the packed image, offline: the extracted tree is imported as a throwaway image and
# run with no network as uid 0 under a clean environment (sbx-guest-agent's PATH).
probe_script() {
  cat <<'EOS'
set -eu
fail() { echo "probe: FAIL $*"; exit 1; }
v() { o=$("$@" 2>&1) || fail "$* failed: $o"; echo "  $*: $(printf '%s\n' "$o" | head -1)"; }
v git --version; v curl --version; v wget --version; v jq --version; v rg --version; v fd --version
v rsync --version; v ssh -V; v zstd --version; v ip -V; v tini --version
# What `sbx-guest-agent build-oci` packs with (erofs-utils 1.7 has no --version, nor zstd: then it takes lz4hc).
v sh -c 'mkfs.erofs --help 2>&1 | grep -wE "zstd|lz4hc"'
v sh -c 'sudo --version 2>/dev/null'  # (sudo warns that the throwaway container's name does not resolve)
case $NAME in
  dev | docker)
    [ "$(node --version)" = "v$NODE24_VERSION" ] || fail "node is $(node --version), not v$NODE24_VERSION"
    [ "$(COREPACK_ENABLE_NETWORK=0 pnpm --version)" = "$PNPM_VERSION" ] || fail "pnpm is not $PNPM_VERSION"
    [ "$(bun --version)" = "$BUN_VERSION" ] || fail "bun is not $BUN_VERSION"
    uv --version | grep -q "^uv $UV_VERSION" || fail "uv is not $UV_VERSION"
    go version | grep -qF "go$GO_VERSION " || fail "go is not $GO_VERSION"
    rustc --version | grep -q "^rustc $RUST_VERSION " || fail "rustc is not $RUST_VERSION"
    v node --version; v pnpm --version; v bun --version; v uv --version; v go version; v rustc --version
    v cargo --version; v rustfmt --version; v cargo clippy --version; v python3 --version; v pip3 --version
    v gcc --version; v cmake --version; v sqlite3 --version
    ;;
esac
case $NAME in
  docker) v dockerd --version; v docker --version; v containerd --version; v docker compose version; v docker buildx version ;;
esac
echo "probe[$NAME]: OK"
EOS
}

verify() { # verify DIR/NAME.erofs
  local img=$1 name tag out
  name=$(basename "$img" .erofs)
  case " $OSS_BASES " in *" $name "*) ;; *) die "--verify: $img is not one of $OSS_BASES" ;; esac
  tools_image
  out=$(IMG=$(basename "$img") NAME=$name tools "$(dirname "$img")" "$(verify_script)" 2>&1) || die "$out"
  log "$out"
  tag=home-sandbox/oss-verify-$name:$$
  # The tree fsck.erofs extracts, streamed into a throwaway image (nothing of the build image is reused).
  IMG=$(basename "$img") NAME=$name tools "$(dirname "$img")" \
    'mkdir /x && fsck.erofs --extract=/x "/img/$IMG" >/dev/null && tar -C /x --numeric-owner -cf - .' |
    docker import - "$tag" >/dev/null || die "importing the extracted $name for its probes failed"
  out=$(docker run --rm --network none --user 0 --entrypoint /usr/bin/env "$tag" -i \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root NAME="$name" \
    NODE24_VERSION="$NODE24_VERSION" PNPM_VERSION="$PNPM_VERSION" BUN_VERSION="$BUN_VERSION" UV_VERSION="$UV_VERSION" \
    GO_VERSION="$GO_VERSION" RUST_VERSION="$RUST_VERSION" /bin/sh -c "$(probe_script)" 2>&1) ||
    { docker rmi -f "$tag" >/dev/null 2>&1 || true; die "$name offline --version probes: $out"; }
  docker rmi -f "$tag" >/dev/null 2>&1 || true
  log "$out"
}

if [ -n "$VERIFY_ONLY" ]; then verify "$VERIFY_ONLY"; echo "OSS-BASES PASS (verify $(basename "$VERIFY_ONLY"))"; exit 0; fi

mkdir -p "$OUT" "$OUT/.dl-cache"
tools_image
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT

fetch() { # fetch NAME URL SHA256: a checked copy at $ctx/dl/NAME (cached by its sha256)
  local name=$1 url=$2 want=$3 c=$OUT/.dl-cache/$3
  [[ $want =~ ^[0-9a-f]{64}$ ]] || die "bad sha256 pin for $name"
  if [ ! -f "$c" ] || [ "$(sha256sum "$c" | cut -d' ' -f1)" != "$want" ]; then
    log "fetch $url"
    curl -fsSL --retry 3 -o "$c.part" "$url" || die "download failed: $url"
    [ "$(sha256sum "$c.part" | cut -d' ' -f1)" = "$want" ] || { rm -f "$c.part"; die "sha256 mismatch for $url (want $want)"; }
    mv -f "$c.part" "$c"
  fi
  mkdir -p "$ctx/dl"
  ln -f "$c" "$ctx/dl/$name" 2>/dev/null || cp "$c" "$ctx/dl/$name"
}

docker_key() { # Docker's apt key: refused unless its single primary key is DOCKER_APT_KEY_FPR
  local c=$OUT/.dl-cache/docker.asc keys
  [[ $DOCKER_APT_KEY_FPR =~ ^[0-9A-F]{40}$ ]] || die "DOCKER_APT_KEY_FPR is not a 40-hex fingerprint"
  log "fetch $DOCKER_KEY_URL"
  curl -fsSL --retry 3 -o "$c.part" "$DOCKER_KEY_URL" || die "download failed: $DOCKER_KEY_URL"
  mv -f "$c.part" "$c"
  keys=$(docker run --rm -i --network none "$TOOLS" sh -c \
    'g=$(mktemp -d); GNUPGHOME=$g gpg --show-keys --with-colons 2>/dev/null' <"$c") || die "gpg could not read docker.asc"
  [ "$(printf '%s\n' "$keys" | grep -c '^pub:')" = 1 ] || die "docker.asc holds more or fewer than one primary key"
  [ "$(printf '%s\n' "$keys" | awk -F: '/^pub:/ { p = 1; next } p && /^fpr:/ { print $10; exit }')" = "$DOCKER_APT_KEY_FPR" ] ||
    die "docker.asc primary key fingerprint is not $DOCKER_APT_KEY_FPR"
  mkdir -p "$ctx/dl"
  cp "$c" "$ctx/dl/docker.asc"
  log "docker.asc: primary key $DOCKER_APT_KEY_FPR"
}

# What each requested base needs: the chain up to the last one asked for.
NEED="" LAST=""
for b in $OSS_BASES; do
  NEED="$NEED $b"
  case " $ONLY " in *" $b "*) LAST=$b ;; esac
done
NEED=$(for b in $NEED; do echo "$b"; [ "$b" = "$LAST" ] && break; done | tr '\n' ' ')
case " $NEED " in
  *" dev "*)
    fetch go.tar.gz "$GO_URL" "$GO_SHA256"
    fetch node24.tar.xz "$NODE24_URL" "$NODE24_SHA256"
    fetch rust.tar.xz "$RUST_URL" "$RUST_SHA256"
    fetch bun.zip "$BUN_URL" "$BUN_SHA256"
    fetch uv.tar.gz "$UV_URL" "$UV_SHA256"
    ;;
esac
case " $NEED " in *" docker "*) docker_key ;; esac
log "every pinned download matches its pin"

cp "$HERE"/bases/base.Dockerfile "$HERE"/bases/dev.Dockerfile "$HERE"/bases/docker.Dockerfile "$HERE"/bases/oss-*.packages \
  "$HERE/bases/daemon.json" "$ctx/"
cp -r "$HERE/bases/profile.d" "$ctx/profile.d"
cp "$HERE/rootfs/sbin/sbx-init" "$ctx/"
cp -r "$HERE/docker/certs.d" "$ctx/certs.d"
cp "$AGENT" "$ctx/sbx-guest-agent"

build() { # build NAME: docker image home-sandbox/oss-NAME on its parent
  local name=$1 t0
  t0=$(date +%s)
  docker build -q -f "$ctx/$name.Dockerfile" --build-arg "BASE=$(parent_of "$name")" \
    --build-arg "NODE24_VERSION=$NODE24_VERSION" --build-arg "PNPM_VERSION=$PNPM_VERSION" --build-arg "GO_VERSION=$GO_VERSION" \
    --build-arg "RUST_VERSION=$RUST_VERSION" --build-arg "BUN_VERSION=$BUN_VERSION" --build-arg "UV_VERSION=$UV_VERSION" \
    -t "home-sandbox/oss-$name" "$ctx" >/dev/null || die "docker build $name failed"
  log "docker image home-sandbox/oss-$name ($(($(date +%s) - t0)) s)"
}

for b in $NEED; do build "$b"; done
if [ -n "$PRUNE_CACHE" ]; then
  docker builder prune -af >/dev/null || die "docker builder prune failed"
  log "pruned docker's build cache (--prune-build-cache)"
fi

erofs_uuid() { # erofs_uuid NAME: a fixed RFC 4122 (version 5 style) UUID per base name
  local h
  h=$(printf 'home-sandbox oss base %s' "$1" | sha256sum | cut -c1-32)
  printf '%s-%s-5%s-%x%s-%s\n' "${h:0:8}" "${h:8:4}" "${h:13:3}" $((0x${h:16:1} & 0x3 | 0x8)) "${h:17:3}" "${h:20:12}"
}

: >"$OUT/SHA256SUMS.new"
printf 'name\tbytes\tunpacked_bytes\tsha256\n' >"$OUT/bases.tsv.new"
for b in $OSS_BASES; do
  case " $ONLY " in *" $b "*) ;; *) continue ;; esac
  t0=$(date +%s)
  cid=$(docker create "home-sandbox/oss-$b" /sbin/sbx-init)
  # /.dockerenv stripped while streaming (an in-place tar --delete leaves an archive mkfs.erofs --tar refuses).
  if ! docker export "$cid" | tar --delete -f - .dockerenv >"$OUT/$b.rootfs.tar"; then
    docker rm -f "$cid" >/dev/null
    rm -f "$OUT/$b.rootfs.tar"
    die "exporting $b or stripping its /.dockerenv"
  fi
  docker rm -f "$cid" >/dev/null
  uuid=$(erofs_uuid "$b")
  IMG=$b.erofs tools "$OUT" '
    rm -f "/img/$IMG"
    mkfs.erofs --tar=f -zzstd,level=6 -T0 -U '"$uuid"' "/img/$IMG" "/img/'"$b"'.rootfs.tar" >/dev/null
    chown '"$(id -u):$(id -g)"' "/img/$IMG"' || die "mkfs.erofs $b failed"
  rm -f "$OUT/$b.rootfs.tar"
  log "packed $b.erofs ($(stat -c %s "$OUT/$b.erofs") bytes, $(($(date +%s) - t0)) s)"
  verify "$OUT/$b.erofs"
  sum=$(sha256sum "$OUT/$b.erofs" | cut -d' ' -f1)
  printf '%s  %s\n' "$sum" "$b.erofs" >>"$OUT/SHA256SUMS.new"
  printf '%s\t%s\t%s\t%s\n' "$b" "$(stat -c %s "$OUT/$b.erofs")" "$(cat "$OUT/.$b.unpacked")" "$sum" >>"$OUT/bases.tsv.new"
done
mv -f "$OUT/SHA256SUMS.new" "$OUT/SHA256SUMS"
mv -f "$OUT/bases.tsv.new" "$OUT/bases.tsv"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not verify"
column -t "$OUT/bases.tsv" >&2 || cat "$OUT/bases.tsv" >&2
echo "OSS-BASES PASS ($ONLY)"
