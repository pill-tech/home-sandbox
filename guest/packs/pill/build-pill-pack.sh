#!/bin/bash
# build-pill-pack.sh: the optional Pill add-on pack: pill-agent.erofs (the generic dev base + Pill's sandbox runtime,
# managed CLI harnesses and Antigravity adapters) and pill-rust.erofs (the generic docker base + the same runtime + the
# musl Rust target, clang, lld). Outside the open-source core: its pins are guest/packs/pill/versions-pill.env (Pill's
# runtime, harness versions, Antigravity adapters) over guest/versions-oss-toolchains.env (the musl Rust std), with
# host/pill-harness-pins.json (Pill's own pins file), exactly what guest/build-bases.sh uses. Heavy: a build box only.
#
#   guest/packs/pill/build-pill-pack.sh [--out DIR] [--agent PATH] [--only "pill-agent pill-rust"]
#   guest/packs/pill/build-pill-pack.sh --verify DIR/NAME.erofs
#   The generic images home-sandbox/oss-dev and home-sandbox/oss-docker must exist in this docker (guest/build-oss-bases.sh
#   builds them); with --agent PATH they are built first when missing (build-oss-bases.sh --only "dev docker").
#
# Every pinned download is fetched once into DIR/.dl-cache and refused unless its sha256 (SHA-512 for the Antigravity
# adapters, as Pill pins them) matches. Before packing, each image's own pill-node takes the baked Antigravity adapters
# and the six managed harnesses offline on a read-only root (`install-harness`: nothing fetched, nothing written, exactly
# the lines Pill's pins give), and agy-smoke answers offline. After packing, the image is extracted again
# (fsck.erofs --extract) and its Pill layout checked. Writes DIR/NAME.erofs, DIR/SHA256SUMS, DIR/bases.tsv.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
# shellcheck source=../../../host/versions-phase2.env
. "$REPO/host/versions-phase2.env"
# shellcheck source=../../versions-oss-toolchains.env
. "$REPO/guest/versions-oss-toolchains.env"
# shellcheck source=versions-pill.env
. "$HERE/versions-pill.env"
PINS=$REPO/host/pill-harness-pins.json
PACK_BASES="pill-agent pill-rust"
OUT=$REPO/guest/out/pill-pack
AGENT=""
VERIFY_ONLY=""
ONLY=$PACK_BASES
TOOLS_DOCKERFILE=$(printf 'FROM %s\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends erofs-utils file python3 >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
  "$PHASE3_EROFS_TOOLS_IMAGE")
TOOLS=home-sandbox/erofs-tools:pack-$(printf '%s\n' "$TOOLS_DOCKERFILE" | sha256sum | cut -c1-12)
log() { printf 'build-pill-pack: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; echo "PILL-PACK FAIL" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --agent) [ $# -ge 2 ] || die "--agent needs a path"; AGENT=$(realpath "$2"); shift 2 ;;
    --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT=$(realpath -m "$2"); shift 2 ;;
    --only) [ $# -ge 2 ] || die "--only needs a list"; ONLY=$2; shift 2 ;;
    --verify) [ $# -ge 2 ] || die "--verify needs an image"; VERIFY_ONLY=$(realpath "$2"); shift 2 ;;
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done
for b in $ONLY; do
  case " $PACK_BASES " in *" $b "*) ;; *) die "unknown pack base '$b' (have: $PACK_BASES)" ;; esac
done
command -v docker >/dev/null || die "docker is required"

tools_image() {
  docker image inspect "$TOOLS" >/dev/null 2>&1 && return 0
  printf '%s\n' "$TOOLS_DOCKERFILE" | docker build -q -t "$TOOLS" - >/dev/null || die "building $TOOLS failed"
}

verify() { # verify DIR/NAME.erofs: the Pill layout of the packed image
  local img=$1 name out
  name=$(basename "$img" .erofs)
  tools_image
  out=$(docker run --rm -i --network none -e IMG="$(basename "$img")" -e NAME="$name" -e PILL_VERSION \
    -e ANTIGRAVITY_ACP_VERSION -e ANTIGRAVITY_ACP_SHA512 -e ANTIGRAVITY_CLI_VERSION -e ANTIGRAVITY_CLI_SHA512 \
    -v "$(dirname "$img"):/img" "$TOOLS" sh -s <<'EOS' 2>&1
set -eu
fail() { echo "verify[$NAME]: FAIL $*"; exit 1; }
rm -rf /x && mkdir /x
fsck.erofs --extract=/x "/img/$IMG" >/dev/null || fail "fsck.erofs could not extract $IMG"
[ ! -e /x/.dockerenv ] || fail "/.dockerenv was packed"
file /x/usr/local/bin/sbx-guest-agent | grep -Eq 'statically linked|static-pie linked' || fail "sbx-guest-agent is not static"
for b in pill-node pill-shim; do
  f=/x/usr/local/bin/$b
  [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c '%a %u %g' "$f")" = "755 0 0" ] || fail "$b is not a 0755 root:root file"
done
rp=/x/etc/sysctl.d/90-home-sandbox-ports.conf
[ "$(stat -c '%a %u %g' "$rp")" = "644 0 0" ] && grep -qx 'net.ipv4.ip_local_reserved_ports = 41932' "$rp" || fail "reserved port 41932"
c=/x/usr/local/bin/claude
[ -f "$c" ] && [ ! -L "$c" ] && [ "$(stat -c '%a %u %g' "$c")" = "755 0 0" ] || fail "claude wrapper is not a 0755 root:root file"
printf '%s\n' '#!/bin/sh' 'export IS_SANDBOX=1' 'exec /opt/pill-harnesses/managed/bin/claude "$@"' | cmp -s - "$c" || fail "claude wrapper text"
for b in codex codex-security opencode pi muse; do
  [ "$(readlink "/x/usr/local/bin/$b")" = "/opt/pill-harnesses/managed/bin/$b" ] || fail "/usr/local/bin/$b link"
done
[ -z "$(find /x/opt/pill-harnesses ! -type l \( -perm /022 -o ! -user root -o ! -group root \) -print -quit)" ] ||
  fail "something under /opt/pill-harnesses others may write, or not root's"
ad=/x/opt/pill-harnesses/adapters
printf '%s\n' "$ANTIGRAVITY_ACP_SHA512" | cmp -s - "$ad/antigravity-acp/$ANTIGRAVITY_ACP_VERSION/.zeron-install-ok" || fail "ACP marker"
printf '%s\n' "$ANTIGRAVITY_CLI_SHA512" | cmp -s - "$ad/antigravity-cli/$ANTIGRAVITY_CLI_VERSION/.zeron-install-ok" || fail "CLI marker"
mk=/x/etc/home-sandbox/no-docker-autostart
case $NAME in
  pill-agent) [ -f "$mk" ] || fail "pill-agent lost the no-docker-autostart marker" ;;
  pill-rust)
    [ ! -e "$mk" ] || fail "pill-rust carries no-docker-autostart"
    [ -x /x/usr/bin/dockerd ] || fail "pill-rust has no dockerd"
    [ -d /x/usr/local/lib/rustlib/x86_64-unknown-linux-musl/lib ] || fail "musl target"
    for b in musl-gcc clang ld.lld; do [ -e "/x/usr/bin/$b" ] || fail "$b missing"; done
    ;;
esac
[ -z "$(ls -A /x/tmp)" ] || fail "/tmp is not empty"
echo "verify[$NAME]: OK ($(du -sb /x | cut -f1) bytes unpacked)"
du -sb /x | cut -f1 >"/img/.$NAME.unpacked"
rm -rf /x
EOS
  ) || die "$out"
  log "$out"
}

if [ -n "$VERIFY_ONLY" ]; then verify "$VERIFY_ONLY"; echo "PILL-PACK PASS (verify $(basename "$VERIFY_ONLY"))"; exit 0; fi

for i in home-sandbox/oss-dev home-sandbox/oss-docker; do
  docker image inspect "$i" >/dev/null 2>&1 && continue
  [ -n "$AGENT" ] || die "$i is missing: build the generic bases first (guest/build-oss-bases.sh) or pass --agent PATH"
  "$REPO/guest/build-oss-bases.sh" --agent "$AGENT" --out "$OUT/oss-bases" --only "dev docker" || die "build-oss-bases.sh failed"
  break
done

mkdir -p "$OUT/.dl-cache"
tools_image
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
fetch() { # fetch NAME URL SUM [sha512]
  local name=$1 url=$2 want=$3 algo=${4:-sha256} c=$OUT/.dl-cache/$3
  case $algo in
    sha256) [[ $want =~ ^[0-9a-f]{64}$ ]] || die "bad sha256 pin for $name" ;;
    sha512) [[ $want =~ ^[0-9a-f]{128}$ ]] || die "bad sha512 pin for $name" ;;
  esac
  if [ ! -f "$c" ] || [ "$("${algo}sum" "$c" | cut -d' ' -f1)" != "$want" ]; then
    log "fetch $url"
    curl -fsSL --retry 3 -o "$c.part" "$url" || die "download failed: $url"
    [ "$("${algo}sum" "$c.part" | cut -d' ' -f1)" = "$want" ] || { rm -f "$c.part"; die "$algo mismatch for $url"; }
    mv -f "$c.part" "$c"
  fi
  mkdir -p "$ctx/dl"
  ln -f "$c" "$ctx/dl/$name" 2>/dev/null || cp "$c" "$ctx/dl/$name"
}
fetch pill.tar.gz "$PILL_URL" "$PILL_SHA256"
fetch antigravity-acp.zip "$ANTIGRAVITY_ACP_URL" "$ANTIGRAVITY_ACP_SHA512" sha512
fetch antigravity-cli.tar.gz "$ANTIGRAVITY_CLI_URL" "$ANTIGRAVITY_CLI_SHA512" sha512
fetch rust-std-musl.tar.xz "$RUST_STD_MUSL_URL" "$RUST_STD_MUSL_SHA256"
log "every pinned download matches guest/packs/pill/versions-pill.env and guest/versions-oss-toolchains.env"
cp "$HERE/pill-agent.Dockerfile" "$HERE/pill-rust.Dockerfile" "$REPO/guest/bases/agy-smoke" \
  "$REPO/guest/bases/90-home-sandbox-ports.conf" "$ctx/"

build() { # build DOCKERFILE BASE TAG
  docker build -q -f "$ctx/$1" --build-arg "BASE=$2" --build-arg "PILL_VERSION=$PILL_VERSION" \
    --build-arg "RUST_VERSION=$RUST_VERSION" --build-arg "CLAUDE_CODE_VERSION=$CLAUDE_CODE_VERSION" \
    --build-arg "CODEX_VERSION=$CODEX_VERSION" --build-arg "CODEX_SECURITY_VERSION=$CODEX_SECURITY_VERSION" \
    --build-arg "OPENCODE_VERSION=$OPENCODE_VERSION" --build-arg "PI_CODING_AGENT_VERSION=$PI_CODING_AGENT_VERSION" \
    --build-arg "MUSE_VERSION=$MUSE_VERSION" \
    --build-arg "ANTIGRAVITY_ACP_VERSION=$ANTIGRAVITY_ACP_VERSION" --build-arg "ANTIGRAVITY_ACP_SHA512=$ANTIGRAVITY_ACP_SHA512" \
    --build-arg "ANTIGRAVITY_CLI_VERSION=$ANTIGRAVITY_CLI_VERSION" --build-arg "ANTIGRAVITY_CLI_SHA512=$ANTIGRAVITY_CLI_SHA512" \
    -t "$3" "$ctx" >/dev/null || die "docker build $3 failed"
  log "docker image $3"
}

offline() { # offline IMAGE: agy-smoke, then the image's pill-node takes the bake as it is (no network, read-only root)
  local img=$1 out err want
  out=$(docker run --rm --network none --user 0 --entrypoint /bin/sh -v "$ctx/agy-smoke:/agy-smoke:ro" \
    "$img" /agy-smoke "$ANTIGRAVITY_ACP_VERSION" "$ANTIGRAVITY_CLI_VERSION" 2>&1) || die "$img: agy-smoke failed offline: $out"
  err=$(mktemp)
  out=$(docker run --rm --network none --read-only --user 0 --entrypoint /usr/bin/env "$img" \
    -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/root \
    /usr/local/bin/pill-node install-harness antigravity --dir /opt/pill-harnesses/adapters 2>"$err") ||
    { rm -f "$err"; die "$img: install-harness antigravity failed offline: $out"; }
  want="antigravity-acp $ANTIGRAVITY_ACP_VERSION installed in /opt/pill-harnesses/adapters"$'\n'
  want+="antigravity-cli $ANTIGRAVITY_CLI_VERSION installed at /opt/pill-harnesses/adapters/antigravity-cli/$ANTIGRAVITY_CLI_VERSION/antigravity"
  [ "$out" = "$want" ] && [ ! -s "$err" ] || { rm -f "$err"; die "$img: install-harness antigravity did not take the bake: $out"; }
  want=$(python3 -I "$REPO/scripts/lib/check_harness_pins.py" "$PINS" --install-lines /opt/pill-harnesses/managed) ||
    { rm -f "$err"; die "check_harness_pins.py --install-lines failed"; }
  out=$(docker run --rm --network none --read-only --user 0 --entrypoint /usr/bin/env "$img" \
    -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/sh -c \
    'for x in claude-code codex codex-security opencode pi muse; do /usr/local/bin/pill-node install-harness "$x" --dir /opt/pill-harnesses/managed || exit 1; done' \
    2>"$err") || { rm -f "$err"; die "$img: install-harness (managed) failed offline: $out"; }
  [ "$out" = "$want" ] && [ ! -s "$err" ] || { rm -f "$err"; die "$img: install-harness did not take the managed harnesses as baked: $out"; }
  rm -f "$err"
  log "$img: adapters and managed harnesses taken offline on a read-only root"
}

case " $ONLY " in *" pill-agent "*) build pill-agent.Dockerfile home-sandbox/oss-dev home-sandbox/pack-pill-agent; offline home-sandbox/pack-pill-agent ;; esac
case " $ONLY " in
  *" pill-rust "*)
    build pill-agent.Dockerfile home-sandbox/oss-docker home-sandbox/pack-pill-agent-docker
    build pill-rust.Dockerfile home-sandbox/pack-pill-agent-docker home-sandbox/pack-pill-rust
    offline home-sandbox/pack-pill-rust
    ;;
esac

erofs_uuid() {
  local h
  h=$(printf 'home-sandbox pill pack %s' "$1" | sha256sum | cut -c1-32)
  printf '%s-%s-5%s-%x%s-%s\n' "${h:0:8}" "${h:8:4}" "${h:13:3}" $((0x${h:16:1} & 0x3 | 0x8)) "${h:17:3}" "${h:20:12}"
}
: >"$OUT/SHA256SUMS.new"
printf 'name\tbytes\tunpacked_bytes\tsha256\n' >"$OUT/bases.tsv.new"
for b in $PACK_BASES; do
  case " $ONLY " in *" $b "*) ;; *) continue ;; esac
  cid=$(docker create "home-sandbox/pack-$b" /sbin/sbx-init)
  if ! docker export "$cid" | tar --delete -f - .dockerenv >"$OUT/$b.rootfs.tar"; then
    docker rm -f "$cid" >/dev/null; rm -f "$OUT/$b.rootfs.tar"; die "exporting $b"
  fi
  docker rm -f "$cid" >/dev/null
  uuid=$(erofs_uuid "$b")
  docker run --rm --network none -v "$OUT:/img" "$TOOLS" sh -c \
    "rm -f /img/$b.erofs && mkfs.erofs --tar=f -zzstd,level=6 -T0 -U $uuid /img/$b.erofs /img/$b.rootfs.tar >/dev/null && chown $(id -u):$(id -g) /img/$b.erofs" ||
    die "mkfs.erofs $b failed"
  rm -f "$OUT/$b.rootfs.tar"
  verify "$OUT/$b.erofs"
  sum=$(sha256sum "$OUT/$b.erofs" | cut -d' ' -f1)
  printf '%s  %s\n' "$sum" "$b.erofs" >>"$OUT/SHA256SUMS.new"
  printf '%s\t%s\t%s\t%s\n' "$b" "$(stat -c %s "$OUT/$b.erofs")" "$(cat "$OUT/.$b.unpacked")" "$sum" >>"$OUT/bases.tsv.new"
done
mv -f "$OUT/SHA256SUMS.new" "$OUT/SHA256SUMS"
mv -f "$OUT/bases.tsv.new" "$OUT/bases.tsv"
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not verify"
echo "PILL-PACK PASS ($ONLY)"
