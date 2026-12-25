#!/bin/bash
# The open-source EROFS bases without Docker: recipe hygiene (no fetchers in the Dockerfiles, no Pill, pins
# single-sourced), sbx-init's dockerd guard, and build-oss-bases.sh's argument handling.
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
B=$REPO/guest/bases
OSS_DF=("$B/base.Dockerfile" "$B/dev.Dockerfile" "$B/docker.Dockerfile")
OSS_FILES=("${OSS_DF[@]}" "$B/oss-base.packages" "$B/oss-dev.packages" "$B/oss-docker.packages" "$REPO/guest/versions-oss.env"
  "$REPO/guest/versions-oss-toolchains.env" "$REPO/guest/build-oss-bases.sh")
S=$REPO/guest/build-oss-bases.sh
I=$REPO/guest/rootfs/sbin/sbx-init

echo "-- recipes"
for f in "${OSS_FILES[@]}"; do [ -f "$f" ] && t_ok "exists: ${f#"$REPO"/}" || t_fail "missing: ${f#"$REPO"/}"; done
assert_eq "$(grep -lE '\b(curl|wget)\b' "${OSS_DF[@]}" | wc -l | tr -d ' ')" 0 "no curl/wget word in base/dev/docker.Dockerfile (static-check: dl/ only)"
assert_eq "$(grep -liE 'pill' "${OSS_FILES[@]}" | wc -l | tr -d ' ')" 0 "no Pill in the open-source base recipes, pins or builder"
assert_eq "$(grep -lE '41932|90-home-sandbox-ports|pill-harnesses' "${OSS_FILES[@]}" | wc -l | tr -d ' ')" 0 \
  "no reserved port 41932 or harness folders in the open-source recipes"
for f in "${OSS_DF[@]}"; do
  n=$(basename "$f")
  assert_match "$(cat "$f")" '^ARG BASE' "$n: ARG BASE"
  assert_match "$(cat "$f")" '^FROM \$\{BASE\}$' "$n: FROM \${BASE}"
  assert_no_match "$(grep -E '^(ADD|RUN .*https?://)' "$f" || true)" '.' "$n: no ADD, no URL fetched in a RUN"
done
assert_contains "$(cat "$B/dev.Dockerfile")" "ARG BASE=home-sandbox/oss-base" "dev builds on oss-base"
assert_contains "$(cat "$B/docker.Dockerfile")" "ARG BASE=home-sandbox/oss-dev" "docker builds on oss-dev"
assert_contains "$(cat "$B/base.Dockerfile")" ">/etc/home-sandbox/no-docker-autostart" "base writes the no-docker-autostart marker"
assert_contains "$(cat "$B/base.Dockerfile")" "chmod 0644 /etc/home-sandbox/no-docker-autostart" "... 0644"
assert_not_contains "$(cat "$B/dev.Dockerfile")" "rm -f /etc/home-sandbox/no-docker-autostart" "dev keeps base's marker"
assert_not_contains "$(cat "$B/dev.Dockerfile")" ">/etc/home-sandbox/no-docker-autostart" "... and does not rewrite it"
assert_contains "$(cat "$B/docker.Dockerfile")" "rm -f /etc/home-sandbox/no-docker-autostart" "docker removes the marker (dockerd autostarts)"
assert_contains "$(cat "$B/docker.Dockerfile")" "COPY dl/docker.asc /etc/apt/keyrings/docker.asc" "Docker's apt key comes from dl/ (fingerprint-checked)"
assert_contains "$(cat "$B/docker.Dockerfile")" "COPY certs.d/ /etc/containerd/certs.d/" "docker: containerd hosts.toml mirrors"
for f in go.tar.gz node24.tar.xz rust.tar.xz bun.zip uv.tar.gz; do
  assert_contains "$(cat "$B/dev.Dockerfile")" "dl/$f" "dev takes $f from dl/"
done
assert_no_match "$(cat "$B/dev.Dockerfile")" "rustup\.rs|sh\.rustup" "dev: no rustup"
for p in "$B"/oss-*.packages; do
  bad=$(grep -v '^#' "$p" | grep -vxE '[a-z0-9][a-z0-9.+-]+' || true)
  assert_eq "$bad" "" "$(basename "$p"): one package name per line"
done
for k in curl wget git jq ripgrep fd-find tini zstd erofs-utils; do assert_match "$(cat "$B/oss-base.packages")" "^$k\$" "base package $k"; done
# A base must be able to build others from OCI images (`sbx-guest-agent build-oci`: curl, mkfs.erofs, fsck.erofs).
if [ -f "$B/common.Dockerfile" ]; then   # the site tree's own bases, where they exist
  assert_match "$(grep -v '^#' "$B/common.Dockerfile")" '(^| )erofs-utils( |$)' "common.Dockerfile: erofs-utils"
fi
assert_match "$(cat "$S")" '^has .* mkfs\.erofs fsck\.erofs ' "build-oss-bases.sh verifies mkfs.erofs and fsck.erofs"
assert_contains "$(cat "$S")" 'mkfs.erofs --help 2>&1 | grep -wE "zstd|lz4hc"' "... and probes a compressor the builder can use"
for k in docker-ce containerd.io docker-compose-plugin docker-buildx-plugin; do assert_match "$(cat "$B/oss-docker.packages")" "^$k\$" "docker package $k"; done

echo "-- pins single-sourced"
P2=$REPO/host/versions-phase2.env PT=$REPO/guest/versions-oss-toolchains.env PV=$REPO/provision/versions.env
PP=$REPO/guest/packs/pill/versions-pill.env O=$REPO/guest/versions-oss.env
PINFILES=("$P2" "$PT" "$PV" "$PP" "$O")
for f in "$REPO"/host/versions-phase[3-9].env; do [ -f "$f" ] && PINFILES+=("$f"); done   # a tree's site-only pins, if any
assert_match "$(cat "$O")" '^OSS_BASES="base dev docker"$' "OSS_BASES"
assert_match "$(cat "$O")" '^UV_SHA256=[0-9a-f]{64}$' "UV_SHA256 is a sha256"
assert_match "$(cat "$O")" '^UV_URL=https://github\.com/astral-sh/uv/releases/download/[0-9.]+/uv-x86_64-unknown-linux-gnu\.tar\.gz$' "UV_URL"
v=$(sed -n 's/^UV_VERSION=//p' "$O")
assert_contains "$(sed -n 's/^UV_URL=//p' "$O")" "/$v/" "UV_URL names UV_VERSION"
for k in GO NODE24 BUN RUST RUST_STD_MUSL; do
  assert_match "$(cat "$PT")" "^${k}_SHA256=[0-9a-f]{64}\$" "$k pinned by sha256 in versions-oss-toolchains.env"
done
for k in PHASE3_BUILD_IMAGE PHASE3_EROFS_TOOLS_IMAGE; do
  assert_match "$(cat "$PT")" "^$k=[a-z0-9.:/-]+@sha256:[0-9a-f]{64}\$" "$k pinned by digest"
done
# One value, one file: every pinned digest lives in exactly one pins file and is repeated in no recipe or builder.
CONSUMERS=("${OSS_DF[@]}" "$S" "$REPO"/guest/packs/pill/build-pill-pack.sh "$REPO"/guest/packs/pill/*.Dockerfile)
G=$REPO/scripts/lib/oss-p3-gate-bases.sh   # the site tree's bases gate, where it exists
[ ! -f "$G" ] || CONSUMERS+=("$G")
multi=0 copied=0 n=0
while read -r h; do
  n=$((n + 1))
  [ "$(grep -l "$h" "${PINFILES[@]}" | wc -l | tr -d ' ')" = 1 ] || multi=$((multi + 1))
  ! grep -lq "$h" "${CONSUMERS[@]}" 2>/dev/null || copied=$((copied + 1))
done < <(grep -ohE '\b[0-9a-f]{64}\b|\b[0-9a-f]{128}\b' "${PINFILES[@]}" | sort -u)
[ "$n" -ge 10 ] && t_ok "$n pinned digests read" || t_fail "only $n pinned digests read"
assert_eq "$multi" 0 "no pinned digest in two pins files"
assert_eq "$copied" 0 "no pinned digest copied into a recipe or builder"
dupk=$(cat "${PINFILES[@]}" | sed -n 's/^\([A-Z0-9_]*\)=.*/\1/p' | sort | uniq -d)
assert_eq "$dupk" "" "no pin key defined in two pins files"
# The builders source exactly their pins files, nothing else.
assert_eq "$(grep -E '^\. ' "$S")" '. "$REPO/host/versions-phase2.env"
. "$HERE/versions-oss-toolchains.env"
. "$HERE/versions-oss.env"' "build-oss-bases.sh sources versions-phase2.env, versions-oss-toolchains.env, versions-oss.env only"
assert_eq "$(grep -E '^\. ' "$REPO/guest/packs/pill/build-pill-pack.sh")" '. "$REPO/host/versions-phase2.env"
. "$REPO/guest/versions-oss-toolchains.env"
. "$HERE/versions-pill.env"' "build-pill-pack.sh sources versions-phase2.env, versions-oss-toolchains.env, versions-pill.env only"
assert_eq "$(grep -E '^\. ' "$REPO/scripts/build-release.sh")" '. "$REPO/host/versions-phase2.env"
. "$REPO/guest/versions-oss-toolchains.env"' "build-release.sh sources versions-phase2.env, versions-oss-toolchains.env only"
got=$(bash -c 'set -eu; REPO=$1 HERE=$1/guest; . "$REPO/host/versions-phase2.env"; . "$HERE/versions-oss-toolchains.env"; . "$HERE/versions-oss.env"
  echo "$GO_URL $NODE24_URL $PNPM_VERSION $BUN_URL $RUST_URL $UV_URL $PHASE3_BUILD_IMAGE $DOCKER_APT_KEY_FPR"' _ "$REPO" 2>&1)
assert_match "$got" '^https://go\.dev/.* https://nodejs\.org/.* 10\.[0-9.]+ https://.*bun.* https://static\.rust-lang\.org/.* https://github\.com/astral-sh/uv/.* ubuntu:24\.04@sha256:[0-9a-f]{64} [0-9A-F]{40}$' \
  "build-oss-bases.sh's pins resolve with no other pins file"
assert_contains "$(cat "$S")" 'fetch uv.tar.gz "$UV_URL" "$UV_SHA256"' "uv fetched by its pin"
assert_contains "$(cat "$S")" '"$DOCKER_APT_KEY_FPR"' "Docker apt key checked against DOCKER_APT_KEY_FPR"
assert_contains "$(cat "$S")" 'mkfs.erofs --tar=f -zzstd,level=6 -T0 -U' "zstd 6, fixed timestamps and UUID"
assert_contains "$(cat "$S")" 'tar --delete -f - .dockerenv' "/.dockerenv stripped"
assert_contains "$(cat "$S")" 'fsck.erofs --extract=/x' "verified by full extraction"
assert_contains "$(cat "$S")" 'docker run --rm --network none --user 0' "--version probes offline"
assert_no_match "$(grep -rhE --exclude=versions-pill.env 'redpill\.[0-9]' "$REPO/guest" || true)" '.' \
  "no Pill release literal in guest/ (incl. packs) outside guest/packs/pill/versions-pill.env"

echo "-- sbx-init dockerd guard"
sh -n "$I" && t_ok "sbx-init: sh -n" || t_fail "sbx-init: sh -n"
s3=$(sed -n '/^stage3() {$/,/^}$/p' "$I")
assert_match "$s3" '^  if docker_autostart "\$cmdline" /etc/home-sandbox/no-docker-autostart; then$' "stage3 keeps the exact docker_autostart line"
assert_eq "$(grep -c 'supervise dockerd' <<<"$s3")" 1 "dockerd supervised once"
n_auto=$(grep -n 'if docker_autostart' <<<"$s3" | cut -d: -f1)
n_cmd=$(grep -n 'if command -v dockerd >/dev/null 2>&1; then' <<<"$s3" | cut -d: -f1)
n_sup=$(grep -n 'supervise dockerd dockerd' <<<"$s3" | cut -d: -f1)
[ -n "$n_auto" ] && [ -n "$n_cmd" ] && [ -n "$n_sup" ] && [ "$n_auto" -lt "$n_cmd" ] && [ "$n_cmd" -lt "$n_sup" ] &&
  t_ok "command -v dockerd guard between docker_autostart and supervise" || t_fail "dockerd guard order"
# Run the real stage3() with stubs: autostart asked for, with and without a dockerd on PATH.
mkdir -p "$T_TMP/fakebin"
printf '#!/bin/sh\nexit 0\n' >"$T_TMP/fakebin/dockerd"
chmod +x "$T_TMP/fakebin/dockerd"
printf '%s\n' "$s3" | sed "s|/var/log/dockerd.log|$T_TMP/dockerd.log|" >"$T_TMP/s3"   # never the host's /var/log
run3() { # stage3's dockerd line writes to the (redirected) log: the stub's SUPERVISE line lands there
  rm -f "$T_TMP/dockerd.log"
  { PATH=$1 /bin/sh -c 'log() { echo "LOG $*"; }; supervise() { echo "SUPERVISE $1"; }; docker_autostart() { return 0; }
    . "$1"; stage3 2>/dev/null' _ "$T_TMP/s3" 2>/dev/null; cat "$T_TMP/dockerd.log" 2>/dev/null; } | sort
}
out=$(run3 "$T_TMP/fakebin")
assert_contains "$out" "SUPERVISE dockerd" "dockerd on PATH: supervised"
out=$(run3 "$T_TMP/none")
assert_not_contains "$out" "SUPERVISE dockerd" "no dockerd on PATH: never supervised (no restart spin)"
assert_contains "$out" "LOG dockerd not installed; skipping autostart" "... and says so"
assert_contains "$out" "SUPERVISE sbx-guest-agent" "the agent is supervised either way"

echo "-- build-oss-bases.sh arguments"
out=$(bash "$S" --help 2>&1); assert_rc $? 0 "--help"
assert_contains "$out" "--verify DIR/NAME.erofs" "--help documents --verify"
out=$(bash "$S" 2>&1); assert_rc $? 1 "no --agent refused"
assert_contains "$out" "--agent PATH" "says --agent is required"
assert_contains "$out" "OSS-BASES FAIL" "prints the FAIL summary"
out=$(bash "$S" --agent /nonexistent/agent 2>&1); assert_rc $? 1 "a missing agent file refused"
out=$(bash "$S" --only "base generic" --agent "$S" 2>&1); assert_rc $? 1 "an unknown base refused"
assert_contains "$out" "unknown base 'generic'" "names the unknown base"
out=$(bash "$S" --bogus 2>&1); assert_rc $? 1 "unknown argument refused"

echo "-- build-release.sh: a release's version is the workspace's"
BR=$REPO/scripts/build-release.sh
WSV=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\([^"]*\)"$/\1/p' "$REPO/orchestrator/Cargo.toml" | head -n 1)
assert_match "$WSV" '^[0-9]+\.[0-9]+\.[0-9]+$' "workspace version $WSV"
# Cargo.lock: the local packages (no source line) are the workspace crates, each at the workspace version.
assert_eq "$(awk -v v="$WSV" '/^\[\[package\]\]/ { if (n != "" && !src && ver == v) c++; n = ""; src = 0; ver = "" }
  /^name = / { n = $3 } /^version = / { ver = $3; gsub(/"/, "", ver) } /^source = / { src = 1 }
  END { if (n != "" && !src && ver == v) c++; print c + 0 }' "$REPO/orchestrator/Cargo.lock")" \
  "$(find "$REPO/orchestrator/crates" -mindepth 2 -maxdepth 2 -name Cargo.toml -exec grep -l '^version.workspace = true$' {} + | wc -l | tr -d ' ')" \
  "Cargo.lock: every workspace crate at $WSV"
mkdir -p "$T_TMP/full" && : >"$T_TMP/full/x"   # a non-empty --out: build-release.sh stops there, before any build
out=$(bash "$BR" --version v9.8.7 --out "$T_TMP/rel-v987" --bins-only 2>&1); assert_rc $? 1 "a release version other than the workspace's refused"
assert_contains "$out" "the workspace version is $WSV" "says why"
[ ! -e "$T_TMP/rel-v987" ] && t_ok "refused before --out is made" || t_fail "--out made before the version check"
for v in "v$WSV" v0.0.0-ci v0.0.0-dev v9.8.7-rc1; do
  out=$(bash "$BR" --version "$v" --out "$T_TMP/full" --bins-only 2>&1)
  assert_contains "$out" "is not empty" "--version $v passes the version check"
done
t_done
