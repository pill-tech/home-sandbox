#!/bin/bash
# static-check.sh: the static gate of the Home Sandbox repository (CI's first job). Exit 0 only when everything passes.
#   1. bash -n / sh -n on every tracked shell script (dash -n on the POSIX installers)
#   2. shellcheck -x -S style (.shellcheckrc) on every tracked shell script: zero findings
#   3. busybox-sh syntax of the initramfs scripts embedded in installer/baremetal/launch-kexec-live.sh
#   4. python3 -m py_compile on every tracked Python file
#   5. systemd unit lint (scripts/lib/unit_lint.py) of the installers' units (templates linted as rendered)
#   6. secret scan of every tracked file (scripts/lib/secret_scan.py)
#   7. open-source hygiene (scripts/lib/oss_hygiene.py): its self-test, the core's Pill check, and the site /
#      personal identifier check over every tracked file; the SDKs' generated types against api/openapi.yaml
#   8. pins and contracts: every pins file well-formed, each digest in exactly one pins file and copied nowhere,
#      kernel/check-kconfig.py's self-test, the zot config renderer, the guest init (sbx-init) contracts, the egress
#      profiles, the host installer and its units, the optional plugin's invariants
#   9. executable bits, no `set -x` (it could print secrets)
#  10. cargo fmt --check and cargo clippy --workspace --all-targets -D warnings (--no-cargo: the caller runs cargo)
# Needs: bash, git, python3 with PyYAML, shellcheck; dash and busybox when installed; cargo unless --no-cargo.
set -uo pipefail
CARGO=1
for a in "$@"; do
  case $a in
    --no-cargo) CARGO=0 ;;
    -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "static-check: unknown argument $a" >&2; exit 2 ;;
  esac
done

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
cd "$REPO" || exit 2
FAIL=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=1; }

# FILES=() keeps the guard below working when the process substitution fails (no /dev/fd): mapfile never runs.
FILES=()
mapfile -t -d '' FILES < <(git ls-files -z -co --exclude-standard | sort -z)   # -z: no core.quotePath quoting
# Fail closed: an empty list (git failed, or process substitution broke) must not pass as "nothing found".
if [ "${#FILES[@]}" -eq 0 ]; then bad "no files from git ls-files (git failed or process substitution broken)"; echo; echo "static-check: FAIL"; exit 1; fi
SH_BASH=() SH_POSIX=() PY=()
for f in "${FILES[@]}"; do
  [ -f "$f" ] || continue
  case $f in tests/fixtures/*) continue ;; esac   # verbatim upstream excerpts, not our code
  case $f in *.py) PY+=("$f"); continue ;; esac
  first=$(head -n 1 "$f" 2>/dev/null)
  case $first in
    '#!/bin/bash'* | '#!/usr/bin/env bash'*) SH_BASH+=("$f") ;;
    '#!/bin/sh'*) SH_POSIX+=("$f") ;;
    *python3*) PY+=("$f") ;;
  esac
  case $f in *.sh) [[ $first == '#!'* ]] || bad "$f: .sh file without a shebang" ;; esac
done

# 6 first: the secret scan reports even when the tree is not this repository.
if python3 scripts/lib/secret_scan.py "${FILES[@]}"; then ok "secret scan (${#FILES[@]} files)"; else bad "secret scan"; fi

# 1. syntax
for f in "${SH_BASH[@]}"; do bash -n "$f" || bad "bash -n $f"; done
for f in "${SH_POSIX[@]}"; do sh -n "$f" || bad "sh -n $f"; done
if command -v dash >/dev/null 2>&1; then
  for f in installer/host/install.sh installer/host/uninstall.sh; do
    [ ! -f "$f" ] || dash -n "$f" || bad "dash -n $f"
  done
fi
ok "syntax: ${#SH_BASH[@]} bash, ${#SH_POSIX[@]} sh scripts"

# 2. shellcheck
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -x -S style "${SH_BASH[@]}" "${SH_POSIX[@]}"; then ok "shellcheck $(shellcheck --version | sed -n 's/^version: //p'): 0 findings"; else bad "shellcheck findings above"; fi
else
  bad "shellcheck not installed"
fi

# 3. the initramfs scripts of the kexec launcher (casper-bottom hook + verify-iso) run under busybox sh
K=installer/baremetal/launch-kexec-live.sh
if [ -f "$K" ]; then
  for fn in hook_script verifier_script; do
    hook=$(mktemp)
    if HS_SOURCE_ONLY=1 bash -c ". $K && $fn" >"$hook" && [ -s "$hook" ] && sh -n "$hook" &&
      { ! command -v shellcheck >/dev/null || shellcheck -s sh -S style "$hook"; }; then ok "initramfs $fn syntax"; else bad "initramfs $fn"; fi
    if command -v busybox >/dev/null 2>&1; then busybox sh -n "$hook" && ok "initramfs $fn (busybox sh -n)" || bad "busybox sh -n $fn"; fi
    rm -f "$hook"
  done
fi

# 4. python
pyc=$(mktemp -d)
for f in "${PY[@]}"; do PYTHONPYCACHEPREFIX=$pyc python3 -m py_compile "$f" || bad "py_compile $f"; done
rm -rf "$pyc"
ok "py_compile: ${#PY[@]} files"

# 5. systemd units
for d in installer/host/systemd installer/baremetal/files; do
  [ -d "$d" ] || { bad "$d missing"; continue; }
  if python3 scripts/lib/unit_lint.py "$d" "$REPO"; then ok "unit lint $d"; else bad "unit lint $d"; fi
done

# 7. open-source hygiene: the scanner's own rules, the core (no Pill, no site), and every tracked file (no site)
if python3 -I scripts/lib/oss_hygiene.py --self-test >/dev/null; then ok "oss hygiene scanner self-test"
else bad "oss hygiene scanner self-test (scripts/lib/oss_hygiene.py --self-test)"; fi
if python3 -I scripts/lib/oss_hygiene.py --core-pill-check; then ok "oss hygiene: no Pill or site identifier in the core"
else bad "oss hygiene: Pill or site identifiers in the core (scripts/lib/oss_hygiene.py --core-pill-check)"; fi
if python3 -I scripts/lib/oss_hygiene.py --site-check "${FILES[@]}"; then ok "oss hygiene: no site or personal identifier in any of ${#FILES[@]} tracked files"
else bad "oss hygiene: site or personal identifiers (scripts/lib/oss_hygiene.py --site-check)"; fi

# The SDKs' wire types are what scripts/generate-sdks.py makes of api/openapi.yaml.
if python3 -I scripts/generate-sdks.py --check; then ok "SDK types up to date with api/openapi.yaml"; else bad "SDK types out of date: run scripts/generate-sdks.py"; fi

# 8. pins: one value, one file
P2=host/versions-phase2.env PT=guest/versions-oss-toolchains.env PO=guest/versions-oss.env
PP=guest/packs/pill/versions-pill.env PV=provision/versions.env
PINFILES=("$P2" "$PT" "$PO" "$PP" "$PV")
pins_ok=1
for pf in "${PINFILES[@]}"; do [ -f "$pf" ] || { bad "pins file $pf missing"; pins_ok=0; }; done
if [ "$pins_ok" = 1 ]; then
  n=0
  for pf in "${PINFILES[@]}"; do
    # Only KEY=value lines and comments: a pins file runs nothing when sourced.
    other=$(grep -vnE '^(#.*|[A-Z][A-Z0-9_]*=("[^"`$\\]*"|[^ "`$\\;&|<>()]*))?$' "$pf" || true)
    [ -z "$other" ] || { bad "$pf: not a KEY=value line: $other"; pins_ok=0; }
    while IFS='=' read -r k v; do
      case $k in *_SHA256) [[ $v =~ ^[0-9a-f]{64}$ ]] || { bad "$pf: $k is not a sha256"; pins_ok=0; } ;;
        *_SHA512) [[ $v =~ ^[0-9a-f]{128}$ ]] || { bad "$pf: $k is not a sha512"; pins_ok=0; } ;;
        *) continue ;; esac
      # Allowed beside its pins file: host/pill-harness-pins.json (Pill's own pins file, verbatim) for the adapters.
      others=$(git grep -l "$v" -- ":!$pf" ':!host/pill-harness-pins.json' 2>/dev/null || true)
      [ -z "$others" ] || { bad "$k value duplicated in: $others"; pins_ok=0; }
      n=$((n + 1))
    done < <(grep -E '^[A-Z0-9_]+=' "$pf")
  done
  dupk=$(cat "${PINFILES[@]}" | sed -n 's/^\([A-Z0-9_]*\)=.*/\1/p' | sort | uniq -d)
  [ -z "$dupk" ] || { bad "pin keys defined in more than one pins file: $dupk"; pins_ok=0; }
  grep -qE '^PHASE3_BUILD_IMAGE=[a-z0-9.:/-]+@sha256:[0-9a-f]{64}$' "$PT" && grep -qE '^PHASE3_EROFS_TOOLS_IMAGE=[a-z0-9.:/-]+@sha256:[0-9a-f]{64}$' "$PT" ||
    { bad "$PT: the build and packing images are not pinned by digest"; pins_ok=0; }
  grep -q '^OSS_BASES="base dev docker"$' "$PO" || { bad "$PO: OSS_BASES"; pins_ok=0; }
  grep -qE '^PILL_SHA256=[0-9a-f]{64}$' "$PP" || { bad "$PP: PILL_SHA256"; pins_ok=0; }
  [ "$n" -ge 15 ] || { bad "only $n digest pins found"; pins_ok=0; }
  [ "$pins_ok" = 0 ] || ok "pins: ${#PINFILES[@]} files, $n digests, each in one pins file and copied nowhere, no key twice"
fi
# The builders source exactly their pins files.
[ "$(grep -E '^\. ' guest/build-oss-bases.sh)" = '. "$REPO/host/versions-phase2.env"
. "$HERE/versions-oss-toolchains.env"
. "$HERE/versions-oss.env"' ] && [ "$(grep -E '^\. ' scripts/build-release.sh)" = '. "$REPO/host/versions-phase2.env"
. "$REPO/guest/versions-oss-toolchains.env"' ] && ok "build-oss-bases.sh and build-release.sh source exactly their pins files" ||
  bad "guest/build-oss-bases.sh / scripts/build-release.sh source other files than their pins"
# Pinned downloads arrive checked in dl/: the base Dockerfiles fetch nothing themselves.
fetchers=$(grep -lE '\b(curl|wget)\b' guest/bases/base.Dockerfile guest/bases/dev.Dockerfile guest/bases/docker.Dockerfile || true)
[ -z "$fetchers" ] && ok "base Dockerfiles download nothing themselves" || bad "downloads (or the words) in: $fetchers"
if python3 -I kernel/check-kconfig.py --self-test; then ok "kconfig fragment covers the spec"; else bad "kconfig fragment"; fi
if python3 -I host/oci-cache/render-zot-config.py --print --credentials /nonexistent >/dev/null; then ok "zot config renders and validates"; else bad "zot config"; fi
zok=1
for addr in 0.0.0.0 192.168.1.10 100.64.0.10 127.0.0.1; do
  if python3 -I host/oci-cache/render-zot-config.py --print --address "$addr" --credentials /nonexistent >/dev/null 2>&1; then bad "zot renderer accepted bind $addr"; zok=0; fi
done
[ "$zok" = 0 ] || ok "zot renderer refuses 0.0.0.0 / LAN / tailnet / loopback binds"
if python3 -I -c 'import json,sys; d=json.load(open("guest/docker/daemon.json")); sys.exit(0 if d["features"]["containerd-snapshotter"] is True and d["mtu"]==1380 and "registry-mirrors" not in d else 1)' &&
  python3 -I -c 'import json,sys; d=json.load(open("guest/bases/daemon.json")); sys.exit(0 if d["features"]["containerd-snapshotter"] is True and d["mtu"]==1380 and "registry-mirrors" not in d else 1)'; then
  ok "guest daemon.json (containerd snapshotter, MTU 1380, no registry-mirrors)"
else
  bad "guest/docker/daemon.json or guest/bases/daemon.json"
fi
# sbx-init (the guest's PID 1): /dev links, RLIMIT_NOFILE before tini, dockerd only where asked and when installed.
I=guest/rootfs/sbin/sbx-init
if command -v busybox >/dev/null 2>&1; then busybox sh -n "$I" && ok "sbx-init (busybox sh -n)" || bad "busybox sh -n sbx-init"; fi
dl=1
for l in 'fd:/proc/self/fd' 'stdin:/proc/self/fd/0' 'stdout:/proc/self/fd/1' 'stderr:/proc/self/fd/2'; do
  grep -qE "(^| )${l}( |;|$)" "$I" || { bad "sbx-init dev_links lacks /dev/${l%%:*} -> ${l#*:}"; dl=0; }
done
sed -n '/^stage2() {$/,/^}$/p' "$I" | grep -qx '  dev_links /dev' || { bad "sbx-init stage2 does not make the /dev links"; dl=0; }
[ "$dl" = 0 ] || ok "sbx-init Stage 2 makes /dev/fd + /dev/std{in,out,err}"
sed -n '/^stage2() {$/,/^}$/p' "$I" | sed -n '/^  nofile 65536$/,$p' | grep -q 'exec /usr/bin/tini' &&
  ok "sbx-init Stage 2 raises RLIMIT_NOFILE to 65536 before tini" || bad "sbx-init: nofile 65536 not called in stage2 before tini"
sed -n '/^stage2() {$/,/^}$/p' "$I" | sed -n '/^  hosts \/etc\/hosts$/,$p' | grep -q 'exec /usr/bin/tini' &&
  ok "sbx-init Stage 2 gives /etc/hosts localhost before tini" || bad "sbx-init: hosts /etc/hosts not called in stage2 before tini"
sed -n '/^stage2() {$/,/^}$/p' "$I" | sed -n '/^  binfmt_misc \/proc\/sys\/fs\/binfmt_misc$/,$p' | grep -q 'exec /usr/bin/tini' &&
  grep -q '^# binfmt-misc: Stage 2 mounts binfmt_misc' guest/build-oss-bases.sh &&
  ok "sbx-init Stage 2 mounts binfmt_misc before tini, checked at build" ||
  bad "sbx-init binfmt_misc: not called in stage2 before tini, or not checked by build-oss-bases.sh"
s3=$(sed -n '/^stage3() {$/,/^}$/p' "$I")
grep -qx '  if docker_autostart "$cmdline" /etc/home-sandbox/no-docker-autostart; then' <<<"$s3" &&
  grep -q 'if command -v dockerd >/dev/null 2>&1; then' <<<"$s3" &&
  grep -q 'no-docker-autostart' guest/bases/base.Dockerfile && grep -q 'rm -f /etc/home-sandbox/no-docker-autostart' guest/bases/docker.Dockerfile &&
  ok "dockerd: autostarted only on the docker base, supervised only when installed" ||
  bad "sbx-init docker_autostart / dockerd guard, or the bases' no-docker-autostart marker"
grep -q 'echo -1000 >/proc/self/oom_score_adj' "$I" && ok "sbx-init: guest agent oom_score_adj -1000" || bad "sbx-init: agent not OOM-protected"
# The egress profiles: direct-nat (blocked4 dropped + NAT, never a policy drop on an existing host), none, the alias.
if python3 -I - host/netns/sbx_render.py <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("r", sys.argv[1]); r = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
def cfg(**o):
    c = dict(r.DEFAULTS); c.update(o); return r.validate(c)
dn = r.nft_host(cfg(SBX_EGRESS_PROFILE="direct-nat", SBX_DNS="1.1.1.1"))
assert 'counter drop comment "sandbox-blocked4-drop"' in dn and "masquerade" in dn and "policy drop" not in dn
lock = r.nft_host(cfg(SBX_EGRESS_PROFILE="direct-nat", SBX_DNS="1.1.1.1"), lock_wan="eth0")
assert 'oifname != "br-sbx" meta nfproto ipv4 counter drop comment "sandbox-wan-no-transit"' in lock
no = r.nft_host(cfg(SBX_EGRESS_PROFILE="none"))
assert 'iifname "br-sbx" counter drop comment "sandbox-egress-none"' in no and "masquerade" not in no
assert r.nft_host(cfg(SBX_EGRESS_PROFILE="wireguard-vpn")) == r.nft_host(cfg())
for bad in ("10.64.0.1", "192.168.1.1", "100.100.100.100"):
    try:
        cfg(SBX_EGRESS_PROFILE="direct-nat", SBX_DNS=bad)
    except r.Bad:
        continue
    raise AssertionError(f"direct-nat accepted SBX_DNS={bad}")
PY
then ok "egress profiles: direct-nat (blocked4 drop + NAT, IPv4 transit lock, no policy drop), none, wireguard-vpn alias, no LAN DNS"
else bad "host/netns/sbx_render.py egress profiles"; fi
# The host installer: POSIX sh, SHA256SUMS before install, credentials kept, the token never read back, its units.
IS=installer/host/install.sh U=installer/host/systemd
head -n 1 "$IS" | grep -qx '#!/bin/sh' && grep -q 'die "checksum mismatch' "$IS" && grep -q 'refusing an unlisted file' "$IS" &&
  grep -q 'daemon.env and api-token exist: kept' "$IS" && ! grep -qE 'cat "\$ETC/api-token"|echo "\$tok' "$IS" &&
  grep -qxF "DEFAULT_RELEASE_REPO=''  # stamped by scripts/build-release.sh --release-repo" "$IS" &&
  grep -q 'ReadWritePaths=@READ_WRITE_PATHS@ /var/lib/home-sandbox /run/home-sandboxd' "$U/home-sandboxd.service.in" &&
  grep -qx 'OOMPolicy=continue' "$U/home-sandboxd.service.in" && grep -qx 'KillMode=mixed' "$U/home-sandboxd.service.in" &&
  ! grep -q '^OOMScoreAdjust' "$U/home-sandboxd.service.in" &&
  ! grep -E '^After=' "$U/home-sandbox-egress.service" | grep -q 'docker\.service' &&
  ok "host installer: POSIX sh, checksum gate, credentials kept, token never read back, unstamped, the units' hardening" ||
  bad "installer/host: shebang, checksum gate, credential preservation, release stamp line or the unit templates"
# The optional plugin: never reads a secret from disk, no client-side failover, fails fast.
PS=orchestrator/crates/pill-sandbox-home/src
if [ -d "$PS" ]; then
  if grep -rnE 'api-token|/etc/home-sandbox' "$PS"; then bad "pill-sandbox-home refers to a token file"; else ok "pill-sandbox-home reads no secret from disk"; fi
  grep -q 'CONNECT_TIMEOUT: Duration = Duration::from_millis(350)' "$PS/http.rs" && ok "plugin connect timeout 350 ms" || bad "plugin connect timeout is not 350 ms"
  if grep -rniE 'failover|fallback_url|secondary_url' "$PS" | grep -viE '^[^:]+:[0-9]+:\s*//'; then
    bad "pill-sandbox-home implements a client-side failover (the hub owns it)"
  else
    ok "no client-side failover in pill-sandbox-home"
  fi
fi

# 9. consistency
for f in "${SH_BASH[@]}" "${SH_POSIX[@]}" "${PY[@]}"; do
  case $f in tests/*/* | */lib/* | sdk/*) continue ;; esac  # sourced libraries, test modules, the SDKs' modules
  [ -x "$f" ] || bad "$f is not executable"
done
if grep -nE '^[[:space:]]*set -[a-z]*x' "${SH_BASH[@]}" "${SH_POSIX[@]}"; then bad "set -x found (could print secrets)"; else ok "no set -x"; fi

# 10. cargo
if [ "$CARGO" = 1 ]; then
  if command -v cargo >/dev/null 2>&1; then
    if (cd orchestrator && cargo fmt --all -- --check); then ok "cargo fmt --check"; else bad "cargo fmt --check"; fi
    if (cd orchestrator && cargo clippy --workspace --all-targets -q -- -D warnings); then ok "cargo clippy -D warnings"; else bad "cargo clippy"; fi
  else
    bad "cargo not installed (use --no-cargo only when the caller runs cargo itself)"
  fi
fi

echo
if [ "$FAIL" = 0 ]; then echo "static-check: PASS"; else echo "static-check: FAIL"; fi
exit "$FAIL"
