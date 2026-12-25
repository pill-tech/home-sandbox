#!/bin/bash
# installer/host/install.sh under --root (no root, no disk, no network): a fake release directory with its
# SHA256SUMS, run by dash (POSIX sh) when present. Checksums, layout, modes, units, egress.env, idempotency, the
# token never printed, --reinit, the refusals, --without-http-bridge, --help, --dry-run and --uninstall [--purge].
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
I=$REPO/installer/host/install.sh
SH=$(command -v dash || echo sh)
echo "(running install.sh with $SH)"

# --- a fake release ---------------------------------------------------------------------------------------------
VER=v0.0.0-test
mk_release() { # mk_release DIR
  local d=$1 t=$T_TMP/build/home-sandbox-$VER
  rm -rf "$T_TMP/build" "$d"
  mkdir -p "$t/bin" "$t/libexec" "$t/installer/systemd" "$t/api" "$d"
  # hsbx: `init` writes daemon.env + a fresh token (0600) like the real one; refuses existing files without --yes.
  cat >"$t/bin/hsbx" <<'H'
#!/bin/sh
set -eu
[ "$1" = init ] || { echo "fake hsbx: $*" >&2; exit 0; }
shift
out="" pool="" dry=0 yes=0
while [ $# -gt 0 ]; do
  case $1 in --output-dir) out=$2; shift 2 ;; --pool) pool=$2; shift 2 ;; --dry-run) dry=1; shift ;; --yes) yes=1; shift ;; *) shift ;; esac
done
[ "$dry" = 0 ] || { echo "plan: dry"; exit 0; }
if [ "$yes" = 0 ] && { [ -e "$out/daemon.env" ] || [ -e "$out/api-token" ]; }; then echo "exists" >&2; exit 4; fi
mkdir -p "$out"
umask 077
printf 'SBX_BIND=127.0.0.1:7420\nSBX_POOL_ROOT=%s\nSBX_DNS=1.1.1.1\nSBX_TOKEN_FILE=%s/api-token\n' "$pool" "$out" >"$out/daemon.env"
od -An -N24 -tx1 /dev/urandom | tr -d ' \n' >"$out/api-token"
echo >>"$out/api-token"
H
  printf '#!/bin/sh\necho fake-daemon "$@"\n' >"$t/bin/home-sandboxd"
  printf '#!/bin/sh\necho proxy\n' >"$t/bin/home-sandbox-http-bridge-proxy"
  chmod 0755 "$t"/bin/*
  cp "$REPO/host/netns/sandbox-egress.sh" "$t/libexec/sandbox-egress.sh"
  cp "$REPO/host/netns/sbx_render.py" "$t/libexec/sbx_render.py"
  cp "$REPO/host/netns/dns-resolver.sh" "$t/libexec/dns-resolver.sh"
  cp "$REPO/installer/host/install.sh" "$REPO/installer/host/uninstall.sh" "$t/installer/"
  cp "$REPO"/installer/host/systemd/* "$t/installer/systemd/"
  cp "$REPO/api/openapi.yaml" "$t/api/"
  tar -czf "$d/home-sandbox-$VER-linux-x86_64.tar.gz" -C "$T_TMP/build" "home-sandbox-$VER"
  printf 'firecracker' >"$d/firecracker-v1.18.0-x86_64"
  printf 'kernel' >"$d/vmlinux-6.18.67-fc1.18"
  printf 'base-image' >"$d/base.erofs"
  printf 'dev-image' >"$d/dev.erofs"
  printf 'docker-image' >"$d/docker.erofs"
  (cd "$d" && sha256sum ./*.tar.gz firecracker-* vmlinux-* ./*.erofs | sed 's#  \./#  #' >SHA256SUMS)
}
REL=$T_TMP/release
mk_release "$REL"
inst() { "$SH" "$I" --root "$ROOT" --offline-dir "$REL" "$@" 2>&1; }

echo "-- fresh install (direct-nat, plain pool)"
ROOT=$T_TMP/r1
out=$(inst); assert_rc $? 0 "install --root"
P=$ROOT/var/lib/home-sandbox/pool
for f in usr/local/bin/hsbx usr/local/bin/home-sandboxd usr/local/bin/firecracker usr/local/sbin/home-sandbox-egress \
  usr/local/lib/home-sandbox/sbx_render.py usr/local/bin/home-sandbox-http-bridge-proxy; do
  assert_eq "$(mode_of "$ROOT/$f")" 755 "$f 0755"
done
assert_eq "$(mode_of "$ROOT/etc/home-sandbox/api-token")" 600 "api-token 0600"
assert_eq "$(mode_of "$ROOT/etc/home-sandbox/daemon.env")" 600 "daemon.env 0600"
assert_eq "$(mode_of "$ROOT/etc/home-sandbox/egress.env")" 644 "egress.env 0644"
tok=$(cat "$ROOT/etc/home-sandbox/api-token")
assert_not_contains "$out" "$tok" "the token is never printed"
assert_eq "$(mode_of "$P/vms")" 711 "vms 0711"
assert_eq "$(mode_of "$P/snapshots-cold")" 700 "snapshots-cold 0700"
assert_eq "$(mode_of "$P/tmp")" 700 "tmp 0700"
[ -d "$P/bases/.store" ] && [ -d "$P/bases/kernel" ] && [ -d "$P/vms/.trash" ] && [ -d "$P/oci-cache" ] && t_ok "pool subdirs" || t_fail "pool subdirs"
[ ! -e "$P/@bases" ] && t_ok "no @ subvolume names on a plain pool" || t_fail "@bases on a plain pool"
sha=$(sha256sum "$REL/base.erofs" | cut -d' ' -f1)
assert_eq "$(readlink "$P/bases/base.erofs")" ".store/$sha.erofs" "base alias -> .store/<sha256>.erofs"
assert_eq "$(mode_of "$P/bases/.store/$sha.erofs")" 444 "store blob 0444"
[ -L "$P/bases/dev.erofs" ] && [ ! -e "$P/bases/docker.erofs" ] && t_ok "default bases: base,dev" || t_fail "default bases"
assert_eq "$(readlink "$P/bases/kernel/vmlinux")" "vmlinux-6.18.67-fc1.18" "kernel/vmlinux -> the versioned kernel"
assert_eq "$(cat "$P/bases/kernel/vmlinux")" "kernel" "kernel content"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_EGRESS_PROFILE=direct-nat" "egress profile direct-nat by default"
assert_contains "$eg" "SBX_DNS=1.1.1.1" "public resolver"
assert_contains "$eg" "SBX_ROUTER_BRIDGE_PORT=" "router bridge closed"
assert_match "$eg" "^SBX_OCI_PORTS=$" "OCI ports closed"
python3 "$REPO/host/netns/sbx_render.py" env --env "$ROOT/etc/home-sandbox/egress.env" >/dev/null && t_ok "egress.env validates" || t_fail "egress.env does not validate"
U=$ROOT/etc/systemd/system/home-sandboxd.service
assert_contains "$(cat "$U")" "ReadWritePaths=/var/lib/home-sandbox/pool/vms /var/lib/home-sandbox/pool/tmp /var/lib/home-sandbox/pool/snapshots-cold /var/lib/home-sandbox/pool/bases /var/lib/home-sandbox /run/home-sandboxd" "unit writes exactly the pool dirs"
assert_no_match "$(cat "$ROOT"/etc/systemd/system/*)" "@[A-Z_]+@" "no unrendered placeholders"
assert_no_match "$(cat "$U")" "RequiresMountsFor" "no RequiresMountsFor for a pool that is not a mount"
for l in 'OOMPolicy=continue' 'LimitNOFILE=1048576' 'TimeoutStopSec=45' 'KillMode=mixed' 'NoNewPrivileges=yes' 'ProtectSystem=strict' \
  'CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL' 'ProtectHome=yes' \
  'PrivateTmp=yes' 'ProtectKernelModules=yes' 'RuntimeDirectory=home-sandboxd' 'RuntimeDirectoryPreserve=yes'; do
  grep -qxF "$l" "$U" && t_ok "unit: $l" || t_fail "unit lacks $l"
done
assert_no_match "$(cat "$U")" "^OOMScoreAdjust=" "no OOMScoreAdjust"
[ -f "$ROOT/etc/systemd/system/home-sandbox-egress-guard.timer" ] && t_ok "guard timer" || t_fail "guard timer"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "no DNS unit without --with-dnssec" || t_fail "dns unit"
assert_contains "$(cat "$ROOT/etc/tmpfiles.d/home-sandbox-vms.conf")" "d /run/home-sandboxd/vms 0711 root root -" "tmpfiles drop-in"
assert_contains "$(cat "$ROOT/var/lib/home-sandbox/installed-files")" "/usr/local/bin/hsbx" "manifest records installed files"
assert_not_contains "$(cat "$ROOT/var/lib/home-sandbox/installed-files")" "$ROOT" "manifest holds host paths"
if command -v systemd-analyze >/dev/null 2>&1; then
  v=$(cd "$ROOT/etc/systemd/system" && SYSTEMD_LOG_LEVEL=warning systemd-analyze verify --man=no ./*.service ./*.timer 2>&1 |
    grep -Ev 'is not executable|No such file|Failed to prepare filename|not found|Failed to load|Command .* is not executable' || true)
  [ -z "$v" ] && t_ok "systemd-analyze verify (syntax)" || t_fail "systemd-analyze: $v"
fi

echo "-- idempotent re-run keeps the token; --reinit replaces it"
out=$(inst); assert_rc $? 0 "re-run"
assert_eq "$(cat "$ROOT/etc/home-sandbox/api-token")" "$tok" "token kept on re-run"
assert_contains "$out" "kept" "says it kept them"
out=$(inst --reinit); assert_rc $? 0 "--reinit"
[ "$(cat "$ROOT/etc/home-sandbox/api-token")" != "$tok" ] && t_ok "--reinit regenerates the token" || t_fail "--reinit kept the token"
assert_not_contains "$out" "$(cat "$ROOT/etc/home-sandbox/api-token")" "new token not printed"

echo "-- checksums: nothing installed unless every file matches"
BAD=$T_TMP/bad
cp -r "$REL" "$BAD"
printf 'tampered' >"$BAD/dev.erofs"
ROOT=$T_TMP/r2
out=$("$SH" "$I" --root "$ROOT" --offline-dir "$BAD" 2>&1); assert_rc $? 1 "tampered base refused"
assert_contains "$out" "checksum mismatch for dev.erofs" "names the file"
[ ! -e "$ROOT/usr/local/bin/hsbx" ] && t_ok "nothing installed after a mismatch" || t_fail "installed despite a mismatch"
cp -r "$REL" "$T_TMP/nosum"
grep -v 'docker.erofs' "$REL/SHA256SUMS" >"$T_TMP/nosum/SHA256SUMS"
out=$("$SH" "$I" --root "$T_TMP/r3" --offline-dir "$T_TMP/nosum" --with-docker 2>&1); assert_rc $? 1 "unlisted file refused"
assert_contains "$out" "no valid checksum for docker.erofs" "unlisted docker.erofs"
printf '%s  ../evil\n' "$(printf 0%.0s $(seq 64))" >>"$T_TMP/nosum/SHA256SUMS"
out=$("$SH" "$I" --root "$T_TMP/r3" --offline-dir "$T_TMP/nosum" 2>&1); assert_rc $? 1 "a path in SHA256SUMS refused"

echo "-- options"
ROOT=$T_TMP/r4
out=$(inst --btrfs-subvols --bases base,docker --subnet 10.231.0.0/16 --with-http-bridge 192.0.2.10:8080); assert_rc $? 0 "btrfs layout, docker, custom subnet, http bridge"
P=$ROOT/srv/sandbox
for sv in @bases @oci-cache @vms @snapshots-cold @tmp; do [ -d "$P/$sv" ] && t_ok "$sv" || t_fail "$sv missing"; done
[ -L "$P/@bases/docker.erofs" ] && [ ! -e "$P/@bases/dev.erofs" ] && t_ok "--bases base,docker" || t_fail "--bases base,docker"
de=$(cat "$ROOT/etc/home-sandbox/daemon.env")
assert_contains "$de" "SBX_REQUIRE_BTRFS_SUBVOLS=1" "daemon refuses a non-subvolume pool"
assert_contains "$de" "SBX_GATEWAY=10.231.0.1" "custom gateway"
assert_contains "$de" "SBX_IP_FIRST=10.231.0.10" "custom first lease"
assert_contains "$de" "SBX_IP_LAST=10.231.254.254" "custom last lease"
assert_contains "$de" "SBX_NETMASK=255.255.0.0" "custom netmask"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_SUBNET=10.231.0.0/16" "egress subnet"
assert_contains "$eg" "SBX_BRIDGE_ADDR=10.231.0.1/16" "egress bridge address"
assert_contains "$eg" "SBX_HTTP_BRIDGE_PORT=8318" "http bridge port opened in the host table"
s=$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket")
assert_contains "$s" "ListenStream=10.231.0.1:8318" "bridge socket on the bridge address"
assert_contains "$s" "IPAddressAllow=10.231.0.0/16" "only sandboxes may connect"
assert_contains "$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service")" "IPAddressAllow=192.0.2.10/32" "proxy reaches only its upstream"
assert_contains "$(cat "$ROOT/etc/systemd/system/home-sandboxd.service")" "ReadWritePaths=/srv/sandbox/@vms /srv/sandbox/@tmp /srv/sandbox/@snapshots-cold /srv/sandbox/@bases" "unit writes the @ subvolumes"

echo "-- wireguard-killswitch with a wg-quick config"
( umask 077
  cat >"$T_TMP/wg0.conf" <<'WG'
[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= # secret-scan: allow
Address = 10.66.77.88/32
DNS = 10.64.0.1

[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.50:51820
WG
)
ROOT=$T_TMP/r5
out=$(inst --wg-conf "$T_TMP/wg0.conf" --with-dnssec); assert_rc $? 0 "wireguard install"
assert_eq "$(mode_of "$ROOT/etc/home-sandbox/wg.conf")" 600 "wg.conf 0600"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_EGRESS_PROFILE=wireguard-killswitch" "--wg-conf implies wireguard-killswitch"
assert_contains "$eg" "SBX_DNS=10.64.0.1" "resolver from the config's DNS="
assert_contains "$eg" "SBX_WG_IF=wg-sbx" "generic tunnel name (wg.conf, not the legacy file)"
[ -f "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && [ -x "$ROOT/usr/local/sbin/home-sandbox-dns" ] && t_ok "--with-dnssec unit and helper" || t_fail "--with-dnssec"
assert_not_contains "$out" "AQEBAQEB" "private key never printed"

echo "-- refusals"
for args in "--egress tor" "--bases base,huge" "--profile huge" "--subnet 192.168.0.0/16" "--subnet 10.0.0.0/8" \
  "--subnet 10.201.0.0/24" "--pool relative/dir" "--pool /a/../b" "--pool /" "--wg-conf /x --egress direct-nat" \
  "--with-dnssec" "--with-oci-cache" "--release-tag 1.0" "--bind 0.0.0.0:7420" "--with-http-bridge example.com:80" \
  "--purge" "--frobnicate"; do
  # shellcheck disable=SC2086  # word-split on purpose
  out=$("$SH" "$I" --root "$T_TMP/rx" --offline-dir "$REL" $args 2>&1); assert_rc $? 1 "refused: $args"
done
out=$("$SH" "$I" --root "$T_TMP/rx" 2>&1); assert_rc $? 1 "--root without a release source refused"

echo "-- re-run / upgrade keeps the existing install (#691 P1-1, P2-5)"
ROOT=$T_TMP/r5
before_tok=$(cat "$ROOT/etc/home-sandbox/api-token")
out=$(inst); assert_rc $? 0 "bare re-run of a wireguard-killswitch install"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_EGRESS_PROFILE=wireguard-killswitch" "kill switch kept (never downgraded to direct-nat)"
assert_contains "$eg" "SBX_DNS=10.64.0.1" "tunnel resolver kept"
assert_contains "$out" "egress wireguard-killswitch kept" "says so"
[ -f "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "DNSSEC resolver kept" || t_fail "DNSSEC dropped on re-run"
assert_eq "$(cat "$ROOT/etc/home-sandbox/api-token")" "$before_tok" "token kept"
st=$(cat "$ROOT/var/lib/home-sandbox/install.state")
assert_contains "$st" "egress=wireguard-killswitch" "install.state records the profile"
assert_contains "$st" "with_dnssec=1" "install.state records DNSSEC"
out=$(inst --egress direct-nat); assert_rc $? 0 "explicit --egress switches the profile"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_EGRESS_PROFILE=direct-nat" "now direct-nat"
assert_contains "$eg" "SBX_DNS=1.1.1.1" "the tunnel's resolver is not carried into direct-nat"
assert_contains "$out" "egress profile changes wireguard-killswitch -> direct-nat" "the change is logged"
out=$(inst --wg-conf "$T_TMP/wg0.conf"); assert_rc $? 1 "--wg-conf alone does not switch an existing direct-nat host"
assert_contains "$out" "needs --egress wireguard-killswitch" "says what to pass"

ROOT=$T_TMP/r4
out=$(inst); assert_rc $? 0 "bare re-run of a Btrfs / custom-subnet / HTTP-bridge install"
de=$(cat "$ROOT/etc/home-sandbox/daemon.env")
assert_contains "$de" "SBX_POOL_ROOT=/srv/sandbox" "pool kept"
assert_contains "$de" "SBX_REQUIRE_BTRFS_SUBVOLS=1" "subvolume guard kept"
assert_contains "$(cat "$ROOT/etc/systemd/system/home-sandboxd.service")" "ReadWritePaths=/srv/sandbox/@vms /srv/sandbox/@tmp /srv/sandbox/@snapshots-cold /srv/sandbox/@bases" "ReadWritePaths still the pool's @ subvolumes"
[ ! -e "$ROOT/var/lib/home-sandbox/pool" ] && t_ok "no second pool laid out at the default path" || t_fail "a default pool appeared on re-run"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_SUBNET=10.231.0.0/16" "subnet kept"
assert_contains "$eg" "SBX_HTTP_BRIDGE_PORT=8318" "HTTP bridge kept"
assert_contains "$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service")" "IPAddressAllow=192.0.2.10/32" "HTTP bridge upstream kept"
out=$(inst --pool /data/other); assert_rc $? 1 "moving the pool without --reinit refused"
assert_contains "$out" "needs --reinit" "says why"
out=$(inst --bind 127.0.0.1:7421); assert_rc $? 0 "--bind on a re-run"
assert_contains "$(cat "$ROOT/etc/home-sandbox/daemon.env")" "SBX_BIND=127.0.0.1:7421" "daemon.env follows --bind"
out=$(inst); assert_rc $? 0 "re-run after --bind"
assert_contains "$(cat "$ROOT/etc/home-sandbox/daemon.env")" "SBX_BIND=127.0.0.1:7421" "and keeps it"

echo "-- --without-http-bridge (#714 n4): bare re-runs keep the bridge, the flag removes it"
ROOT=$T_TMP/r4
out=$(inst --with-http-bridge 192.0.2.10:8080 --without-http-bridge); assert_rc $? 1 "--with-http-bridge and --without-http-bridge together refused"
assert_contains "$out" "exclude each other" "says why"
[ -f "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket" ] && t_ok "the refusal changed nothing" || t_fail "bridge removed by a refused run"
printf 'UPSTREAM=192.0.2.10:8080\n' >"$ROOT/etc/home-sandbox/http-bridge.env"
out=$(inst --without-http-bridge); assert_rc $? 0 "--without-http-bridge"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket" ] && [ ! -e "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service" ] &&
  t_ok "socket and service removed" || t_fail "HTTP bridge units left behind"
[ ! -e "$ROOT/etc/home-sandbox/http-bridge.env" ] && t_ok "http-bridge.env removed" || t_fail "http-bridge.env left behind"
assert_contains "$out" "HTTP bridge removed" "says so"
assert_match "$(cat "$ROOT/etc/home-sandbox/egress.env")" '^SBX_HTTP_BRIDGE_PORT=$' "its port closed in the host table"
assert_match "$(cat "$ROOT/var/lib/home-sandbox/install.state")" '^http_upstream=$' "install.state records no upstream"
python3 "$REPO/host/netns/sbx_render.py" env --env "$ROOT/etc/home-sandbox/egress.env" >/dev/null && t_ok "egress.env still validates" || t_fail "egress.env invalid"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_SUBNET=10.231.0.0/16" "everything else kept"
out=$(inst); assert_rc $? 0 "bare re-run after --without-http-bridge"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket" ] && t_ok "and it stays off" || t_fail "HTTP bridge came back"
out=$(inst --with-http-bridge 192.0.2.11:8081); assert_rc $? 0 "--with-http-bridge again"
assert_contains "$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service")" "--upstream=192.0.2.11:8081" "new upstream"
# A bridge whose upstream install.state does not record (an older state file): carried from its unit, verbatim.
sed -i.bak '/^http_upstream=/d' "$ROOT/var/lib/home-sandbox/install.state"
before=$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service" "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket")
out=$(inst); assert_rc $? 0 "bare re-run without http_upstream in install.state"
assert_eq "$(cat "$ROOT/etc/systemd/system/home-sandbox-http-bridge.service" "$ROOT/etc/systemd/system/home-sandbox-http-bridge.socket")" "$before" \
  "bridge units carried over verbatim"
assert_contains "$(cat "$ROOT/var/lib/home-sandbox/install.state")" "http_upstream=192.0.2.11:8081" "upstream read back from the unit"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_HTTP_BRIDGE_PORT=8318" "port still open"

echo "-- WireGuard re-runs: DNS follows a new --wg-conf (#706 P2-A); --without-dnssec (m2); last duplicate key wins (m3)"
sed -e 's/^DNS = .*/DNS = 10.8.0.1/' -e 's/^Endpoint = .*/Endpoint = 192.0.2.60:51820/' "$T_TMP/wg0.conf" >"$T_TMP/wg1.conf"
grep -v '^DNS' "$T_TMP/wg0.conf" >"$T_TMP/wg2.conf"
chmod 0600 "$T_TMP/wg1.conf" "$T_TMP/wg2.conf"
ROOT=$T_TMP/r8
out=$(inst --wg-conf "$T_TMP/wg0.conf" --with-dnssec); assert_rc $? 0 "wireguard install (DNS 10.64.0.1)"
out=$(inst); assert_rc $? 0 "(a) bare re-run"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_DNS=10.64.0.1" "(a) bare re-run keeps the tunnel's DNS"
out=$(inst --wg-conf "$T_TMP/wg1.conf"); assert_rc $? 0 "(b) re-run with a new --wg-conf"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_DNS=10.8.0.1" "(b) DNS from the new config's DNS="
assert_contains "$(cat "$ROOT/etc/home-sandbox/wg.conf")" "192.0.2.60:51820" "(b) the new config is installed"
out=$(inst --wg-conf "$T_TMP/wg1.conf" --dns 9.9.9.9); assert_rc $? 0 "(c) --wg-conf with an explicit --dns"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_DNS=9.9.9.9" "(c) --dns wins"
out=$(inst --wg-conf "$T_TMP/wg2.conf"); assert_rc $? 0 "re-run with a config without DNS="
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_DNS=1.1.1.1" "no DNS= in the new config: 1.1.1.1, not the old tunnel's"
[ -f "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "DNSSEC still carried" || t_fail "DNSSEC dropped without --without-dnssec"
out=$(inst --without-dnssec); assert_rc $? 0 "--without-dnssec"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "the DNSSEC unit is removed" || t_fail "home-sandbox-dns.service left behind"
assert_contains "$(cat "$ROOT/var/lib/home-sandbox/install.state")" "with_dnssec=0" "install.state records it"
out=$(inst); assert_rc $? 0 "bare re-run after --without-dnssec"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "and it stays off" || t_fail "DNSSEC came back"
out=$(inst --with-dnssec); assert_rc $? 0 "--with-dnssec again"
out=$(inst --egress direct-nat); assert_rc $? 0 "switch away from wireguard-killswitch"
[ ! -e "$ROOT/etc/systemd/system/home-sandbox-dns.service" ] && t_ok "leaving the WireGuard profile removes the DNSSEC unit (no 226/NAMESPACE loop)" || t_fail "DNSSEC unit kept in direct-nat"
printf 'SBX_WG_MTU=1300\nSBX_WG_MTU=1280\n' >>"$ROOT/etc/home-sandbox/egress.env"
out=$(inst); assert_rc $? 0 "re-run over a duplicate key"
assert_eq "$(grep -c '^SBX_WG_MTU=' "$ROOT/etc/home-sandbox/egress.env")" 1 "the key appears once"
assert_contains "$(cat "$ROOT/etc/home-sandbox/egress.env")" "SBX_WG_MTU=1280" "with its last value (as sbx_render.py reads it)"

echo "-- upgrade of a pre-Phase-3 host (legacy egress.env, no profile key)"
ROOT=$T_TMP/r7
mkdir -p "$ROOT/etc/home-sandbox"
cp "$REPO/host/etc/home-sandbox/egress.env" "$ROOT/etc/home-sandbox/egress.env"
out=$(inst); assert_rc $? 0 "install over a legacy egress.env"
eg=$(cat "$ROOT/etc/home-sandbox/egress.env")
assert_contains "$eg" "SBX_EGRESS_PROFILE=wireguard-killswitch" "absent profile = wireguard-killswitch, kept"
assert_contains "$eg" "SBX_WG_IF=wg-mullvad" "legacy tunnel name kept"
assert_contains "$eg" "SBX_OCI_PORTS=5000" "OCI port kept"
assert_contains "$eg" "SBX_WG_MTU=1380" "every other setting carried over"
for c in nft-host nft-ns nft-dns; do
  a=$(python3 -I "$REPO/host/netns/sbx_render.py" "$c" --env "$REPO/host/etc/home-sandbox/egress.env")
  b=$(python3 -I "$REPO/host/netns/sbx_render.py" "$c" --env "$ROOT/etc/home-sandbox/egress.env")
  [ "$a" = "$b" ] && t_ok "$c byte-identical after the upgrade" || t_fail "$c changed by the upgrade"
done

echo "-- a store blob is re-hashed, not trusted by its name (M5)"
ROOT=$T_TMP/r1
sha=$(sha256sum "$REL/base.erofs" | cut -d' ' -f1)
chmod 0644 "$ROOT/var/lib/home-sandbox/pool/bases/.store/$sha.erofs"
printf 'corrupt' >"$ROOT/var/lib/home-sandbox/pool/bases/.store/$sha.erofs"
out=$(inst); assert_rc $? 0 "re-run with a corrupt store blob"
assert_contains "$out" "does not match its name" "notices"
assert_eq "$(cat "$ROOT/var/lib/home-sandbox/pool/bases/.store/$sha.erofs")" "base-image" "blob replaced by the verified one"

echo "-- no default release repository (#691 P2-8)"
grep -qxF "DEFAULT_RELEASE_REPO=''  # stamped by scripts/build-release.sh --release-repo" "$I" && t_ok "unstamped in the tree" || t_fail "install.sh lacks the unstamped DEFAULT_RELEASE_REPO line"
out=$(env -u HSBX_RELEASE_REPO "$SH" "$I" --dry-run 2>&1); assert_rc $? 1 "no release source refused"
assert_contains "$out" "no release source" "says what to pass"
out=$(HSBX_RELEASE_REPO='bad repo' "$SH" "$I" --dry-run 2>&1); assert_rc $? 1 "a malformed HSBX_RELEASE_REPO refused"
out=$("$SH" "$I" --dry-run --release-base-url http://example.com/x 2>&1); assert_rc $? 1 "plain-http release URL refused"

echo "-- --dry-run changes nothing"
ROOT=$T_TMP/r6
out=$(inst --dry-run); assert_rc $? 0 "dry run"
[ ! -e "$ROOT/usr" ] && [ ! -e "$ROOT/etc/home-sandbox" ] && t_ok "nothing written" || t_fail "dry run wrote: $(find "$ROOT" | head -3)"
assert_contains "$out" "DRY-RUN:" "prints its actions"

echo "-- uninstall"
ROOT=$T_TMP/r1
out=$("$SH" "$I" --root "$ROOT" --uninstall 2>&1); assert_rc $? 0 "uninstall"
[ ! -e "$ROOT/usr/local/bin/hsbx" ] && [ ! -e "$ROOT/usr/local/bin/firecracker" ] && [ ! -e "$ROOT/usr/local/lib/home-sandbox" ] && t_ok "binaries removed" || t_fail "binaries left"
[ ! -e "$ROOT/etc/systemd/system/home-sandboxd.service" ] && [ ! -e "$ROOT/etc/tmpfiles.d/home-sandbox-vms.conf" ] && t_ok "units removed" || t_fail "units left"
[ -f "$ROOT/etc/home-sandbox/api-token" ] && [ -d "$ROOT/var/lib/home-sandbox/pool/bases" ] && t_ok "settings and pool kept" || t_fail "uninstall removed settings or pool"
out=$("$SH" "$I" --root "$ROOT" --uninstall --purge </dev/null 2>&1); assert_rc $? 1 "--purge without --yes (no TTY) refused"
out=$("$SH" "$REPO/installer/host/uninstall.sh" --root "$ROOT" --purge --yes 2>&1); assert_rc $? 0 "uninstall.sh --purge --yes"
[ ! -e "$ROOT/etc/home-sandbox" ] && [ ! -e "$ROOT/var/lib/home-sandbox" ] && t_ok "purged settings, state and pool" || t_fail "purge left: $(find "$ROOT" -mindepth 2 | head -3)"

echo "-- --help shows every option (#714 n3)"
help=$("$SH" "$I" --help 2>&1); assert_rc $? 0 "--help"
opts=$(sed -n '/^while \[ \$# -gt 0 \]; do$/,/^done$/p' "$I" | grep -oE '^    (-[a-z]|--[a-z0-9-]+)( \| (-[a-z]|--[a-z0-9-]+))*\)' |
  tr -d ')' | tr '|' '\n' | tr -d ' ' | grep -vxE -- '-h|--help|--with-oci-cache')   # help itself; a refused placeholder
[ "$(wc -l <<<"$opts" | tr -d ' ')" -ge 30 ] && t_ok "$(wc -l <<<"$opts" | tr -d ' ') options parsed from the case" || t_fail "option list: $opts"
miss=""
for o in $opts; do grep -qF -- "$o" <<<"$help" || miss="$miss $o"; done
assert_eq "$miss" "" "every option is in --help (incl. --dry-run, --yes, --root, --uninstall, --purge, --without-http-bridge)"
assert_contains "$help" "--root DIR" "the last option line is shown"
assert_contains "$help" "never printed" "the trailing notes too"
assert_not_contains "$help" "set -eu" "stops at the first non-comment line"
assert_not_contains "$help" "#!/bin/sh" "no shebang"

echo "-- egress unit ordering (#714 n2)"
E=$REPO/installer/host/systemd/home-sandbox-egress.service
a=$(grep '^After=' "$E")
assert_not_contains "$a" "docker.service" "home-sandbox-egress.service is not ordered after docker.service (a hung dockerd)"
assert_contains "$a" "libvirtd.service" "still after libvirtd.service"
assert_eq "$(grep -c '^After=' "$E")" 1 "one After= line"
assert_no_match "$(grep -E '^(Wants|Requires|BindsTo|Requisite)=' "$E")" 'docker' "and no dependency on Docker"

echo "-- POSIX"
echo "-- preflight: Landlock (the function itself: --root skips the preflight)"
landlock() { # landlock LSMS [SBX_VMM_LANDLOCK]: what check_landlock says, then its verdict
  if [ "$1" = - ]; then rm -f "$T_TMP/lsm"; else printf '%s' "$1" >"$T_TMP/lsm"; fi
  "$SH" -c 'pf_fail=0
pf() { echo "FAIL $*"; pf_fail=1; }
pf_ok() { echo "ok $*"; }
warn() { echo "WARN $*"; }
'"$(sed -n '/^check_landlock() {$/,/^}$/p' "$I")"'
check_landlock "$@"; echo "pf_fail=$pf_fail"' sh "$T_TMP/lsm" "${2:-}" 2>&1
}
assert_eq "$(landlock lockdown,capability,landlock,yama,apparmor)" "$(printf 'ok Landlock\npf_fail=0')" "Landlock active"
assert_eq "$(landlock landlock off)" "$(printf 'ok Landlock\npf_fail=0')" "Landlock the only one"
out=$(landlock lockdown,capability,yama,apparmor)
assert_contains "$out" "FAIL Landlock is not active (LSMs: lockdown,capability,yama,apparmor): add landlock to the lsm= boot parameter" "an lsm= without it is refused"
assert_contains "$out" "pf_fail=1" "... and fails the preflight"
assert_contains "$(landlock capability,notlandlock enforce)" "pf_fail=1" "only the exact name counts"
for m in best-effort off; do
  out=$(landlock capability,yama "$m")
  assert_contains "$out" "WARN Landlock is not active" "a kept SBX_VMM_LANDLOCK=$m: a warning"
  assert_contains "$out" "pf_fail=0" "... only"
done
out=$(landlock -)
assert_contains "$out" "WARN cannot read" "no securityfs: a warning"
assert_contains "$out" "pf_fail=0" "... only"
if command -v dash >/dev/null 2>&1; then dash -n "$I" && t_ok "dash -n install.sh" || t_fail "dash -n"; fi
head -1 "$I" | grep -qx '#!/bin/sh' && t_ok "#!/bin/sh" || t_fail "shebang"
grep -nE '^\s*(local|declare|typeset) |(^|\s)\[\[\s|<<<|\$\{[A-Za-z_]+//|\bfunction ' "$I" && t_fail "bashisms in install.sh" || t_ok "no bashisms"
t_done
