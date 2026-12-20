#!/bin/bash
# home-sandbox-egress --dry-run in the OSS Phase 3 profiles (direct-nat, none) and the generic wg.conf choice.
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
E=$REPO/host/netns/sandbox-egress.sh
mkdir -p "$T_TMP/etc" "$T_TMP/run" "$T_TMP/proc/net/ipv4/conf/br-sbx" "$T_TMP/proc/net/ipv4/conf/eth9"
echo 0 >"$T_TMP/proc/net/ipv4/conf/br-sbx/forwarding"
echo 0 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"
eg() { SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" SBX_RUNDIR="$T_TMP/run" SBX_PROCSYS="$T_TMP/proc" bash "$E" --dry-run "$@" 2>&1; }

echo "-- direct-nat"
printf 'SBX_EGRESS_PROFILE=direct-nat\nSBX_DNS=1.1.1.1\nSBX_OCI_PORTS=\nSBX_ROUTER_BRIDGE_PORT=\nSBX_WAN_IF=eth9\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 0 "up (direct-nat, dry run)"
cmds=$(grep '^DRY-RUN' <<<"$out")
assert_contains "$cmds" "DRY-RUN: ip link add br-sbx type bridge stp_state 0" "bridge"
assert_contains "$cmds" "DRY-RUN: sysctl -qw net.ipv4.conf.br-sbx.forwarding=1" "forwarding on the bridge"
assert_contains "$cmds" "DRY-RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=1" "forwarding on the uplink (replies)"
n_fwd=$(grep -c 'forwarding=1' <<<"$cmds")
assert_eq "$n_fwd" 2 "forwarding enabled on exactly two interfaces"
assert_no_match "$cmds" "ip_forward|conf\.all\.forwarding|conf\.default\.forwarding" "never global forwarding"
assert_no_match "$cmds" "ip netns add|type veth|type wireguard|ip rule add" "no netns, veth, tunnel or rule"
assert_contains "$out" 'counter drop comment "sandbox-blocked4-drop"' "blocked4 drop rendered"
assert_contains "$out" 'ip saddr 10.200.0.0/16 oifname "eth9" masquerade' "masquerade out of the uplink"
assert_no_match "$out" "policy drop" "no policy drop on the host forward hook"
n_nft=$(grep -n 'nft -f - (host)' <<<"$out" | cut -d: -f1 | head -1)
n_up=$(grep -n 'DRY-RUN: ip link set br-sbx up' <<<"$out" | cut -d: -f1)
n_f=$(grep -n 'br-sbx.forwarding=1' <<<"$out" | cut -d: -f1)
[ "$n_nft" -lt "$n_up" ] && [ "$n_up" -lt "$n_f" ] && t_ok "table before bridge UP before forwarding" || t_fail "order: table/UP/forwarding"
assert_contains "$out" "up (direct-nat via eth9)" "logs the uplink"

out=$(eg down); assert_rc $? 0 "down (direct-nat)"
assert_contains "$out" "DRY-RUN: sysctl -qw net.ipv4.conf.br-sbx.forwarding=0" "down closes bridge forwarding"
assert_not_contains "$out" "ip link del br-sbx" "down keeps the bridge"
assert_not_contains "$out" "nft delete table inet home_sandbox" "down keeps the isolation table"
out=$(eg down --all); assert_rc $? 0 "down --all (direct-nat)"
assert_contains "$out" "DRY-RUN: ip link del br-sbx" "down --all removes the bridge"

echo "-- direct-nat refuses"
printf 'SBX_EGRESS_PROFILE=direct-nat\nSBX_DNS=192.168.1.1\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 1 "LAN resolver refused in direct-nat"
assert_contains "$out" "must be a public resolver" "says why"
printf 'SBX_EGRESS_PROFILE=direct-nat\nSBX_DNS=1.1.1.1\nSBX_WAN_IF=br-sbx\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 1 "uplink = bridge refused"
printf 'SBX_EGRESS_PROFILE=nat\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 1 "unknown profile refused"

echo "-- direct-nat without SBX_WAN_IF: the default route's device"
printf 'SBX_EGRESS_PROFILE=direct-nat\nSBX_DNS=1.1.1.1\n' >"$T_TMP/egress.env"
mkdir -p "$T_TMP/bin"
cat >"$T_TMP/bin/ip" <<'IP'
#!/bin/bash
if [ "$*" = "-4 route show default" ]; then echo "default via 192.0.2.1 dev enp7s0 proto dhcp metric 100"; exit 0; fi
exit 1
IP
chmod +x "$T_TMP/bin/ip"
out=$(PATH="$T_TMP/bin:$PATH" eg up); assert_rc $? 0 "up with an auto-detected uplink"
assert_contains "$out" "DRY-RUN: sysctl -qw net.ipv4.conf.enp7s0.forwarding=1" "forwarding on the detected uplink"
assert_contains "$out" 'oifname != "br-sbx" ip daddr != @blocked4 masquerade' "masquerade rule without a fixed uplink"
printf '#!/bin/bash\nexit 1\n' >"$T_TMP/bin/ip"
out=$(PATH="$T_TMP/bin:$PATH" eg up); assert_rc $? 0 "dry run without a default route still renders"
assert_contains "$out" "no IPv4 default route" "and says the uplink is unknown"
out=$(PATH="$T_TMP/bin:$PATH" SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" SBX_RUNDIR="$T_TMP/run" HS_SOURCE_ONLY=1 bash -c '. "$1"; load_settings; DRY=0; resolve_wan' _ "$E" 2>&1)
assert_rc $? 1 "resolve_wan (hard) still refuses a missing default route"
assert_contains "$out" "no IPv4 default route" "with the reason"

# Real (not dry) runs with the system-changing helpers stubbed: what up / ensure / none / down do with forwarding.
# live: source the script, stub run/nft_apply/link_exists/teardown_wg_path, run "$@" (a function list) in order.
live() {
  PATH="$T_TMP/bin:$PATH" SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" SBX_RUNDIR="$T_TMP/run" \
    SBX_PROCSYS="$T_TMP/proc" HS_SOURCE_ONLY=1 bash -c '
    . "$1"; shift; load_settings; DRY=0
    run() { echo "RUN: $*" >&2; }
    nft_apply() { echo "NFT: $1" >&2; printf "%s" "$2" >"$SBX_RUNDIR/../nft.$1"; }
    link_exists() { return 0; }
    teardown_wg_path() { :; }
    logger() { :; }
    set -e; for f in "$@"; do $f; done' _ "$E" "$@" 2>&1
}
echo "-- direct-nat at boot before DHCP (#691 P1-2)"
rm -f "$T_TMP/run"/forwarding-was-off.*
printf 'SBX_EGRESS_PROFILE=direct-nat\nSBX_DNS=1.1.1.1\n' >"$T_TMP/egress.env"
printf '#!/bin/bash\nexit 1\n' >"$T_TMP/bin/ip"
out=$(live cmd_up); assert_rc $? 0 "up without a default route succeeds (home-sandboxd can start)"
assert_contains "$out" "WARN: direct-nat: no IPv4 default route yet" "and warns that egress waits for the uplink"
assert_contains "$out" "NFT: host" "the isolation table is applied"
assert_contains "$out" "RUN: ip link set br-sbx up" "the bridge is up"
assert_contains "$out" "RUN: sysctl -qw net.ipv4.conf.br-sbx.forwarding=1" "bridge forwarding is on"
n_wan=$(grep -c 'RUN: sysctl -qw net.ipv4.conf.eth9' <<<"$out")
assert_eq "$n_wan" 0 "no uplink forwarding without an uplink"
out=$(PATH="$T_TMP/bin:$PATH" SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" SBX_RUNDIR="$T_TMP/run" \
  SBX_PROCSYS="$T_TMP/proc" HS_SOURCE_ONLY=1 bash -c '. "$1"; load_settings; bad=0
  ok() { echo "PASS egress: $*"; }; no() { echo "FAIL egress: $*"; bad=1; }; nft() { :; }
  check_profile; echo "bad=$bad"' _ "$E" 2>&1)
assert_rc $? 0 "check does not die without a default route (M9)"
assert_contains "$out" "FAIL egress: direct-nat: no IPv4 default route" "it prints a FAIL line instead"
assert_contains "$out" "bad=1" "and the check fails"

echo "-- the route arrives: ensure finishes; uplink transit locked (#691 P2-1)"
cat >"$T_TMP/bin/ip" <<'IP'
#!/bin/bash
if [ "$*" = "-4 route show default" ]; then echo "default via 192.0.2.1 dev eth9 proto dhcp metric 100"; exit 0; fi
exit 1
IP
echo 0 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"
out=$(live cmd_up); assert_rc $? 0 "ensure with the route back"
assert_contains "$out" "RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=1" "uplink forwarding on (replies)"
[ -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "marker: eth9 forwarding was off" || t_fail "no forwarding-was-off.eth9 marker"
host=$(cat "$T_TMP/nft.host")
assert_contains "$host" 'iifname "eth9" oifname != "br-sbx" meta nfproto ipv4 counter drop comment "sandbox-wan-no-transit"' "transit from the uplink dropped (IPv4 only, #714 n1)"
n_nft=$(grep -n '^NFT: host' <<<"$out" | cut -d: -f1 | head -1)
n_w=$(grep -n 'eth9.forwarding=1' <<<"$out" | cut -d: -f1)
[ "$n_nft" -lt "$n_w" ] && t_ok "transit drop in place before uplink forwarding" || t_fail "order: table / uplink forwarding"
out=$(live up_none); assert_rc $? 0 "switch to none"
assert_contains "$out" "RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=0" "none turns the uplink's forwarding back off"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "marker removed" || t_fail "marker left after none"
: >"$T_TMP/run/forwarding-was-off.eth9"
out=$(live cmd_down); assert_rc $? 0 "down (direct-nat, no --all)"
assert_contains "$out" "RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=0" "down without --all restores the uplink's forwarding"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "down removes the marker" || t_fail "marker left after down"
echo 1 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"
out=$(live cmd_up); assert_rc $? 0 "up on a host that already forwards on its uplink"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "no marker when forwarding was already on" || t_fail "marker on a forwarding host"
assert_not_contains "$(cat "$T_TMP/nft.host")" "sandbox-wan-no-transit" "and no transit lock (the host is a router already)"
echo 0 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"

echo "-- a forwarder (Docker, libvirt) turns host routing on after up (#706 P1-A)"
mkdir -p "$T_TMP/proc/net/ipv4/conf/all"
echo 0 >"$T_TMP/proc/net/ipv4/conf/all/forwarding"
rm -f "$T_TMP/run"/forwarding-was-off.*
out=$(live cmd_up); assert_rc $? 0 "up on a host that does not route"
[ -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "marker laid (uplink forwarding was 0)" || t_fail "no marker"
assert_contains "$(cat "$T_TMP/nft.host")" "sandbox-wan-no-transit" "transit lock while the host does not route"
echo 1 >"$T_TMP/proc/net/ipv4/conf/all/forwarding"
echo 1 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"
out=$(live cmd_up); assert_rc $? 0 "ensure after the forwarder set conf.all.forwarding=1"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "marker dropped" || t_fail "marker kept under a routing host"
assert_not_contains "$(cat "$T_TMP/nft.host")" "sandbox-wan-no-transit" "transit lock dropped"
assert_contains "$out" "the host forwards" "says why"
: >"$T_TMP/run/forwarding-was-off.eth9"
out=$(live up_none); assert_rc $? 0 "none under a routing host"
assert_not_contains "$out" "RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=0" "none never turns the uplink off under a routing host"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "none forgets the marker" || t_fail "marker left"
: >"$T_TMP/run/forwarding-was-off.eth9"
out=$(PATH="$T_TMP/bin:$PATH" SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" SBX_RUNDIR="$T_TMP/run" \
  SBX_PROCSYS="$T_TMP/proc" HS_SOURCE_ONLY=1 bash -c '
  . "$1"; load_settings; DRY=0
  run() { echo "RUN: $*" >&2; }
  nft_apply() { echo "NFT: $1" >&2; printf "%s" "$2" >"$SBX_RUNDIR/../nft.$1"; }
  nft() { echo "iifname \"eth9\" oifname != \"br-sbx\" meta nfproto ipv4 counter drop comment \"sandbox-wan-no-transit\""; }
  link_exists() { return 0; }; teardown_wg_path() { :; }; logger() { :; }
  cmd_down' _ "$E" 2>&1)
assert_rc $? 0 "down under a routing host"
assert_not_contains "$out" "RUN: sysctl -qw net.ipv4.conf.eth9.forwarding=0" "down leaves the uplink forwarding (the host routes)"
assert_contains "$out" "NFT: host" "down re-renders the kept table"
assert_not_contains "$(cat "$T_TMP/nft.host")" "sandbox-wan-no-transit" "no stale transit lock after down"
out=$(live cmd_up); assert_rc $? 0 "up again under a routing host"
[ ! -e "$T_TMP/run/forwarding-was-off.eth9" ] && t_ok "up lays no marker while the host routes" || t_fail "marker re-laid"
echo 0 >"$T_TMP/proc/net/ipv4/conf/all/forwarding"
echo 0 >"$T_TMP/proc/net/ipv4/conf/eth9/forwarding"
rm -f "$T_TMP/run"/forwarding-was-off.*

echo "-- none"
printf 'SBX_EGRESS_PROFILE=none\nSBX_ROUTER_BRIDGE_PORT=\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 0 "up (none)"
cmds=$(grep '^DRY-RUN' <<<"$out")
assert_contains "$cmds" "DRY-RUN: sysctl -qw net.ipv4.conf.br-sbx.forwarding=0" "bridge forwarding off"
assert_no_match "$cmds" "forwarding=1|ip netns add|type veth|type wireguard|ip rule add" "no path out at all"
assert_contains "$out" 'counter drop comment "sandbox-egress-none"' "forward drop rendered"
assert_contains "$out" "up (none)" "logs the profile"
out=$(eg down --all); assert_rc $? 0 "down --all (none)"
assert_contains "$out" "DRY-RUN: ip link del br-sbx" "removes the bridge with --all"

echo "-- wg.conf choice"
pick() { SBX_ENV_FILE="$T_TMP/egress.env" SBX_ETC_DIR="$T_TMP/etc" HS_SOURCE_ONLY=1 bash -c '. "$1"; load_settings; echo "$WG_CONF"' _ "$E"; }
: >"$T_TMP/egress.env"
assert_eq "$(pick)" "$T_TMP/etc/wg-mullvad.conf" "legacy host: wg-mullvad.conf"
: >"$T_TMP/etc/wg.conf"
assert_eq "$(pick)" "$T_TMP/etc/wg.conf" "generic wg.conf preferred when present"
rm -f "$T_TMP/etc/wg.conf"
printf 'SBX_WG_IF=wg-sbx\n' >"$T_TMP/egress.env"
assert_eq "$(pick)" "$T_TMP/etc/wg.conf" "a non-legacy tunnel name uses wg.conf"
assert_eq "$(SBX_WG_CONF=/x/y.conf pick)" "/x/y.conf" "SBX_WG_CONF wins"
printf 'SBX_EGRESS_PROFILE=wireguard-vpn\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 0 "wireguard-vpn alias brings up the kill-switch path"
assert_contains "$out" "DRY-RUN: ip netns add sandbox-egress" "netns path (alias)"

echo "-- switching profile removes the old WireGuard path (helper present)"
grep -q '^teardown_wg_path() {' "$E" && t_ok "teardown_wg_path exists" || t_fail "teardown_wg_path missing"
t_done
