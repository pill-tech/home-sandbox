#!/bin/bash
# home-sandbox-egress --dry-run: the exact commands, their order, and the host-netns invariants.
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
E=$REPO/host/netns/sandbox-egress.sh
cp "$REPO/host/etc/home-sandbox/egress.env" "$T_TMP/egress.env"
( umask 077
  cat >"$T_TMP/wg.conf" <<'WG'
[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= # secret-scan: allow
Address = 10.66.77.88/32,fc00:bbbb:bbbb:bb01::1:1/128
DNS = 10.64.0.1

[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 185.213.154.68:51820
WG
)
eg() { SBX_ENV_FILE="$T_TMP/egress.env" SBX_WG_CONF="$T_TMP/wg.conf" SBX_RUNDIR="$T_TMP/run" bash "$E" --dry-run "$@" 2>&1; }

out=$(eg up); assert_rc $? 0 "up (dry run)"
cmds=$(grep '^DRY-RUN' <<<"$out")
assert_contains "$cmds" "DRY-RUN: ip link add br-sbx type bridge stp_state 0" "bridge"
assert_contains "$cmds" "DRY-RUN: ip addr replace 10.200.0.1/16 dev br-sbx" "bridge address"
assert_contains "$cmds" "DRY-RUN: ip netns add sandbox-egress" "netns"
assert_contains "$cmds" "DRY-RUN: ip link add veth-sbx-host type veth peer name veth-sbx-ns netns sandbox-egress" "veth pair into the netns"
assert_contains "$cmds" "DRY-RUN: ip route replace default via 10.201.0.2 dev veth-sbx-host table 2200" "sandbox default route in its own table"
assert_contains "$cmds" "DRY-RUN: ip rule add iif br-sbx lookup 2200 priority 1200" "only traffic entering on br-sbx is steered"
assert_contains "$cmds" "DRY-RUN: ip route replace unreachable default metric 1000000 table 2200" "table 2200 never falls through to main (P2-5)"
assert_contains "$cmds" "DRY-RUN: ip link add wg-mullvad type wireguard" "wireguard created in the host netns"
assert_contains "$cmds" "DRY-RUN: ip link set wg-mullvad netns sandbox-egress" "... and moved into the netns"
assert_contains "$cmds" "DRY-RUN: ip -n sandbox-egress route replace default dev wg-mullvad" "netns default via the tunnel"
assert_contains "$cmds" "DRY-RUN: ip -n sandbox-egress addr replace 10.66.77.88/32 dev wg-mullvad" "tunnel address (IPv4 only)"
assert_contains "$cmds" "DRY-RUN: sysctl -qw net.ipv4.conf.br-sbx.forwarding=1" "forwarding only on br-sbx"
assert_contains "$cmds" "DRY-RUN: ip netns exec sandbox-egress sysctl -qw net.ipv4.ip_forward=1" "global forwarding only inside the netns"
# order: host isolation before bridge up is usable; kill switch before the tunnel or veth exist
n_hostnft=$(grep -n 'nft -f - (host)' <<<"$out" | cut -d: -f1 | head -1)
n_veth=$(grep -n 'ip link add veth-sbx-host' <<<"$out" | cut -d: -f1)
n_ks=$(grep -n 'nft -f - (ns)' <<<"$out" | cut -d: -f1 | head -1)
n_wg=$(grep -n 'ip link add wg-mullvad' <<<"$out" | cut -d: -f1)
[ "$n_hostnft" -lt "$n_veth" ] && t_ok "host isolation table before any path exists" || t_fail "host table order"
[ "$n_ks" -lt "$n_veth" ] && [ "$n_ks" -lt "$n_wg" ] && t_ok "kill switch before veth and tunnel" || t_fail "kill switch order"
n_brup=$(grep -n 'DRY-RUN: ip link set br-sbx up' <<<"$out" | cut -d: -f1)
[ -n "$n_brup" ] && [ "$n_hostnft" -lt "$n_brup" ] && t_ok "host table applied before br-sbx comes UP (M2)" || t_fail "br-sbx UP before its table"
assert_contains "$out" 'counter drop comment "sandbox-fallthrough"' "host forward fallthrough drop has a counter"
assert_contains "$out" "tcp option maxseg size set rt mtu" "MSS clamp rendered into the kill switch"
assert_contains "$out" "table inet home_sandbox {" "host table rendered"
assert_contains "$out" "table inet sbx_killswitch {" "kill switch rendered"
# host-netns invariants
host_cmds=$(grep -v -- '-n sandbox-egress\|netns exec sandbox-egress' <<<"$cmds")
assert_no_match "$(grep 'ip route' <<<"$host_cmds" | grep -v 'table 2200')" "default" "every host default route is in table 2200"
assert_no_match "$cmds" "5209|fwmark|0x6d6f6c65|mullvad-daemon|net_cls|iptables" "no Mullvad-daemon style host hooks"
assert_no_match "$host_cmds" "net\.ipv4\.ip_forward=1|net\.ipv4\.conf\.all\.forwarding" "host never enables global forwarding"
assert_no_match "$cmds" "ip link set (eno1|wlp8s0|tailscale0)" "host uplinks never touched"
assert_not_contains "$out" "AQEBAQEB" "WireGuard private key never printed"

out=$(eg down); assert_rc $? 0 "down (dry run)"
assert_not_contains "$out" "ip link del br-sbx" "down keeps the bridge"
assert_not_contains "$out" "nft delete table inet home_sandbox" "down keeps the isolation table"
out=$(eg down --all)
assert_contains "$out" "DRY-RUN: ip link del br-sbx" "down --all removes the bridge"

echo "-- operator wg-down survives the guard (P2-4)"
mkdir -p "$T_TMP/run"
out=$(eg wg-down)
assert_contains "$out" "DRY-RUN: install -m 0600 /dev/null $T_TMP/run/wg-admin-down" "wg-down leaves the admin-down flag"
: >"$T_TMP/run/wg-admin-down"
out=$(eg ensure); assert_rc $? 0 "ensure with the flag"
assert_not_contains "$out" "type wireguard" "guard does NOT bring the tunnel back while an operator holds it down"
assert_contains "$out" "nft -f - (ns)" "guard still maintains the kill switch"
out=$(eg up)
assert_not_contains "$out" "type wireguard" "up respects the flag too"
out=$(eg wg-up)
assert_contains "$out" "DRY-RUN: rm -f $T_TMP/run/wg-admin-down" "wg-up clears the flag"
assert_contains "$out" "type wireguard" "wg-up brings the tunnel up"
rm -f "$T_TMP/run/wg-admin-down"
[ -z "$(find "$T_TMP/run" -name 'wg-mullvad.setconf*')" ] && t_ok "no setconf left behind" || t_fail "setconf (private key) left behind"

echo "-- m1: each invocation removes only its own setconf"
: >"$T_TMP/run/wg-mullvad.setconf.OTHER1"   # stands in for a concurrent wg-up's rendered key
: >"$T_TMP/run/wg-mullvad.setconf"          # the old shared name
out=$(eg ensure); out=$(eg check); out=$(eg render-host)
[ -e "$T_TMP/run/wg-mullvad.setconf.OTHER1" ] && [ -e "$T_TMP/run/wg-mullvad.setconf" ] && t_ok "ensure/check/render-host leave other invocations' setconf alone" || t_fail "another invocation's setconf was deleted"
own=$(SBX_RUNDIR=$T_TMP/run HS_SOURCE_ONLY=1 bash -c '. "$1"; DRY=0; SETCONF=$(mktemp "$RUNDIR/wg-mullvad.setconf.XXXXXX"); m=$(stat -c %a "$SETCONF"); printf "%s %s\n" "$SETCONF" "$m"; cleanup_setconf' _ "$E")
assert_match "$own" "wg-mullvad\.setconf\.[A-Za-z0-9]{6} 600$" "wg_up's setconf is a per-invocation mktemp file, mode 0600"
[ ! -e "${own%% *}" ] && t_ok "cleanup_setconf removes its own file" || t_fail "own setconf left behind"
[ -e "$T_TMP/run/wg-mullvad.setconf.OTHER1" ] && t_ok "cleanup_setconf keeps the other one" || t_fail "cleanup removed another invocation's file"
grep -q 'SETCONF=$(mktemp "$RUNDIR/wg-mullvad.setconf.XXXXXX")' "$E" && t_ok "wg_up uses mktemp" || t_fail "wg_up does not use mktemp"
rm -f "$T_TMP/run/wg-mullvad.setconf.OTHER1" "$T_TMP/run/wg-mullvad.setconf"

echo "-- wg-register via the residential exit (Finding 4)"
out=$(SBX_EXIT_ENV=$T_TMP/no-exit.env eg wg-register de-fra --via-exit-proxy); assert_rc $? 1 "--via-exit-proxy without exit-proxy.env refused"
assert_contains "$out" "no-exit.env is missing" "says what is missing"
( umask 077; printf 'EXIT_PROXY_HOST=h\nEXIT_PROXY_PORT=1\nEXIT_PROXY_USER=u\nEXIT_PROXY_PASS=EGRESSPASSMARKER\n' >"$T_TMP/exit.env" )
out=$(SBX_EXIT_ENV=$T_TMP/exit.env eg wg-register de-fra --via-exit-proxy); assert_rc $? 0 "wg-register --via-exit-proxy (dry run)"
assert_contains "$out" "would register a new Mullvad WireGuard device (de-fra) via the residential exit" "routes through the exit proxy"
assert_not_contains "$out" "EGRESSPASSMARKER" "proxy password never printed"
grep -q 'exec python3 "$RENDER" mullvad-register .* --via-exit-proxy' "$E" && t_ok "credentials reach python via the environment, not argv" || t_fail "wg-register wiring"

out=$(bash "$E" --help)
assert_contains "$out" "--via-exit-proxy" "m5: --help prints the whole command list"
assert_contains "$out" "render-host | render-ns" "m5: --help reaches the last command"
assert_contains "$out" "RFC 1929" "m3: cleartext SOCKS5 auth documented"

echo "-- wg-import stages on tmpfs (M2)"
out=$(eg wg-import <"$T_TMP/wg.conf"); assert_rc $? 0 "wg-import (dry run) accepts a valid config"
[ -z "$(find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'wg-import.*' 2>/dev/null)" ] && t_ok "nothing staged in TMPDIR" || t_fail "wg-import staged in TMPDIR"
grep -q 'mktemp "$RUNDIR/wg-import' "$E" && t_ok "wg-import stages in /run/home-sandbox" || t_fail "wg-import staging dir"

echo "-- L2 isolation check (P2-7)"
mkdir -p "$T_TMP/sys/class/net/br-sbx/brif/tap0" "$T_TMP/sys/class/net/br-sbx/brif/tap1"
echo 1 >"$T_TMP/sys/class/net/br-sbx/brif/tap0/isolated"; echo 0 >"$T_TMP/sys/class/net/br-sbx/brif/tap1/isolated"
out=$(BR=br-sbx SBX_SYSFS=$T_TMP/sys HS_SOURCE_ONLY=1 bash -c '. "$1"; check_l2_isolation' _ "$E" 2>&1)
assert_contains "$out" "PASS egress: br-sbx port tap0 is isolated" "isolated TAP passes"
assert_contains "$out" "WARN egress: br-sbx port tap1 is NOT isolated" "non-isolated TAP is reported"
grep -q 'bridge link set dev <tap> isolated on' "$E" && t_ok "L2 contract documented in the script" || t_fail "L2 contract doc"

rm -f "$T_TMP/wg.conf"
out=$(eg up); assert_rc $? 0 "up without a tunnel config"
assert_contains "$out" "sandbox egress stays closed" "no config = closed, not open"
assert_not_contains "$out" "type wireguard" "no tunnel created"

out=$(printf '[Interface]\nPrivateKey = x\n' | eg wg-import); assert_rc $? 1 "wg-import refuses a bad config"
printf 'SBX_SUBNET=192.168.0.0/16\n' >"$T_TMP/egress.env"
out=$(eg up); assert_rc $? 1 "refuses a sandbox subnet that overlaps the LAN"
t_done
