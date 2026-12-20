#!/bin/bash
# home-sandbox-egress: the sandbox bridge and its isolated egress network namespace.
#
#   host netns (untouched by VPN state)          netns "sandbox-egress"
#   ─────────────────────────────────           ─────────────────────────────────────────
#   eno1 / wlp8s0 / tailscale0 / sshd            veth-sbx-ns 10.201.0.2/30
#   br-sbx 10.200.0.1/16  (Firecracker TAPs)     wg-mullvad  (WireGuard; its UDP socket stays in the
#   veth-sbx-host 10.201.0.1/30  <──────────>      host netns, so the host only sees UDP to the relay)
#   ip rule: iif br-sbx -> table 2200            default dev wg-mullvad, NAT, kill switch (inet sbx_killswitch)
#   table 2200: default via 10.201.0.2           sing-box exit proxy (home-sandbox-exit-proxy) for listed names
#   nft inet home_sandbox: br-sbx may reach only 10.200.0.1:<OCI ports>; never LAN/tailnet/loopback
#
# There is no mullvad-daemon, no fwmark rule, no host-wide VPN table and no net_cls mount anywhere.
# Only packets that ENTER on br-sbx are steered (ip rule iif br-sbx); host-originated traffic keeps the
# main table, so Tailscale and SSH can never be cut off by the tunnel. Table 2200 also holds an
# `unreachable default` (high metric): if the veth route ever disappears, sandbox traffic gets "no route",
# it never falls through to the main table (and the host forward chain drops it anyway, with a counter).
#
# L2 CONTRACT (Phase 2 must keep it): every sandbox TAP joined to br-sbx MUST be an isolated bridge port
#   ip link set dev <tap> master br-sbx && bridge link set dev <tap> isolated on
# Bridged VM-to-VM frames never hit an inet hook; port isolation stops sandboxes from reaching each other
# directly, but isolated ports still reach the bridge itself (10.200.0.1 = their gateway). Isolation alone
# does NOT stop a guest from poisoning the host's ARP entry for another guest's address or from sending with
# another lease's source IP towards the host. home-sandboxd closes that per TAP: a permanent neighbour entry
# for the lease (ip neigh ... nud permanent) and a chain in `table bridge home_sandbox_l2` that drops frames
# whose Ethernet source, IPv4 source or ARP sender is not the lease, and anything that is not IPv4/ARP.
# `check` warns about any br-sbx port without isolation.
#
#   home-sandbox-egress up          create/repair everything (idempotent); tunnel too when configured
#   home-sandbox-egress ensure      same, quiet (guard timer)
#   home-sandbox-egress down [--all]  remove the egress path (netns, tunnel, rule). The bridge and its
#                                   isolation table stay unless --all (VMs must never see an open host)
#   home-sandbox-egress wg-up | wg-down   operator switch; wg-down leaves /run/home-sandbox/wg-admin-down so the
#                                   guard (`ensure`) does not bring the tunnel back until wg-up
#   home-sandbox-egress wg-import   wg-quick config (Mullvad) on stdin -> /etc/home-sandbox/wg-mullvad.conf (0600)
#   home-sandbox-egress wg-register [LOCATION] [--via-exit-proxy]   new Mullvad device; account number on stdin
#                                   (default de-fra). HTTPS through curl, which honours HTTPS_PROXY/ALL_PROXY;
#                                   --via-exit-proxy goes through the residential SOCKS5 exit
#                                   (/etc/home-sandbox/exit-proxy.env): direct api.mullvad.net is reset on
#                                   some ISPs. Credentials never reach argv. API errors (KEY_LIMIT_REACHED...)
#                                   are printed with their code. NOTE: this runs in the HOST netns before any
#                                   tunnel exists, so the SOCKS5 username/password (RFC 1929, cleartext) and
#                                   the CONNECT to api.mullvad.net cross the same ISP path. Prefer wg-import
#                                   on an untrusted path; rotate the proxy password if it was exposed.
#   home-sandbox-egress check [--online]          PASS/FAIL lines; exit 1 on any FAIL
#   home-sandbox-egress render-host | render-ns  print the generated nftables rulesets
# Global: --dry-run (print commands; nothing changes). Settings: /etc/home-sandbox/egress.env.
#
# Egress profiles (SBX_EGRESS_PROFILE in egress.env; OSS Phase 3):
#   wireguard-killswitch (alias wireguard-vpn; the default when the key is absent): everything above.
#   direct-nat   no netns, no tunnel: the host NATs sandbox traffic out of its uplink (SBX_WAN_IF, else the IPv4
#                default route's device). Forwarding is enabled on exactly two interfaces, the bridge (outbound) and
#                the uplink (replies); blocked4 (LAN, tailnet, loopback, link-local, private) is dropped with a counter.
#                When this script turned the uplink's forwarding on, packets entering on the uplink may only be
#                forwarded to the bridge (sandbox-wan-no-transit), and `none` / `down` turn it back off. Without a
#                default route yet (boot before DHCP), `up` brings up the bridge, its table and bridge forwarding,
#                warns and succeeds; the guard's `ensure` adds the uplink once the route exists.
#   none         the bridge and its isolation table only; every forwarded packet is dropped (bridge forwarding=0).
# WireGuard config: $SBX_WG_CONF, else /etc/home-sandbox/wg.conf (any standard wg-quick config) when it exists or the
# tunnel is not named wg-mullvad, else /etc/home-sandbox/wg-mullvad.conf (hosts from before Phase 3).
set -euo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
RENDER=${SBX_RENDER:-/usr/local/lib/home-sandbox/sbx_render.py}
[ -e "$RENDER" ] || RENDER=$HERE/sbx_render.py
ENV_FILE=${SBX_ENV_FILE:-/etc/home-sandbox/egress.env}
ETC_DIR=${SBX_ETC_DIR:-/etc/home-sandbox}
WG_CONF=${SBX_WG_CONF:-}   # chosen in load_settings (pick_wg_conf) once SBX_WG_IF is known
PROCSYS=${SBX_PROCSYS:-/proc/sys}
WAN=""                     # direct-nat: the uplink (resolve_wan)
RUNDIR=${SBX_RUNDIR:-/run/home-sandbox}
ADMIN_DOWN=$RUNDIR/wg-admin-down
EXIT_ENV=${SBX_EXIT_ENV:-/etc/home-sandbox/exit-proxy.env}
VIA_EXIT=0
SETCONF=""   # this invocation's rendered WireGuard config (private key), if any
DRY=${HS_DRY_RUN:-0}
QUIET=0

log() { [ "$QUIET" = 1 ] || printf 'home-sandbox-egress: %s\n' "$*" >&2; }
warn() { printf 'home-sandbox-egress: WARN: %s\n' "$*" >&2; logger -t home-sandbox-egress "WARN: $*" 2>/dev/null || true; }
die() { printf 'home-sandbox-egress: ERROR: %s\n' "$*" >&2; exit 1; }
run() {
  if [ "$DRY" = 1 ]; then printf 'DRY-RUN:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; return 0; fi
  "$@"
}
render() { python3 "$RENDER" "$@" --env "$ENV_FILE"; }

load_settings() {
  local line k v
  while IFS= read -r line; do
    k=${line%%=*}
    v=${line#*=}
    [[ $k =~ ^SBX_[A-Z_]+$ ]] && [[ $v =~ ^[A-Za-z0-9./:,_-]*$ ]] || die "bad setting line from renderer"
    printf -v "$k" '%s' "$v"
  done < <(render env)
  NS=$SBX_NETNS BR=$SBX_BRIDGE VH=$SBX_VETH_HOST VN=$SBX_VETH_NS WG=$SBX_WG_IF
  TH_IP=${SBX_TRANSIT_HOST%/*} TN_IP=${SBX_TRANSIT_NS%/*}
  PROFILE=${SBX_EGRESS_PROFILE:-wireguard-killswitch}
  pick_wg_conf
}

# pick_wg_conf: $SBX_WG_CONF as given; else the generic wg.conf when it exists or the tunnel is not wg-mullvad;
# else the pre-Phase-3 wg-mullvad.conf (live hosts keep their file and name).
pick_wg_conf() {
  if [ -n "$WG_CONF" ]; then return 0; fi
  if [ -e "$ETC_DIR/wg.conf" ] || [ "$WG" != wg-mullvad ]; then WG_CONF=$ETC_DIR/wg.conf; else WG_CONF=$ETC_DIR/wg-mullvad.conf; fi
}

# resolve_wan [soft]: direct-nat's uplink, SBX_WAN_IF or the IPv4 default route's device. Without either it dies, or
# with `soft` leaves WAN empty and returns 1 (boot before DHCP: `up` and `check` carry on without the uplink); a dry
# run says so and uses "<wan>". Always fails when the uplink is the bridge or a bad / missing interface.
resolve_wan() {
  WAN=${SBX_WAN_IF:-}
  if [ -z "$WAN" ]; then
    WAN=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
  fi
  if [ -z "$WAN" ]; then
    [ "$DRY" = 1 ] && { WAN="<wan>"; log "dry-run: no IPv4 default route; the uplink would be found at up"; return 0; }
    [ "${1:-}" = soft ] && return 1
    die "direct-nat: no IPv4 default route and no SBX_WAN_IF; cannot tell which interface to NAT out of"
  fi
  [ "$WAN" != "$BR" ] || die "direct-nat: the uplink ($WAN) is the sandbox bridge"
  [[ $WAN =~ ^[A-Za-z0-9._@-]{1,15}$ ]] || die "direct-nat: bad uplink name from the routing table"
  WAN=${WAN%%@*}
  if [ "$DRY" != 1 ] && ! link_exists "$WAN"; then
    [ "${1:-}" = soft ] && { WAN_WHY="uplink $WAN does not exist yet"; WAN=""; return 1; }
    die "direct-nat: uplink $WAN does not exist"
  fi
}
WAN_WHY="no IPv4 default route yet (and no SBX_WAN_IF)"

# set_forwarding IFACE 0|1: per-interface IPv4 forwarding (decided on the input interface). The first time this
# script turns an interface's forwarding on, a marker remembers it was off (mark_forwarding_off), so `none` and `down`
# can put it back without undoing what something else on the host (Docker, libvirt) set, and nft-host drops transit
# from that interface meanwhile (sandbox-wan-no-transit).
set_forwarding() {
  local ifc=$1 want=$2
  [ "$want" != 1 ] || mark_forwarding_off "$ifc"
  run sysctl -qw "net.ipv4.conf.$ifc.forwarding=$want"
}

# host_routes: the host itself forwards (net.ipv4.conf.all.forwarding=1). This script never writes `all` in the host
# netns (only per-interface keys; its one ip_forward write is inside the WireGuard netns), so 1 is someone else's
# choice: Docker, libvirt, LXD, Podman, a WireGuard server or sysctl.d. That host is a router by design: no uplink
# marker, no transit lock, and nothing here turns an interface's forwarding off under it (#706 P1-A). Such forwarders
# usually start after this unit (dockerd writes ip_forward=1 seconds after network-online), so every up / ensure /
# none / down looks again.
host_routes() { [ "$(cat "$PROCSYS/net/ipv4/conf/all/forwarding" 2>/dev/null || echo 0)" = 1 ]; }

# forget_markers: drop every forwarding-was-off marker without touching any sysctl (the host routes now).
forget_markers() {
  local m n=0
  for m in "$RUNDIR"/forwarding-was-off.*; do
    [ -e "$m" ] || continue
    if [ "$DRY" = 1 ]; then printf 'DRY-RUN: rm -f %q\n' "$m" >&2; else rm -f "$m"; fi
    n=$((n + 1))
  done
  DRY_MARKED=""
  [ "$n" = 0 ] || log "the host forwards (net.ipv4.conf.all.forwarding=1, another subsystem's choice): uplink transit lock dropped, forwarding left as it is"
}

# mark_forwarding_off IFACE: leave the forwarding-was-off marker when IFACE (not the bridge) forwards nothing yet and
# the host does not route. Run before the host table is rendered, so the transit drop is in place before the uplink's
# forwarding goes on.
mark_forwarding_off() {
  local ifc=$1 cur
  if host_routes; then forget_markers; return 0; fi
  cur=$(cat "$PROCSYS/net/ipv4/conf/$ifc/forwarding" 2>/dev/null || echo "")
  if [ "$cur" = 0 ] && [ "$ifc" != "$BR" ]; then
    if [ "$DRY" = 1 ]; then printf 'DRY-RUN: mark %s forwarding-was-off\n' "$ifc" >&2; DRY_MARKED=$ifc
    else install -d -m 0700 "$RUNDIR" && : >"$RUNDIR/forwarding-was-off.$ifc"; fi
  fi
}
DRY_MARKED=""

# restore_forwarding [KEEP]: put forwarding back to 0 on every interface this script turned it on for (its markers),
# except KEEP (direct-nat's current uplink). Used by `none`, `down` and when the uplink moved to another interface.
# While the host routes (host_routes) nothing is turned off: the markers are only forgotten.
restore_forwarding() {
  local keep=${1:-} m ifc
  if host_routes; then forget_markers; return 0; fi
  for m in "$RUNDIR"/forwarding-was-off.*; do
    [ -e "$m" ] || continue
    ifc=${m##*/forwarding-was-off.}
    [ "$ifc" != "$keep" ] || continue
    if link_exists "$ifc" || [ "$DRY" = 1 ]; then run sysctl -qw "net.ipv4.conf.$ifc.forwarding=0"; fi
    if [ "$DRY" = 1 ]; then printf 'DRY-RUN: rm -f %q\n' "$m" >&2; else rm -f "$m"; fi
  done
}

# host_table_args: nft-host's extra arguments. direct-nat with the uplink's forwarding turned on by this script: lock
# uplink transit (sbx_render.py ignores them in the other profiles, so the WireGuard table stays byte-identical).
host_table_args() {
  [ "$PROFILE" = direct-nat ] && [ -n "$WAN" ] && [ "$WAN" != "<wan>" ] || return 0
  ! host_routes || return 0
  if [ -e "$RUNDIR/forwarding-was-off.$WAN" ] || [ "$DRY_MARKED" = "$WAN" ]; then
    printf '%s\n' --wan-if "$WAN" --lock-wan-forwarding
  fi
}

nft_apply() {
  # nft_apply host|ns RULESET_TEXT
  local where=$1 text=$2
  if [ "$DRY" = 1 ]; then
    printf 'DRY-RUN: nft -f - (%s) <<EOF\n%sEOF\n' "$where" "$text" >&2
    return 0
  fi
  if [ "$where" = ns ]; then printf '%s' "$text" | ip netns exec "$NS" nft -f -; else printf '%s' "$text" | nft -f -; fi
}

link_exists() { ip link show "$1" >/dev/null 2>&1; }
ns_link_exists() { [ -e "/run/netns/$NS" ] && ip -n "$NS" link show "$1" >/dev/null 2>&1; }

ensure_bridge() {
  link_exists "$BR" || run ip link add "$BR" type bridge stp_state 0
  run sysctl -qw "net.ipv6.conf.$BR.disable_ipv6=1"
  run ip addr replace "$SBX_BRIDGE_ADDR" dev "$BR"
  # Isolation first: the table is in place before the bridge comes up (set -e: no table, no UP).
  local extra
  mapfile -t extra < <(host_table_args)
  nft_apply host "$(render nft-host "${extra[@]}")"
  run ip link set "$BR" up
}

ensure_netns() {
  [ -e "/run/netns/$NS" ] || run ip netns add "$NS"
  run ip -n "$NS" link set lo up
  run ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
  run ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  run ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  # Kill switch before any path out exists.
  nft_apply ns "$(render nft-ns)"
  run install -d -m 0755 "/etc/netns/$NS"
  if [ "$DRY" = 1 ]; then
    printf 'DRY-RUN: write /etc/netns/%s/resolv.conf (nameserver %s)\n' "$NS" "$SBX_DNS" >&2
  else
    printf 'nameserver %s\n' "$SBX_DNS" >"/etc/netns/$NS/resolv.conf.new" && mv -f "/etc/netns/$NS/resolv.conf.new" "/etc/netns/$NS/resolv.conf"
  fi
}

ensure_veth() {
  if ! link_exists "$VH"; then run ip link add "$VH" type veth peer name "$VN" netns "$NS"; fi
  run sysctl -qw "net.ipv6.conf.$VH.disable_ipv6=1"
  run ip addr replace "$SBX_TRANSIT_HOST" dev "$VH"
  run ip link set "$VH" up
  run ip -n "$NS" addr replace "$SBX_TRANSIT_NS" dev "$VN"
  run ip -n "$NS" link set "$VN" up
  run ip -n "$NS" route replace "$SBX_SUBNET" via "$TH_IP" dev "$VN"
  # Forwarding only on the two sandbox interfaces (IPv4 forwarding is decided per input interface);
  # eno1/wlp8s0/tailscale0 keep forwarding=0, so the host never becomes a general router.
  run sysctl -qw "net.ipv4.conf.$BR.forwarding=1"
  run sysctl -qw "net.ipv4.conf.$VH.forwarding=1"
  run sysctl -qw "net.ipv4.conf.$VH.rp_filter=2"
}

ensure_routing() {
  run ip route replace default via "$TN_IP" dev "$VH" table "$SBX_TABLE"
  run ip route replace unreachable default metric 1000000 table "$SBX_TABLE"
  if ! ip rule show 2>/dev/null | grep -Eq "^${SBX_RULE_PRIORITY}:.*iif $BR lookup $SBX_TABLE"; then
    run ip rule add iif "$BR" lookup "$SBX_TABLE" priority "$SBX_RULE_PRIORITY"
  fi
}

wg_up() {
  local addrs a
  if [ ! -s "$WG_CONF" ]; then
    warn "no $WG_CONF: sandbox egress stays closed (kill switch); import one with: home-sandbox-egress wg-import"
    return 0
  fi
  run install -d -m 0700 "$RUNDIR"
  # Per-invocation file (mktemp: 0600, unique), remembered in SETCONF so this process's EXIT trap removes
  # exactly this file and never another invocation's (a concurrent wg-up vs the guard's ensure).
  if [ "$DRY" = 1 ]; then
    SETCONF=$RUNDIR/wg-mullvad.setconf.XXXXXX
  else
    SETCONF=$(mktemp "$RUNDIR/wg-mullvad.setconf.XXXXXX")
  fi
  if [ "$DRY" = 1 ]; then
    addrs=$(python3 "$RENDER" wg-validate --conf "$WG_CONF" --env "$ENV_FILE")
  else
    # A host-name Endpoint is resolved here, in the host netns (exit 3: it does not resolve yet, e.g. at boot before
    # DNS works). That is not fatal: egress stays closed (kill switch), the daemon still starts and the guard's
    # `ensure` retries; any other failure is a broken config.
    local rc=0
    addrs=$(python3 "$RENDER" wg-setconf --conf "$WG_CONF" --out "$SETCONF" --env "$ENV_FILE") || rc=$?
    if [ "$rc" = 3 ]; then
      cleanup_setconf
      warn "the WireGuard peer Endpoint does not resolve yet: sandbox egress stays closed (kill switch); the guard retries"
      return 0
    fi
    [ "$rc" = 0 ] || { cleanup_setconf; die "unusable WireGuard config $WG_CONF; sandbox egress stays closed"; }
  fi
  if ns_link_exists "$WG"; then run ip -n "$NS" link del "$WG"; fi
  if link_exists "$WG"; then run ip link del "$WG"; fi
  # Created in the host netns, then moved: the encrypted UDP socket stays in the host netns (normal
  # host routing to the relay), the clear-text interface lives only inside the sandbox netns.
  run ip link add "$WG" type wireguard
  run ip link set "$WG" netns "$NS"
  if ! run ip netns exec "$NS" wg setconf "$WG" "$SETCONF"; then
    cleanup_setconf
    die "wg setconf failed; tunnel not configured (sandbox egress stays closed)"
  fi
  run rm -f "$SETCONF"
  SETCONF=""
  for a in $addrs; do run ip -n "$NS" addr replace "$a" dev "$WG"; done
  run ip -n "$NS" link set "$WG" mtu "$SBX_WG_MTU" up
  run ip -n "$NS" route replace default dev "$WG"
  log "tunnel $WG up in $NS"
}

wg_down() {
  if ns_link_exists "$WG" || [ "$DRY" = 1 ]; then
    run ip -n "$NS" route del default 2>/dev/null || true
    run ip -n "$NS" link del "$WG" 2>/dev/null || true
  fi
  if link_exists "$WG"; then run ip link del "$WG"; fi
  log "tunnel down: sandbox egress closed (kill switch); host networking unaffected"
}

cmd_up() {
  case $PROFILE in
    direct-nat) up_direct_nat; return ;;
    none) up_none; return ;;
  esac
  ensure_bridge
  # Forwarding a direct-nat profile turned on for an uplink is not needed here (the tunnel's socket is local).
  restore_forwarding
  ensure_netns
  ensure_veth
  ensure_routing
  if [ -e "$ADMIN_DOWN" ]; then
    log "tunnel held down by an operator ($ADMIN_DOWN); run wg-up to bring it back"
  elif ! ns_link_exists "$WG" || [ "$DRY" = 1 ]; then
    wg_up
  fi
  log "up"
}

# The WireGuard path (tunnel, ip rule, table, veth, netns), removed when a host switches to direct-nat or none.
teardown_wg_path() {
  local had=0
  { [ -e "/run/netns/$NS" ] || link_exists "$VH" || ip rule show 2>/dev/null | grep -Eq "iif $BR lookup $SBX_TABLE"; } && had=1
  [ "$had" = 1 ] || return 0
  log "removing the WireGuard egress path left from an earlier profile"
  wg_down
  while ip rule show 2>/dev/null | grep -Eq "iif $BR lookup $SBX_TABLE"; do
    run ip rule del iif "$BR" lookup "$SBX_TABLE" priority "$SBX_RULE_PRIORITY" || break
    [ "$DRY" = 1 ] && break
  done
  run ip route flush table "$SBX_TABLE" 2>/dev/null || true
  if link_exists "$VH"; then run ip link del "$VH"; fi
  if [ -e "/run/netns/$NS" ]; then run ip netns del "$NS"; fi
}

# up_direct_nat: the bridge, its table and bridge forwarding come first and never depend on the uplink. Without an
# IPv4 default route (and no SBX_WAN_IF) it warns and succeeds (#691 P1-2: boot before the DHCP lease must not fail
# home-sandboxd); the guard's `ensure` finishes once the route exists. The uplink's forwarding-was-off marker is laid
# before the table is rendered, so the transit drop exists before the uplink forwards anything.
up_direct_nat() {
  local have_wan=1
  resolve_wan soft || have_wan=0
  [ "$have_wan" = 0 ] || [ "$WAN" = "<wan>" ] || mark_forwarding_off "$WAN"
  ensure_bridge
  teardown_wg_path
  set_forwarding "$BR" 1
  if [ "$have_wan" = 0 ]; then
    warn "direct-nat: $WAN_WHY: bridge and isolation table up, sandbox egress waits for the uplink (the guard retries)"
    return 0
  fi
  if [ "$WAN" != "<wan>" ]; then
    restore_forwarding "$WAN"
    set_forwarding "$WAN" 1
  fi
  log "up (direct-nat via $WAN)"
}

up_none() {
  ensure_bridge
  teardown_wg_path
  set_forwarding "$BR" 0
  restore_forwarding
  log "up (none)"
}

cmd_wg_down() {
  run install -d -m 0700 "$RUNDIR"
  run install -m 0600 /dev/null "$ADMIN_DOWN"
  wg_down
}

cmd_wg_up() {
  run rm -f "$ADMIN_DOWN"
  wg_up
}

# The rendered setconf holds the private key: never leave it behind, whatever fails.
cleanup_setconf() {
  if [ -n "${SETCONF:-}" ] && [ "$DRY" != 1 ]; then rm -f "$SETCONF" 2>/dev/null || true; fi
  SETCONF=""
}

cmd_down() {
  local all=${1:-}
  if [ "$PROFILE" != wireguard-killswitch ]; then
    # direct-nat / none: closing egress is bridge forwarding off; the bridge and its table stay unless --all (a VM
    # still attached must never face an unfirewalled host). A WireGuard path from an earlier profile goes too.
    teardown_wg_path
    if link_exists "$BR" || [ "$DRY" = 1 ]; then run sysctl -qw "net.ipv4.conf.$BR.forwarding=0"; fi
    # The uplink's forwarding goes back off with egress, --all or not (#691 P2-1); never under a routing host (#706).
    restore_forwarding
    # The kept table must not keep a transit lock that no marker justifies any more (it would block the host's own
    # forwarding, e.g. Docker's published ports, until the next `up`): re-render it without (one atomic nft batch).
    if [ "$all" != --all ] && [ "$DRY" != 1 ] && [ "$PROFILE" = direct-nat ] &&
      grep -q 'sandbox-wan-no-transit' <<<"$(nft list chain inet home_sandbox forward 2>/dev/null)"; then
      nft_apply host "$(render nft-host)"
    fi
    if [ "$all" = --all ]; then
      if link_exists "$BR" || [ "$DRY" = 1 ]; then run ip link del "$BR"; fi
      run nft delete table inet home_sandbox 2>/dev/null || true
    fi
    log "down ($PROFILE)${all:+ (all)}"
    return 0
  fi
  wg_down
  while ip rule show 2>/dev/null | grep -Eq "iif $BR lookup $SBX_TABLE"; do
    run ip rule del iif "$BR" lookup "$SBX_TABLE" priority "$SBX_RULE_PRIORITY" || break
    [ "$DRY" = 1 ] && break
  done
  run ip route flush table "$SBX_TABLE" 2>/dev/null || true
  if link_exists "$VH"; then run ip link del "$VH"; fi
  if [ -e "/run/netns/$NS" ]; then run ip netns del "$NS"; fi
  restore_forwarding
  if [ "$all" = --all ]; then
    if link_exists "$BR" || [ "$DRY" = 1 ]; then run ip link del "$BR"; fi
    run nft delete table inet home_sandbox 2>/dev/null || true
  fi
  log "down${all:+ (all)}"
}

cmd_wg_import() {
  local tmp
  umask 077
  run install -d -m 0755 "$(dirname "$WG_CONF")"
  # Stage the private key on tmpfs (/run), never on a disk-backed /tmp.
  install -d -m 0700 "$RUNDIR"
  tmp=$(mktemp "$RUNDIR/wg-import.XXXXXX")
  cat >"$tmp"
  if ! python3 "$RENDER" wg-validate --conf "$tmp" --env "$ENV_FILE" >/dev/null; then rm -f "$tmp"; die "not a usable WireGuard (wg-quick) config"; fi
  if [ "$DRY" = 1 ]; then rm -f "$tmp"; log "dry-run: config valid; would install it as $WG_CONF (0600)"; return 0; fi
  install -m 0600 -o root -g root "$tmp" "$WG_CONF"
  rm -f "$tmp"
  log "imported $WG_CONF; apply with: home-sandbox-egress wg-up"
}

# check_l2_isolation: every port on the sandbox bridge must be isolated (L2 contract above). Warns only:
# Phase 1 has no TAPs; Phase 2 makes this a hard gate.
check_l2_isolation() {
  local p iso n=0
  for p in "${SBX_SYSFS:-/sys}/class/net/$BR/brif"/*; do
    [ -e "$p" ] || continue
    n=$((n + 1))
    iso=$(cat "$p/isolated" 2>/dev/null || echo 0)
    if [ "$iso" = 1 ]; then echo "PASS egress: $BR port ${p##*/} is isolated"; else echo "WARN egress: $BR port ${p##*/} is NOT isolated (bridge link set dev ${p##*/} isolated on)"; fi
  done
  [ "$n" -gt 0 ] || echo "INFO egress: no ports on $BR yet"
}

cmd_wg_register() {
  local loc=$1
  if [ "$VIA_EXIT" = 1 ] && [ ! -r "$EXIT_ENV" ]; then die "--via-exit-proxy: $EXIT_ENV is missing (home-sandbox-exit-proxy set)"; fi
  if [ "$DRY" = 1 ]; then
    log "dry-run: would register a new Mullvad WireGuard device ($loc)$([ "$VIA_EXIT" = 1 ] && echo " via the residential exit")"
    return 0
  fi
  umask 077
  if [ "$VIA_EXIT" = 1 ]; then
    # Credentials go from the 0600 env file into python's environment, then into curl's stdin config.
    # shellcheck source=/dev/null
    ( set -a; . "$EXIT_ENV"; set +a
      exec python3 "$RENDER" mullvad-register --location "$loc" --out "$WG_CONF" --env "$ENV_FILE" --via-exit-proxy )
  else
    python3 "$RENDER" mullvad-register --location "$loc" --out "$WG_CONF" --env "$ENV_FILE"
  fi
}

cmd_check() {
  local bad=0 online=${1:-} hs now am
  ok() { echo "PASS egress: $*"; }
  no() { echo "FAIL egress: $*"; bad=1; }
  # Host invariants: no VPN state in the host netns, ever.
  if nft list tables 2>/dev/null | grep -qi mullvad; then no "host has a mullvad nftables table"; else ok "no mullvad nftables table on the host"; fi
  if ip rule show 2>/dev/null | grep -Eq '^5209:|0x6d6f6c65'; then no "host has Mullvad's ip rule (5209 / fwmark)"; else ok "no Mullvad ip rule on the host"; fi
  if grep -q 'net_cls' /proc/self/mountinfo 2>/dev/null; then no "a net_cls cgroup hierarchy is mounted"; else ok "no net_cls cgroup mount"; fi
  if pgrep -x mullvad-daemon >/dev/null 2>&1; then no "mullvad-daemon is running"; else ok "no mullvad-daemon"; fi
  if link_exists "$WG"; then no "$WG exists in the host netns"; else ok "$WG is not in the host netns"; fi
  if ip route show table main default 2>/dev/null | grep -Eq "dev ($VH|$WG|$BR)"; then no "host default route points into the sandbox path"; else ok "host default route untouched"; fi
  # Sandbox path.
  if ip -br link show "$BR" 2>/dev/null | grep -q 'UP\|UNKNOWN\|DOWN'; then ok "$BR exists"; else no "$BR missing"; fi
  if nft list table inet home_sandbox >/dev/null 2>&1; then ok "host isolation table inet home_sandbox"; else no "table inet home_sandbox missing"; fi
  if [ "$PROFILE" != wireguard-killswitch ]; then
    check_l2_isolation
    check_profile
    return $bad
  fi
  if [ -e "/run/netns/$NS" ]; then ok "netns $NS"; else no "netns $NS missing"; fi
  if ip netns exec "$NS" nft list table inet sbx_killswitch >/dev/null 2>&1; then ok "kill switch in $NS"; else no "kill switch table missing in $NS"; fi
  if ip rule show 2>/dev/null | grep -Eq "iif $BR lookup $SBX_TABLE"; then ok "ip rule iif $BR -> table $SBX_TABLE"; else no "ip rule for $BR missing"; fi
  if ip route show table "$SBX_TABLE" 2>/dev/null | grep -q '^unreachable default'; then ok "table $SBX_TABLE has its unreachable fallback"; else no "table $SBX_TABLE lacks the unreachable default"; fi
  [ -e "$ADMIN_DOWN" ] && echo "INFO egress: tunnel held down by an operator ($ADMIN_DOWN)"
  check_l2_isolation
  if [ -s "$WG_CONF" ]; then
    hs=$(ip netns exec "$NS" wg show "$WG" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
    now=$(date +%s)
    if [ -n "$hs" ] && [ "$hs" -gt 0 ] && [ $((now - hs)) -lt 180 ]; then ok "tunnel handshake $((now - hs)) s ago"; else no "no recent WireGuard handshake"; fi
  else
    echo "INFO egress: no WireGuard config yet (sandbox egress closed)"
  fi
  if [ "$online" = --online ] && [ "$WG" = wg-mullvad ]; then
    # Capture first, then match: `curl | grep -q` under pipefail can fail on SIGPIPE when grep exits early.
    am=$(ip netns exec "$NS" curl -4 -s --max-time 20 https://am.i.mullvad.net/json 2>/dev/null || true)
    if grep -q '"mullvad_exit_ip":true' <<<"$am"; then
      ok "netns leaves through a Mullvad exit"
    else
      no "netns does not leave through Mullvad"
    fi
  elif [ "$online" = --online ]; then
    # Any WireGuard provider: HTTPS works from inside the netns (only the tunnel leads out of it), and the exit
    # address it reports differs from the host's own.
    am=$(ip netns exec "$NS" curl -4 -s --max-time 20 https://1.1.1.1/cdn-cgi/trace 2>/dev/null || true)
    hs=$(curl -4 -s --max-time 20 https://1.1.1.1/cdn-cgi/trace 2>/dev/null || true)
    now=$(sed -n 's/^ip=//p' <<<"$am")
    if [ -z "$now" ]; then
      no "no HTTPS from inside $NS (tunnel down or not routing)"
    elif [ "$now" = "$(sed -n 's/^ip=//p' <<<"$hs")" ]; then
      no "$NS leaves with the host's own address ($now), not through the tunnel"
    else
      ok "$NS leaves through the tunnel (exit $now)"
    fi
  fi
  return $bad
}

# check_profile: direct-nat / none specifics (runs inside cmd_check: ok/no and bad are its).
check_profile() {
  local fwd table
  fwd=$(cat "$PROCSYS/net/ipv4/conf/$BR/forwarding" 2>/dev/null || echo "?")
  table=$(nft list table inet home_sandbox 2>/dev/null || true)
  if [ -e "/run/netns/$NS" ] || link_exists "$VH"; then no "a WireGuard egress path is left over ($NS / $VH) in profile $PROFILE"; else ok "no WireGuard egress path ($PROFILE)"; fi
  if [ "$PROFILE" = none ]; then
    if [ "$fwd" = 0 ]; then ok "$BR forwarding=0 (no egress)"; else no "$BR forwarding=$fwd in profile none"; fi
    if grep -q 'sandbox-egress-none' <<<"$table"; then ok "forward drop sandbox-egress-none"; else no "forward drop sandbox-egress-none missing"; fi
    return 0
  fi
  local wfwd
  if [ "$fwd" = 1 ]; then ok "$BR forwarding=1"; else no "$BR forwarding=$fwd (direct-nat needs 1)"; fi
  if ! resolve_wan soft; then
    no "direct-nat: $WAN_WHY (no uplink to NAT out of)"
  else
    wfwd=$(cat "$PROCSYS/net/ipv4/conf/$WAN/forwarding" 2>/dev/null || echo "?")
    if [ "$wfwd" = 1 ]; then ok "uplink $WAN forwarding=1 (replies)"; else no "uplink $WAN forwarding=$wfwd (direct-nat needs 1)"; fi
    if host_routes; then
      if grep -q 'sandbox-wan-no-transit' <<<"$table"; then no "the host forwards (conf.all.forwarding=1) but the uplink transit lock is still there (run: home-sandbox-egress ensure)"; else ok "the host forwards (conf.all.forwarding=1): no uplink transit lock"; fi
    elif [ -e "$RUNDIR/forwarding-was-off.$WAN" ]; then
      if grep -q 'sandbox-wan-no-transit' <<<"$table"; then ok "uplink $WAN transit drop sandbox-wan-no-transit"; else no "uplink $WAN forwarding was turned on here but sandbox-wan-no-transit is missing"; fi
    fi
  fi
  if grep -q 'sandbox-blocked4-drop' <<<"$table"; then ok "forward drop sandbox-blocked4-drop"; else no "forward drop sandbox-blocked4-drop missing"; fi
  if grep -q 'masquerade' <<<"$table"; then ok "masquerade for $SBX_SUBNET"; else no "no masquerade rule in table inet home_sandbox"; fi
  # Another firewall's forward hook with policy drop (Docker's iptables FORWARD, for one) also sees these packets and
  # must accept them too.
  if command -v iptables >/dev/null 2>&1 && iptables -S FORWARD 2>/dev/null | grep -qx -- '-P FORWARD DROP' &&
    ! iptables -S FORWARD 2>/dev/null | grep -q -- "-i $BR .*-j ACCEPT" && ! iptables -S DOCKER-USER 2>/dev/null | grep -q -- "-i $BR .*-j ACCEPT"; then
    echo "WARN egress: iptables FORWARD policy is DROP (Docker?) with no accept for $BR: sandbox egress is dropped there (iptables -I DOCKER-USER -i $BR -j ACCEPT; iptables -I DOCKER-USER -o $BR -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT)"
  fi
}

cmd_render_host() {
  local extra
  [ "$PROFILE" != direct-nat ] || resolve_wan soft || true
  mapfile -t extra < <(host_table_args)
  render nft-host "${extra[@]}"
}

main() {
  local cmd="" arg=""
  while [ $# -gt 0 ]; do
    case $1 in
      --dry-run) DRY=1 ;;
      --quiet) QUIET=1 ;;
      --via-exit-proxy) VIA_EXIT=1 ;;
      -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
      *) if [ -z "$cmd" ]; then cmd=$1; else arg=$1; fi ;;
    esac
    shift
  done
  [ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || [ "$cmd" = render-host ] || [ "$cmd" = render-ns ] || die "run as root"
  load_settings
  trap cleanup_setconf EXIT
  case $cmd in
    up) cmd_up ;;
    ensure) QUIET=1; cmd_up ;;
    down) cmd_down "$arg" ;;
    wg-up) cmd_wg_up ;;
    wg-down) cmd_wg_down ;;
    wg-import) cmd_wg_import ;;
    wg-register) cmd_wg_register "${arg:-de-fra}" ;;
    check) cmd_check "$arg" ;;
    render-host) cmd_render_host ;;
    render-ns) render nft-ns ;;
    *) die "usage: home-sandbox-egress up|ensure|down [--all]|wg-up|wg-down|wg-import|wg-register|check [--online]|render-host|render-ns" ;;
  esac
}

if [ -z "${HS_SOURCE_ONLY:-}" ]; then main "$@"; fi
