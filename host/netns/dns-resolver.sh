#!/bin/bash
# home-sandbox-dns: the sandboxes' DNS resolver (unbound) inside the sandbox-egress netns.
#
# Every guest's resolv.conf names SBX_DNS (Mullvad's in-tunnel resolver, 10.64.0.1; set by sbx-init from the
# kernel ip= argument and baked into the bases). From the Mullvad exit, UDP DNS to many authoritative servers goes
# unanswered (TCP to the same servers works), and that resolver fails the same names: SERVFAIL or nothing for
# index.crates.io, static.crates.io, files.pythonhosted.org, deb.debian.org, ghcr.io, registry-1.docker.io ...
# (#127/#128: Cargo in a sandbox got no IPv4 address). While this unit runs, table inet sbx_dns DNATs sandbox
# queries for SBX_DNS:53 to unbound on SBX_TRANSIT_NS:SBX_DNS_PORT, a recursive resolver that sends every
# upstream query over TCP through wg-mullvad. No third-party resolver; the kill switch is unchanged (the netns's
# only way out is still the tunnel; unbound gets no privileges, no capabilities and no IPv6).
# unbound down or crashed: DNAT removed, guests ask SBX_DNS directly again (degraded, never "no DNS").
#
#   home-sandbox-dns check          PASS/FAIL lines (incl. DNSSEC: AD on a signed zone, SERVFAIL on a broken one); exit 1 on any FAIL
#   home-sandbox-dns health         timer (2 min): start/restart a missing, stranded or wedged resolver; drop the DNAT
#                                   whenever the kill switch lacks its resolver rules (never a DNS blackhole)
#   home-sandbox-dns render-conf | render-nft     print the generated unbound.conf / nftables table
#   home-sandbox-dns write-config | seed-anchor | rules-on | rules-off     used by the unit
# Global: --dry-run (print commands; nothing changes). Settings: /etc/home-sandbox/egress.env.
set -euo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
RENDER=${SBX_RENDER:-/usr/local/lib/home-sandbox/sbx_render.py}
[ -e "$RENDER" ] || RENDER=$HERE/sbx_render.py
ENV_FILE=${SBX_ENV_FILE:-/etc/home-sandbox/egress.env}
# Under /etc/unbound: Ubuntu's AppArmor profile for /usr/sbin/unbound only lets it read its config from there
# (a config in /run or /tmp is "Permission denied" even for root). Rendered fresh at every start; unbound itself
# cannot write it (ProtectSystem=strict, unprivileged DynamicUser).
CONF_DIR=${SBX_DNS_CONF_DIR:-/etc/unbound}
CONF=$CONF_DIR/home-sandbox-dns.conf
UNIT=home-sandbox-dns.service
# DNSSEC (#149 m1): unbound's RFC 5011 root trust anchor (auto-trust-anchor-file in sbx_render.py). seed-anchor runs as
# the unit's own DynamicUser (ExecStartPre= without "+"), so STATE_DIRECTORY is the unit's StateDirectory and the file
# it writes is owned by the uid unbound later rewrites it as. Seeded only when missing, unreadable as an anchor or revoked:
# an existing file holds unbound's RFC 5011 state (KSK rollover/revocation) and must never be overwritten.
ANCHOR_DIR=${SBX_DNS_ANCHOR_DIR:-${STATE_DIRECTORY:-/var/lib/home-sandbox-dns}}
ANCHOR_SEED=${SBX_DNS_ANCHOR_SEED:-/usr/share/dns/root.key}   # dns-root-data (Ubuntu keeps it current)
ANCHOR_MNT=${SBX_DNS_ANCHOR_MNT:-/var/lib/unbound/home-sandbox-dns}   # the unit's BindPaths= target (empty on the host)
PROBE_NAMES=(index.crates.io static.crates.io files.pythonhosted.org registry-1.docker.io)
FAILS=${SBX_DNS_FAILS:-/run/home-sandbox/dns.fails}
FAIL_LIMIT=3
DRY=${HS_DRY_RUN:-0}
NS="" TN="" PORT="" WG="" SDNS=""

log() { printf 'home-sandbox-dns: %s\n' "$*" >&2; }
note() { log "$*"; logger -t home-sandbox-dns "$*" 2>/dev/null || true; }
die() { log "ERROR: $*"; exit 1; }
run() {
  if [ "$DRY" = 1 ]; then printf 'DRY-RUN:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; return 0; fi
  "$@"
}
render() { python3 "$RENDER" "$@" --env "$ENV_FILE"; }
setting() { render env | sed -n "s/^$1=//p"; }
load() { # NS TN PORT WG SDNS from the validated settings (dies if egress.env does not validate)
  local env
  env=$(render env) || die "$ENV_FILE does not validate"
  NS=$(sed -n 's/^SBX_NETNS=//p' <<<"$env")
  TN=$(sed -n 's/^SBX_TRANSIT_NS=//p' <<<"$env")
  TN=${TN%/*}
  PORT=$(sed -n 's/^SBX_DNS_PORT=//p' <<<"$env")
  WG=$(sed -n 's/^SBX_WG_IF=//p' <<<"$env")
  SDNS=$(sed -n 's/^SBX_DNS=//p' <<<"$env")
  [ -n "$NS" ] && [ -n "$TN" ] && [ -n "$PORT" ] && [ -n "$WG" ] || die "incomplete settings from $ENV_FILE"
}

# --- probes (each one small, so `health`'s decisions can be tested with stubs) ---------------------------------
# Both kill-switch input rules that admit DNATed queries to the resolver (sbx_render.py nft-ns). Without them a
# DNAT would send every sandbox query into the input chain's policy drop: no DNS at all.
ks_rules_ok() {
  local chain
  chain=$(ip netns exec "$NS" nft list chain inet sbx_killswitch input 2>/dev/null) || return 1
  grep -qF "ip daddr $TN udp dport $PORT ct status dnat accept" <<<"$chain" &&
    grep -qF "ip daddr $TN tcp dport $PORT ct status dnat accept" <<<"$chain"
}
listening() { # both the UDP and the TCP socket on TN:PORT
  ip netns exec "$NS" ss -lunH "src $TN:$PORT" 2>/dev/null | grep -q . &&
    ip netns exec "$NS" ss -ltnH "src $TN:$PORT" 2>/dev/null | grep -q .
}
dns_table_present() { ip netns exec "$NS" nft list table inet sbx_dns >/dev/null 2>&1; }
unit_enabled() { systemctl is-enabled -q "$UNIT" 2>/dev/null; }
unit_active() { systemctl is-active -q "$UNIT" 2>/dev/null; }
# Waiting out its Restart= back-off (RestartSteps=, #201 m5): systemd restarts it itself when the hold-off ends. A
# `start` here would not skip the back-off (systemd 255 queues it until the hold-off ends), but it would block
# `health` for up to RestartMaxDelaySec + TimeoutStartSec (60 s + 120 s); leave it to systemd.
unit_auto_restarting() { [ "$(systemctl show -p SubState --value "$UNIT" 2>/dev/null)" = auto-restart ]; }
unbound_in_netns() { # unbound's network namespace is the current /run/netns/NS (not one `ensure` replaced)
  local pid mine want
  pid=$(systemctl show -p MainPID --value "$UNIT" 2>/dev/null || true)
  [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  mine=$(readlink "/proc/$pid/ns/net" 2>/dev/null) || return 1
  want=$(ip netns exec "$NS" readlink /proc/self/ns/net 2>/dev/null) || return 1
  [ -n "$mine" ] && [ "$mine" = "$want" ]
}
probe_local() { # answered from unbound's own local zone: no upstream involved, so a failure means a wedged resolver
  [ "$(ip netns exec "$NS" dig +short +time=2 +tries=2 -p "$PORT" @"$TN" localhost A 2>/dev/null | head -1)" = 127.0.0.1 ]
}
tunnel_up() { ip -n "$NS" route show default 2>/dev/null | grep -q "dev $WG"; }
rcode() { # rcode NAME: the status of an UNCACHED query (a random name: proves upstream recursion, not the cache)
  ip netns exec "$NS" dig +time=5 +tries=2 -p "$PORT" @"$TN" "$1" A 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1
}
answered() { case $1 in NXDOMAIN | NOERROR) return 0 ;; *) return 1 ;; esac; }
# Upstream recursion works if EITHER zone answers (#201 m2): a random label under example.com (its servers) and one
# directly under com. (the gTLD servers: NXDOMAIN). An outage of example.com's servers alone must not count as a
# resolver failure (3 in a row = a cache-wiping restart every ~6 min); only both failing does.
probe_upstream() {
  answered "$(rcode "hs-health-${RANDOM}${RANDOM}.example.com")" ||
    answered "$(rcode "hs-health-${RANDOM}${RANDOM}-$$.com")"
}
restart_unit() { note "restarting $UNIT: $*"; run systemctl restart "$UNIT" || true; }
# systemd counts every auto-restart for as long as the unit is not fully stopped (a healthy run never clears it), so
# without a reset the RestartSteps= back-off ratchets over the unit's lifetime: after 5 crashes, however far apart,
# every later crash waits the full 60 s with no DNAT (#482 P2-3). `reset-failed` on an active unit clears only that.
unit_restarts() {
  local n
  n=$(systemctl show -p NRestarts --value "$UNIT" 2>/dev/null || true)
  if [[ $n =~ ^[0-9]+$ ]]; then echo "$n"; else echo 0; fi
}

# --- DNSSEC (#149 m1, #482 P2-1/P2-2) -------------------------------------------------------------------------
dq() { # dq FLAG NAME TYPE: dig's full answer from unbound (empty when nothing answers)
  ip netns exec "$NS" dig "$1" +time=5 +tries=2 -p "$PORT" @"$TN" "$2" "$3" 2>/dev/null || true
}
status_of() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$1" | head -1; }
ad_flag() { grep -qE '^;; flags:[^;]* ad([ ;]|$)' <<<"$1"; }   # the header's AD bit (not EDNS's "; EDNS: ... flags:")
# Trust gate before the DNAT: 0 = validating, or upstream unreachable (offline boot: cannot tell, DNAT as before);
# 1 = upstream answers but the root does not validate: a seed without the signing KSK, a revoked/broken anchor, a far
# clock. A DNAT then would SERVFAIL every signed name for every sandbox, while 10.64.0.1 would answer.
dnssec_gate_ok() {
  local v
  v=$(dq +dnssec . SOA)
  if [ "$(status_of "$v")" = NOERROR ] && ad_flag "$v"; then return 0; fi
  [ "$(status_of "$(dq +cd . SOA)")" = NOERROR ] || return 0
  return 1
}

write_config() {
  local tmp chk
  run install -d -m 0755 "$CONF_DIR"
  if [ "$DRY" = 1 ]; then
    render unbound >/dev/null
    log "dry-run: would write $CONF (0644)"
    return 0
  fi
  tmp=$(mktemp "$CONF.new.XXXXXX")
  render unbound >"$tmp" || { rm -f "$tmp"; die "cannot render unbound.conf; keeping the old one"; }
  if command -v unbound-checkconf >/dev/null 2>&1; then
    # unbound-checkconf refuses an auto-trust-anchor-file that does not exist, and here (root, host mount namespace)
    # the anchor directory is only the empty BindPaths= target: the file exists inside the unit only. So the copy
    # checked here lacks that one generated line; seed-anchor and unbound itself (at start) vet the anchor.
    chk=$(mktemp "$CONF.chk.XXXXXX") || { rm -f "$tmp"; die "cannot create a temp file in $CONF_DIR"; }
    grep -v '^[[:space:]]*auto-trust-anchor-file:' "$tmp" >"$chk" || { rm -f "$tmp" "$chk"; die "cannot prepare the config check"; }
    unbound-checkconf "$chk" >/dev/null || { rm -f "$tmp" "$chk"; die "generated unbound.conf is invalid; keeping the old one"; }
    rm -f "$chk"
  fi
  chmod 0644 "$tmp"
  mv -f "$tmp" "$CONF"
  # Mount point for the unit's StateDirectory (BindPaths=): created here, as root, before the unprivileged
  # seed-anchor and unbound start in their namespace.
  install -d -m 0755 "$ANCHOR_MNT"
}

# FILE holds at least one root DNSKEY or DS record (a seed, or unbound's own RFC 5011 state file) and is not unbound's
# ";;REVOKED" state: once every key is revoked unbound treats the file as no anchor at all (validation silently off)
# and its header says to overwrite it, so it is re-seeded like a missing one (#482 P2-1b).
anchor_ok() {
  [ -s "$1" ] && ! grep -q '^;;REVOKED' "$1" && grep -qE '^\.[[:space:]]+([0-9]+[[:space:]]+)?(IN[[:space:]]+)?(DNSKEY|DS)[[:space:]]+[0-9]' "$1"
}
seed_anchor() {
  local f=$ANCHOR_DIR/root.key tmp
  if anchor_ok "$f"; then return 0; fi
  anchor_ok "$ANCHOR_SEED" || die "no root trust anchor to seed $f from ($ANCHOR_SEED missing or empty: install dns-root-data)"
  if [ "$DRY" = 1 ]; then log "dry-run: would seed $f from $ANCHOR_SEED"; return 0; fi
  tmp=$(mktemp "$f.seed.XXXXXX") || die "cannot write in $ANCHOR_DIR"
  if ! cp "$ANCHOR_SEED" "$tmp" || ! chmod 0644 "$tmp" || ! mv -f "$tmp" "$f"; then rm -f "$tmp"; die "cannot seed $f"; fi
  note "seeded the RFC 5011 root trust anchor $f from $ANCHOR_SEED (unbound tracks it from here on)"
}

rules_on() {
  load
  if [ "$DRY" != 1 ]; then
    # Never DNAT into a kill switch that would drop the queries (an older ruleset after a rollback or re-provision):
    # fail the start instead; the unit retries and sandboxes keep asking SBX_DNS directly meanwhile.
    ks_rules_ok || die "kill switch lacks the resolver rules (ip daddr $TN udp/tcp dport $PORT ct status dnat accept); run home-sandbox-egress up"
    for _ in $(seq 50); do
      listening && break
      sleep 0.2
    done
    listening || die "unbound is not listening on $TN:$PORT (udp and tcp)"
    # Warm the cache before sandboxes are switched over: a cold unbound first fetches the root (over TCP), which
    # took ~5 s in a VM, glibc's whole per-try timeout. Best effort; never blocks the switch-over for long.
    for name in . "${PROBE_NAMES[@]}"; do
      if [ "$name" = . ]; then t=NS; else t=A; fi
      ip netns exec "$NS" timeout 12 dig +time=10 +tries=1 -p "$PORT" @"$TN" "$name" "$t" >/dev/null 2>&1 || true
    done
    # Fail closed on a broken trust state (#482 P2-1): no DNAT, sandboxes keep asking SBX_DNS, the unit backs off.
    dnssec_gate_ok || die "DNSSEC: '. SOA' does not validate (no NOERROR with AD) although +cd answers: stale or revoked root anchor, or clock skew; no DNAT (sandboxes ask $SDNS)"
  fi
  if [ "$DRY" = 1 ]; then
    printf 'DRY-RUN: ip netns exec %s nft -f - <<EOF\n%sEOF\n' "$NS" "$(render nft-dns)" >&2
  else
    render nft-dns | ip netns exec "$NS" nft -f -
  fi
}

# Must remove the DNAT whatever else is broken (bad egress.env, older renderer): never `set -e` out before the delete.
rules_off() {
  local ns
  ns=$(setting SBX_NETNS 2>/dev/null || true)
  ns=${ns:-sandbox-egress}
  if [ "$DRY" = 1 ]; then run ip netns exec "$ns" nft delete table inet sbx_dns; return 0; fi
  ip netns exec "$ns" nft delete table inet sbx_dns 2>/dev/null || true
}

cmd_health() {
  local n
  unit_enabled || return 0                                  # operator turned it off: nothing to keep alive
  # Settings that do not load (a bad egress.env, or a rollback to a renderer without SBX_DNS_PORT) mean nothing
  # below can be checked: never leave a DNAT that may point at a dead resolver; fail loudly instead (#201 P2-1).
  if ! (load); then
    note "settings from $ENV_FILE do not load (bad egress.env or an older renderer): removing the DNAT (sandboxes ask the egress resolver)"
    rules_off
    return 1
  fi
  load
  if ! ks_rules_ok; then                                     # 2. a DNAT here would be a blackhole: drop it now
    if dns_table_present; then note "kill switch lacks the resolver rules: removing the DNAT (sandboxes ask $SDNS)"; fi
    rules_off
    return 0
  fi
  if ! unit_active; then                                     # 3. inactive: start it, unless systemd is backing off
    if unit_auto_restarting; then note "$UNIT is in its restart back-off: leaving the restart to systemd"; return 0; fi
    note "$UNIT inactive: starting it"; run systemctl start "$UNIT" || true; return 0
  fi
  if ! unbound_in_netns || ! dns_table_present; then        # 4. stranded in a replaced netns, or DNAT gone
    restart_unit "unbound not in the current $NS or table inet sbx_dns missing"
    return 0
  fi
  if ! probe_local; then restart_unit "no local answer (wedged)"; return 0; fi   # 5.
  if ! tunnel_up; then rm -f "$FAILS"; return 0; fi        # 6. tunnel down (wg-down, kill-switch test): no flapping
  if probe_upstream; then
    rm -f "$FAILS"
    n=$(unit_restarts)
    if [ "$n" -gt 0 ]; then note "healthy: clearing $UNIT's restart count ($n) so a later crash restarts after 2 s, not 60 s"; run systemctl reset-failed "$UNIT" || true; fi
    return 0
  fi
  run install -d -m 0700 "$(dirname "$FAILS")"   # /run/home-sandbox stays 0700 root (#201 m1)
  n=$(($(cat "$FAILS" 2>/dev/null || echo 0) + 1))
  if [ "$DRY" = 1 ]; then log "dry-run: upstream probe failed ($n/$FAIL_LIMIT)"; else echo "$n" >"$FAILS"; fi
  if [ "$n" -ge "$FAIL_LIMIT" ]; then rm -f "$FAILS"; restart_unit "uncached names failed $n health runs in a row with the tunnel up"; fi
  return 0
}

cmd_check() {
  local bad=0 name a rc
  load
  if unit_active; then echo "PASS dns: unbound running in $NS"; else echo "FAIL dns: $UNIT not running (sandboxes ask $SDNS directly)"; bad=1; fi
  if dns_table_present; then echo "PASS dns: DNAT table inet sbx_dns present"; else echo "FAIL dns: table inet sbx_dns missing"; bad=1; fi
  if ks_rules_ok; then
    echo "PASS dns: kill switch admits only DNATed queries to $TN:$PORT (udp and tcp)"
  else
    echo "FAIL dns: kill switch input lacks the $TN:$PORT udp/tcp DNAT rules (home-sandbox-egress up)"; bad=1
  fi
  if unbound_in_netns; then echo "PASS dns: unbound is inside the current $NS"; else echo "FAIL dns: unbound is not inside the current $NS"; bad=1; fi
  for name in "${PROBE_NAMES[@]}"; do
    a=$(ip netns exec "$NS" dig +time=5 +tries=2 +short -p "$PORT" @"$TN" "$name" A 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | head -1 || true)
    if [ -n "$a" ]; then echo "PASS dns: $name A $a"; else echo "FAIL dns: no IPv4 address for $name"; bad=1; fi
  done
  # Cache-proof: a name nobody asked before must be answered by live upstream recursion now (NXDOMAIN, or NOERROR
  # where the zone answers random labels), never SERVFAIL or a timeout. Nothing in the cache can answer it.
  name="hs-${RANDOM}${RANDOM}-$$.example.com"
  # `|| true`: under pipefail a dig timeout (exit 9) would otherwise abort check here (errexit), skipping the
  # FAIL line and both DNSSEC checks below (#628 Minor 1).
  rc=$(rcode "$name") || true
  case $rc in
    NXDOMAIN | NOERROR) echo "PASS dns: uncached $name -> $rc (live upstream recursion)" ;;
    *) echo "FAIL dns: uncached $name -> ${rc:-no answer} (want NXDOMAIN/NOERROR)"; bad=1 ;;
  esac
  # DNSSEC validation is on in production (#149 m1, #482 P2-2): a signed zone validates, a broken one is refused.
  a=$(dq +dnssec cloudflare.com A); rc=$(status_of "$a")
  if [ "$rc" = NOERROR ] && ad_flag "$a"; then echo "PASS dns: DNSSEC: signed cloudflare.com -> NOERROR with AD (validated)"; else
    echo "FAIL dns: DNSSEC: signed cloudflare.com -> ${rc:-no answer}$(ad_flag "$a" || echo ', no AD') (want NOERROR with AD)"; bad=1; fi
  rc=$(status_of "$(dq +dnssec dnssec-failed.org A)")
  if [ "$rc" = SERVFAIL ]; then echo "PASS dns: DNSSEC: dnssec-failed.org (bad signatures) -> SERVFAIL"; else
    echo "FAIL dns: DNSSEC: dnssec-failed.org -> ${rc:-no answer} (want SERVFAIL: validation off?)"; bad=1; fi
  return $bad
}

main() {
  local cmd=""
  while [ $# -gt 0 ]; do
    case $1 in
      --dry-run) DRY=1 ;;
      -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
      *) [ -z "$cmd" ] || die "one command only"; cmd=$1 ;;
    esac
    shift
  done
  case $cmd in
    render-conf) render unbound ;;
    render-nft) render nft-dns ;;
    write-config) write_config ;;
    seed-anchor) seed_anchor ;;
    rules-on) rules_on ;;
    rules-off) rules_off ;;
    check) cmd_check ;;
    health) cmd_health ;;
    *) die "usage: home-sandbox-dns check|health|render-conf|render-nft|write-config|seed-anchor|rules-on|rules-off [--dry-run]" ;;
  esac
}

if [ -z "${HS_SOURCE_ONLY:-}" ]; then main "$@"; fi
