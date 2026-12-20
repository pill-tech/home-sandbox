#!/bin/bash
# home-sandbox-dns (host/netns/dns-resolver.sh): rendering, dry-run commands, and what it never does.
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
D=$REPO/host/netns/dns-resolver.sh
cp "$REPO/host/etc/home-sandbox/egress.env" "$T_TMP/egress.env"
dns() { SBX_ENV_FILE="$T_TMP/egress.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" SBX_DNS_CONF_DIR="$T_TMP/run" bash "$D" "$@" 2>&1; }

out=$(dns render-conf); assert_rc $? 0 "render-conf"
assert_contains "$out" "interface: 10.201.0.2@5353" "unbound listens only on the netns transit address"
assert_contains "$out" "tcp-upstream: yes" "every upstream query over TCP"
# Cold-cache tail latency (#616): never drop a reply whose recursion took > 1.9 s. tcp-reuse-timeout stays at its
# default: 1.19.2 also uses it as the in-flight upstream TCP read deadline (#628 P1-1).
assert_contains "$out" "discard-timeout: 0" "no reply discarded for slow recursion (default 1900 ms)"
assert_not_contains "$out" "tcp-reuse-timeout:" "tcp-reuse-timeout left at its default (60 s; also the upstream TCP read deadline)"
assert_not_contains "$out" "forward-addr" "no forwarder (Mullvad's resolver fails names; no third-party resolver)"
assert_contains "$out" "do-ip6: no" "IPv4 only"
# #149 m1: DNSSEC validation with an RFC 5011 anchor in the unit's StateDirectory (bind-mounted under /var/lib/unbound).
assert_contains "$out" 'module-config: "validator iterator"' "DNSSEC validation on"
assert_contains "$out" 'auto-trust-anchor-file: "/var/lib/unbound/home-sandbox-dns/root.key"' "RFC 5011 anchor where AppArmor lets unbound write"
assert_no_match "$(grep -v '^ *#' <<<"$out")" '^ *(trust-anchor-file|trusted-keys-file|trust-anchor):' "never a static trust anchor (KSK-2017 revoked 2027-01-11)"
# The unit the installer ships (installer/host/systemd) and, in a tree that has it, the site provisioning's copy.
DNS_UNITS=("$REPO/installer/host/systemd/home-sandbox-dns.service")
[ ! -f "$REPO/host/systemd/home-sandbox-dns.service" ] || DNS_UNITS+=("$REPO/host/systemd/home-sandbox-dns.service")
for u in "${DNS_UNITS[@]}"; do
  assert_contains "$(cat "$u")" "BindPaths=/var/lib/private/home-sandbox-dns:/var/lib/unbound/home-sandbox-dns" \
    "${u#"$REPO"/}: bind-mounts its StateDirectory at the anchor directory"
done
out=$(dns render-nft); assert_rc $? 0 "render-nft"
assert_contains "$out" "ip daddr 10.64.0.1 udp dport 53 dnat ip to 10.201.0.2:5353" "guest queries DNATed to unbound"

out=$(dns --dry-run write-config); assert_rc $? 0 "write-config (dry run)"
assert_contains "$out" "would write $T_TMP/run/home-sandbox-dns.conf" "config goes to SBX_DNS_CONF_DIR"
[ ! -e "$T_TMP/run/home-sandbox-dns.conf" ] && t_ok "dry run writes nothing" || t_fail "dry run wrote the config"
out=$(dns --dry-run rules-on); assert_rc $? 0 "rules-on (dry run)"
assert_contains "$out" "DRY-RUN: ip netns exec sandbox-egress nft -f -" "DNAT is installed inside the netns only"
assert_contains "$out" "table inet sbx_dns {" "rules-on renders table inet sbx_dns"
out=$(dns --dry-run rules-off); assert_rc $? 0 "rules-off (dry run)"
assert_contains "$out" "nft delete table inet sbx_dns" "rules-off removes only its own table"
assert_not_contains "$out" "sbx_killswitch" "rules-off never touches the kill switch"

# Never in the host netns, never a host resolver change.
all=$(cat "$D")
assert_no_match "$(grep -v '^#' <<<"$all")" "resolvectl|/etc/resolv.conf|systemd-resolved|flush ruleset|(delete|add|flush) (table|chain|rule) inet sbx_killswitch" "no host resolver or kill-switch edits"
assert_no_match "$(grep -E '\bnft\b' <<<"$all" | grep -v '^#' | grep -v 'ip netns exec')" "nft -f|nft delete" "every nft change runs inside the netns"
# AppArmor (usr.sbin.unbound) lets unbound read config only under /etc/unbound: helper default and unit must agree.
assert_contains "$(cat "$D")" 'CONF_DIR=${SBX_DNS_CONF_DIR:-/etc/unbound}' "helper renders into /etc/unbound by default"
for u in "${DNS_UNITS[@]}"; do
  assert_contains "$(cat "$u")" "-c /etc/unbound/home-sandbox-dns.conf" "${u#"$REPO"/}: reads the helper's file"
done
out=$(dns bogus); assert_rc $? 1 "unknown command refused"

# --- #149 P2-2 ------------------------------------------------------------------------------------------------------
# The helper sourced (HS_SOURCE_ONLY) with its probes replaced by stubs; `calls` records what it would do.
src() { # src 'STUB DEFINITIONS' 'COMMANDS': run COMMANDS in the sourced helper; prints its stderr and CALL lines
  SBX_ENV_FILE="$T_TMP/egress.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" SBX_DNS_FAILS="$T_TMP/dns.fails" \
    HS_SOURCE_ONLY=1 bash -c '. "$1"; set +e; '"$1"'; '"$2" _ "$D" 2>&1
}
STUBS='systemctl() { echo "CALL systemctl $*"; case $1 in is-enabled) return ${EN:-0} ;; is-active) return ${AC:-0} ;; esac; return 0; }
logger() { :; }
ks_rules_ok() { return ${KS:-0}; }
listening() { return 0; }
dns_table_present() { return ${TB:-0}; }
unbound_in_netns() { return ${NN:-0}; }
probe_local() { return ${PL:-0}; }
tunnel_up() { return ${TU:-0}; }
probe_upstream() { return ${PU:-0}; }
unit_auto_restarting() { return ${AR:-1}; }
unit_restarts() { echo "${NR:-0}"; }
rules_off() { echo "CALL rules_off"; }
ip() { echo "CALL ip $*"; }
dig() { :; }
sleep() { :; }'

# (a) rules-on: never a DNAT into a kill switch without both resolver rules.
out=$(src "$STUBS" 'KS=1 rules_on; echo "rc=$?"')
assert_contains "$out" "kill switch lacks the resolver rules" "rules-on dies without the kill-switch resolver rules"
assert_not_contains "$out" "nft -f" "... and installs no DNAT"
out=$(src "$STUBS" 'rules_on; echo "rc=$?"')
assert_contains "$out" "CALL ip netns exec sandbox-egress nft -f -" "rules-on installs the DNAT when the rules are present"
# #482 P2-1: the DNSSEC trust gate before the DNAT. `ip netns exec ... dig` answers with canned headers per query
# kind (VS/VF: the validated "+dnssec . SOA" status/flags; CS: the "+cd" status; empty = no answer); every dig is
# logged to $T_TMP/digs. The EDNS line carries "flags: do" so only the header's AD bit can count.
GATE='hdr() { [ -n "$1" ] || return 0; printf ";; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n;; flags: %s; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags: do; udp: 1232\n" "$1" "$2"; }
ip() { case " $* " in
  *" dig +dnssec "*" . SOA "*) echo "dnssec" >>'"$T_TMP"'/digs; hdr "$VS" "$VF" ;;
  *" dig +cd "*" . SOA "*) echo "cd" >>'"$T_TMP"'/digs; hdr "$CS" "qr rd ra cd" ;;
  *" nft -f - "*) cat >/dev/null; echo "CALL ip $*" ;;
  *) echo "CALL ip $*" ;; esac; }'
gate() { rm -f "$T_TMP/digs"; src "$STUBS
$GATE" "$1; (rules_on); echo rc=\$?"; }
out=$(gate 'VS=NOERROR VF="qr rd ra ad"')
assert_contains "$out" "CALL ip netns exec sandbox-egress nft -f -" "gate: '. SOA' NOERROR with AD -> DNAT installed"
assert_contains "$out" "rc=0" "... rules-on succeeds"
assert_eq "$(cat "$T_TMP/digs")" dnssec "... and +cd is never asked"
for c in 'VS=NOERROR VF="qr rd ra" CS=NOERROR|NOERROR without AD' 'VS=SERVFAIL VF="qr rd ra" CS=NOERROR|SERVFAIL' \
  'VS= CS=NOERROR|validated query unanswered'; do
  out=$(gate "${c%%|*}")
  assert_contains "$out" "rc=1" "gate: ${c#*|}, +cd NOERROR (broken trust) -> rules-on fails"
  assert_not_contains "$out" "nft -f" "... and installs no DNAT (fail closed: sandboxes ask 10.64.0.1)"
  assert_contains "$out" "DNSSEC: '. SOA' does not validate" "... and says why"
  assert_eq "$(tr '\n' ' ' <"$T_TMP/digs")" "dnssec cd " "... after asking +dnssec, then +cd"
done
for c in 'VS= CS=|neither answers (offline boot)' 'VS=SERVFAIL VF="qr rd ra" CS=SERVFAIL|both SERVFAIL (upstream unreachable)'; do
  out=$(gate "${c%%|*}")
  assert_contains "$out" "CALL ip netns exec sandbox-egress nft -f -" "gate: ${c#*|} -> DNAT installed as before"
  assert_contains "$out" "rc=0" "... rules-on succeeds"
done
out=$(gate 'VS=NOERROR VF="qr aa rd ra" CS=NOERROR')
assert_contains "$out" "rc=1" "gate: 'aa' is not 'ad' -> still fails closed"
rm -f "$T_TMP/digs"
out=$(src "$STUBS
$GATE" 'VS=NOERROR VF="qr rd ra ad" DRY=1 rules_on; echo rc=$?')
[ ! -e "$T_TMP/digs" ] && t_ok "gate: --dry-run asks nothing" || t_fail "gate: dry run asked $(cat "$T_TMP/digs")"

# ks_rules_ok itself: UDP and TCP, both pinned to the resolver address.
chain='iifname "veth-sbx-ns" ip saddr 10.200.0.0/16 ip daddr 10.201.0.2 udp dport 5353 ct status dnat accept
iifname "veth-sbx-ns" ip saddr 10.200.0.0/16 ip daddr 10.201.0.2 tcp dport 5353 ct status dnat accept'
for case in both:0 udp-only:1 tcp-only:1 unpinned:1; do
  name=${case%:*} want=${case#*:}
  case $name in
    both) c=$chain ;; udp-only) c=$(grep udp <<<"$chain") ;; tcp-only) c=$(grep tcp <<<"$chain") ;;
    unpinned) c=${chain//ip daddr 10.201.0.2 /} ;;
  esac
  out=$(src "ip() { printf '%s\n' \"\$KSC\"; }" "export KSC=\"$c\"; load; ks_rules_ok; echo rc=\$?")
  assert_contains "$out" "rc=$want" "ks_rules_ok: $name -> $want"
done

# (b) rules-off removes the DNAT even when egress.env does not validate (older renderer, bad edit).
echo "SBX_BOGUS_KEY=1" >"$T_TMP/bad.env"
out=$(SBX_ENV_FILE="$T_TMP/bad.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" bash "$D" --dry-run rules-off 2>&1); rc=$?
assert_rc $rc 0 "rules-off with an invalid egress.env still succeeds"
assert_contains "$out" "DRY-RUN: ip netns exec sandbox-egress nft delete table inet sbx_dns" "... and still deletes the DNAT (default netns)"
out=$(SBX_ENV_FILE="$T_TMP/egress.env" SBX_RENDER=/nonexistent/sbx_render.py bash "$D" --dry-run rules-off 2>&1); rc=$?
assert_rc $rc 0 "rules-off without a renderer still succeeds"
assert_contains "$out" "nft delete table inet sbx_dns" "... and still deletes the DNAT"

# (c) health: every decision, in order.
h() { src "$STUBS" "$1 cmd_health; echo rc=\$?"; }
out=$(h 'EN=1 KS=1 AC=1'); assert_contains "$out" "rc=0" "health: disabled unit -> nothing"
assert_not_contains "$out" "CALL rules_off" "health: disabled unit -> no action at all"
assert_not_contains "$out" "systemctl start" "health: disabled unit -> not started"
out=$(h 'KS=1'); assert_contains "$out" "CALL rules_off" "health: kill switch without resolver rules -> DNAT removed"
assert_not_contains "$out" "systemctl restart" "... and no restart loop from health"
out=$(h 'AC=1'); assert_contains "$out" "CALL systemctl start home-sandbox-dns.service" "health: inactive -> started"
out=$(h 'AC=1 AR=0'); assert_not_contains "$out" "CALL systemctl start" "health: in its restart back-off (#201 m5) -> not started early"
assert_not_contains "$out" "CALL systemctl restart" "... nor restarted"
assert_contains "$out" "restart back-off" "... and says why"
out=$(h 'NN=1'); assert_contains "$out" "CALL systemctl restart home-sandbox-dns.service" "health: unbound outside the current netns -> restarted"
out=$(h 'TB=1'); assert_contains "$out" "CALL systemctl restart home-sandbox-dns.service" "health: DNAT table missing -> restarted"
out=$(h 'PL=1'); assert_contains "$out" "CALL systemctl restart home-sandbox-dns.service" "health: no local answer (wedged) -> restarted"
out=$(h ''); assert_not_contains "$out" "systemctl restart" "health: all good -> no restart"
assert_not_contains "$out" "systemctl start" "health: all good -> nothing started"
# Upstream: restart only after 3 consecutive failures with the tunnel up; tunnel down resets (no flapping on wg-down).
rm -f "$T_TMP/dns.fails"
out=$(h 'PU=1'); assert_not_contains "$out" "systemctl restart" "health: upstream failure 1/3 -> no restart"
assert_eq "$(cat "$T_TMP/dns.fails")" 1 "... counted"
out=$(h 'PU=1'); assert_eq "$(cat "$T_TMP/dns.fails")" 2 "health: upstream failure 2/3 counted"
out=$(h 'PU=1'); assert_contains "$out" "CALL systemctl restart home-sandbox-dns.service" "health: upstream failure 3/3 -> restarted"
[ ! -e "$T_TMP/dns.fails" ] && t_ok "... counter reset after the restart" || t_fail "counter not reset after the restart"
echo 2 >"$T_TMP/dns.fails"
out=$(h 'TU=1 PU=1'); assert_not_contains "$out" "systemctl restart" "health: tunnel down -> never restarts"
[ ! -e "$T_TMP/dns.fails" ] && t_ok "... and resets the counter (wg-down / kill-switch test never flaps)" || t_fail "tunnel down kept the counter"
echo 2 >"$T_TMP/dns.fails"
out=$(h ''); [ ! -e "$T_TMP/dns.fails" ] && t_ok "health: an upstream success resets the counter" || t_fail "success kept the counter"
# #482 P2-3: a healthy upstream probe clears systemd's restart count, so the RestartSteps= back-off never ratchets.
out=$(h 'NR=3'); assert_contains "$out" "CALL systemctl reset-failed home-sandbox-dns.service" "health: healthy with NRestarts 3 -> reset-failed"
assert_not_contains "$out" "systemctl restart" "... and no restart (MainPID untouched)"
assert_not_contains "$out" "systemctl start" "... and no start"
out=$(h 'NR=0'); assert_not_contains "$out" "reset-failed" "health: healthy with NRestarts 0 -> no reset-failed"
out=$(h 'NR=3 PU=1'); assert_not_contains "$out" "reset-failed" "health: upstream failing -> restart count kept"
out=$(h 'NR=3 TU=1'); assert_not_contains "$out" "reset-failed" "health: tunnel down -> restart count kept"
out=$(h 'NR=3 PL=1'); assert_not_contains "$out" "reset-failed" "health: wedged -> restart count kept"
rm -f "$T_TMP/dns.fails"
for c in "4|4" "|0" "x|0" "fail|0"; do   # unit_restarts itself: only a number from systemctl counts
  v=${c%|*} want=${c#*|}
  if [ "$v" = fail ]; then st='systemctl() { return 1; }'; else st="systemctl() { echo '$v'; }"; fi
  out=$(src "$st" 'unit_restarts')
  assert_eq "$out" "$want" "unit_restarts: systemctl says '${v}' -> $want"
done
grep -q 'hs-health-${RANDOM}${RANDOM}.example.com' "$D" && t_ok "upstream probe uses an uncached random name" || t_fail "upstream probe name"
grep -q 'hs-health-${RANDOM}${RANDOM}-$$.com' "$D" && t_ok "upstream probe also asks a random label directly under com." || t_fail "upstream probe lacks the com. label"

# #201 m2: the real probe_upstream (rcode stubbed per zone). Healthy if EITHER zone answers; a failure counts only
# when both fail, so an example.com-only outage never drives the 3-strike cache-wiping restart.
STUBS_RC=$(grep -v '^probe_upstream()' <<<"$STUBS")'
rcode() { echo "CALL rcode $1" >&2; case $1 in *.example.com) echo "${EX-NOERROR}" ;; *.com) echo "${COM-NXDOMAIN}" ;; esac; }'
hz() { src "$STUBS_RC" "$1 cmd_health; echo rc=\$?"; }
out=$(src "$STUBS_RC" 'probe_upstream; echo rc=$?')
assert_contains "$out" "rc=0" "probe_upstream: both zones answer -> healthy"
assert_match "$out" "CALL rcode hs-health-[0-9]+\.example\.com" "probe_upstream: asks a random label under example.com"
for case in "EX=SERVFAIL COM=NXDOMAIN:0:example.com fails, com. answers" "EX= COM=NXDOMAIN:0:example.com times out, com. answers" \
  "EX=NOERROR COM=SERVFAIL:0:example.com answers, com. fails" "EX=NXDOMAIN COM=:0:example.com NXDOMAIN, com. times out" \
  "EX=SERVFAIL COM=SERVFAIL:1:both fail" "EX= COM=:1:both time out" "EX=REFUSED COM=SERVFAIL:1:REFUSED + SERVFAIL"; do
  env=${case%%:*} rest=${case#*:} want=${rest%%:*} what=${rest#*:}
  out=$(src "$STUBS_RC" "$env probe_upstream; echo rc=\$?")
  assert_contains "$out" "rc=$want" "probe_upstream: $what -> rc $want"
done
out=$(src "$STUBS_RC" 'EX=SERVFAIL probe_upstream; echo rc=$?')
assert_match "$out" "CALL rcode hs-health-[0-9]+-[0-9]+\.com" "probe_upstream: falls back to a random label directly under com."
out=$(src "$STUBS_RC" 'EX=NOERROR probe_upstream; echo rc=$?')
n_rc=$(grep -c "CALL rcode" <<<"$out")
assert_eq "$n_rc" 1 "probe_upstream: example.com answers -> com. not asked (one query)"
# #616: the real rcode() and dq() give a cold recursion a second 5 s attempt (dig +time=5 +tries=2). The stub logs
# to a file: both discard ip's stderr and rcode pipes its stdout through sed.
rm -f "$T_TMP/rdq"
src "$STUBS
ip() { echo \"CALL ip \$*\" >>'$T_TMP/rdq'; }" 'load; rcode hs-health-1.example.com; dq +dnssec . SOA' >/dev/null
out=$(cat "$T_TMP/rdq" 2>/dev/null)
assert_match "$out" "CALL ip netns exec sandbox-egress dig \+time=5 \+tries=2 -p 5353 @10\.201\.0\.2 hs-health-1\.example\.com A" "rcode: dig +time=5 +tries=2"
assert_match "$out" "CALL ip netns exec sandbox-egress dig \+dnssec \+time=5 \+tries=2 -p 5353 @10\.201\.0\.2 \. SOA" "dq: dig +time=5 +tries=2"
assert_not_contains "$out" "+tries=1" "rcode / dq: never a single try"
# health with the real probe: one zone down never counts and never restarts; both down count and restart at 3.
for z in "EX=SERVFAIL" "COM=SERVFAIL"; do
  echo 2 >"$T_TMP/dns.fails"
  out=$(hz "$z"); assert_not_contains "$out" "systemctl restart" "health: $z alone (other zone answers) -> no restart"
  [ ! -e "$T_TMP/dns.fails" ] && t_ok "... and resets the fail counter" || t_fail "health: $z alone kept the counter"
done
rm -f "$T_TMP/dns.fails"
out=$(hz 'EX=SERVFAIL COM=SERVFAIL'); assert_not_contains "$out" "systemctl restart" "health: both zones fail 1/3 -> no restart"
assert_eq "$(cat "$T_TMP/dns.fails")" 1 "... counted"
out=$(hz 'EX=SERVFAIL COM='); assert_eq "$(cat "$T_TMP/dns.fails")" 2 "health: both zones fail 2/3 counted"
out=$(hz 'EX= COM=SERVFAIL'); assert_contains "$out" "CALL systemctl restart home-sandbox-dns.service" "health: both zones fail 3/3 -> restarted"
[ ! -e "$T_TMP/dns.fails" ] && t_ok "... counter reset after the restart" || t_fail "counter not reset after the restart"
grep -q 'name="hs-${RANDOM}${RANDOM}-$$.example.com"' "$D" && t_ok "check has a cache-proof uncached probe (P2-3a)" || t_fail "check lacks the uncached probe"

# #482 P2-2: `check` proves validation is on in production: AD on cloudflare.com, SERVFAIL on dnssec-failed.org.
CHK='hdr() { [ -n "$1" ] || return 0; printf ";; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n;; flags: %s; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags: do; udp: 1232\n" "$1" "$2"; }
ip() { case " $* " in
  *" +short "*) echo 192.0.2.1 ;;
  *" cloudflare.com "*) hdr "${CF-NOERROR}" "${CFF-qr rd ra ad}" ;;
  *" dnssec-failed.org "*) hdr "${DF-SERVFAIL}" "qr rd ra" ;;
  *" hs-"*".example.com "*) [ -z "${UNC9:-}" ] || return 9; hdr NXDOMAIN "qr rd ra" ;;
  *" dig "*) hdr NXDOMAIN "qr rd ra" ;;
  *) echo "CALL ip $*" ;; esac; }'
ck() { src "$STUBS
$CHK" "$1 cmd_check; echo rc=\$?"; }
out=$(ck '')
assert_contains "$out" "PASS dns: DNSSEC: signed cloudflare.com -> NOERROR with AD (validated)" "check: AD on a signed zone -> PASS"
assert_contains "$out" "PASS dns: DNSSEC: dnssec-failed.org (bad signatures) -> SERVFAIL" "check: SERVFAIL on dnssec-failed.org -> PASS"
assert_not_contains "$out" "FAIL dns" "check: all PASS with validation on"
assert_contains "$out" "rc=0" "... exit 0"
out=$(ck 'CFF="qr rd ra"')
assert_contains "$out" "FAIL dns: DNSSEC: signed cloudflare.com -> NOERROR, no AD" "check: no AD flag -> FAIL"
assert_contains "$out" "rc=1" "... exit 1"
out=$(ck 'CF= ')
assert_contains "$out" "FAIL dns: DNSSEC: signed cloudflare.com -> no answer" "check: cloudflare.com unanswered -> FAIL"
assert_contains "$out" "rc=1" "... exit 1"
out=$(ck 'DF=NOERROR')
assert_contains "$out" "FAIL dns: DNSSEC: dnssec-failed.org -> NOERROR (want SERVFAIL" "check: dnssec-failed.org answered (validation off) -> FAIL"
assert_contains "$out" "rc=1" "... exit 1"
out=$(ck 'DF=')
assert_contains "$out" "FAIL dns: DNSSEC: dnssec-failed.org -> no answer" "check: dnssec-failed.org timeout -> FAIL"
# #628 Minor 1: a dig timeout (exit 9) on the uncached probe under the helper's own `set -euo pipefail` (no `set +e`,
# as `home-sandbox-dns check` runs it) is a FAIL line and exit 1, never an errexit abort with 9 before DNSSEC.
out=$(SBX_ENV_FILE="$T_TMP/egress.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" SBX_DNS_FAILS="$T_TMP/dns.fails" \
  HS_SOURCE_ONLY=1 bash -c '. "$1"; '"$STUBS
$CHK"'; UNC9=1 cmd_check' _ "$D" 2>&1)
rc=$?
assert_eq "$rc" 1 "check: uncached probe times out (dig exit 9) under errexit -> exit 1 (not 9)"
assert_match "$out" "FAIL dns: uncached hs-[0-9]+-[0-9]+\.example\.com -> no answer" "... prints the uncached FAIL line"
assert_contains "$out" "PASS dns: DNSSEC: signed cloudflare.com -> NOERROR with AD (validated)" "... and still runs the AD check"
assert_contains "$out" "PASS dns: DNSSEC: dnssec-failed.org (bad signatures) -> SERVFAIL" "... and the SERVFAIL check"

# #201 P2-1: settings that do not load -> health removes the DNAT and fails (never a DNAT to a dead resolver).
# A renderer from before home-sandbox-dns: valid env output, but no SBX_DNS_PORT.
cat >"$T_TMP/old_render.py" <<'PY'
import sys
if sys.argv[1] == "env":
    print("SBX_NETNS=sandbox-egress\nSBX_TRANSIT_NS=10.201.0.2/30\nSBX_WG_IF=wg-mullvad\nSBX_DNS=10.64.0.1")
    sys.exit(0)
sys.exit(2)
PY
hs() { # hs RENDER ENV: cmd_health with every probe stubbed; prints CALL lines and rc
  SBX_ENV_FILE="$2" SBX_RENDER="$1" SBX_DNS_FAILS="$T_TMP/dns.fails" HS_SOURCE_ONLY=1 \
    bash -c '. "$1"; set +e; '"$STUBS"'; cmd_health; echo "rc=$?"' _ "$D" 2>&1
}
out=$(hs "$T_TMP/old_render.py" "$T_TMP/egress.env")
assert_contains "$out" "CALL rules_off" "health: older renderer without SBX_DNS_PORT -> DNAT removed"
assert_contains "$out" "rc=1" "... and health fails (journal/timer show it)"
assert_contains "$out" "incomplete settings" "... and load logs why to stderr (#224 n2)"
assert_not_contains "$out" "CALL systemctl restart" "... and no restart of a resolver it cannot check"
out=$(hs "$REPO/host/netns/sbx_render.py" "$T_TMP/bad.env")
assert_contains "$out" "CALL rules_off" "health: invalid egress.env -> DNAT removed"
assert_contains "$out" "rc=1" "... and health fails"
out=$(EN=1 hs "$T_TMP/old_render.py" "$T_TMP/egress.env")
assert_not_contains "$out" "CALL rules_off" "health: disabled unit + broken settings -> still nothing (operator's choice)"
grep -q 'run install -d -m 0700 "$(dirname "$FAILS")"' "$D" && t_ok "m1: the fail counter's directory is created 0700" || t_fail "m1: /run/home-sandbox mode"

# #149 m1: seed-anchor. Seeds a missing / empty / garbage anchor from dns-root-data; never touches unbound's state file.
sa() { SBX_DNS_ANCHOR_DIR="$T_TMP/anchor" SBX_DNS_ANCHOR_SEED="${SEED:-$T_TMP/root.key.seed}" bash "$D" seed-anchor 2>&1; }
mkdir -p "$T_TMP/anchor"
printf '. IN DNSKEY 257 3 8 AwEAAaz/tAm8 ; keytag 20326\n. IN DNSKEY 257 3 8 AwEAAa96jeuk ; keytag 38696\n' >"$T_TMP/root.key.seed"
out=$(sa); assert_rc $? 0 "seed-anchor: missing anchor -> seeded"
cmp -s "$T_TMP/anchor/root.key" "$T_TMP/root.key.seed" && t_ok "... with dns-root-data's keys" || t_fail "seed content"
assert_eq "$(mode_of "$T_TMP/anchor/root.key")" 644 "... 0644"
assert_contains "$out" "seeded the RFC 5011 root trust anchor" "... and says so"
state=';;id: . 1
;;last_queried: 1797200000 ;;Mon Dec 14 00:00:00 2026
.	172800	IN	DNSKEY	257 3 8 AwEAAa96jeuk ;{id = 38696 (ksk), size = 2048b} ;;state=2 [  VALID  ] ;;count=0 ;;lastchange=1797000000'
printf '%s\n' "$state" >"$T_TMP/anchor/root.key"
out=$(sa); assert_rc $? 0 "seed-anchor: unbound's RFC 5011 state present -> ok"
assert_eq "$(cat "$T_TMP/anchor/root.key")" "$state" "... and left exactly as unbound wrote it (never re-seeded)"
for junk in "" "garbage" ";;id: . 1"; do
  printf '%s' "$junk" >"$T_TMP/anchor/root.key"
  out=$(sa); assert_rc $? 0 "seed-anchor: anchor '${junk:-<empty>}' -> re-seeded"
  cmp -s "$T_TMP/anchor/root.key" "$T_TMP/root.key.seed" && t_ok "... from dns-root-data" || t_fail "... not re-seeded"
done
# #482 P2-1b: unbound's ";;REVOKED" state (every key revoked: unbound treats it as no anchor) is re-seeded, even
# though old key lines are still in it.
printf ';;REVOKED\n; The zone has all keys revoked, and is\n; considered as if it has no trust anchors.\n%s\n' "$state" >"$T_TMP/anchor/root.key"
out=$(sa); assert_rc $? 0 "seed-anchor: ;;REVOKED state with an old DNSKEY line -> re-seeded"
cmp -s "$T_TMP/anchor/root.key" "$T_TMP/root.key.seed" && t_ok "... from dns-root-data" || t_fail "... REVOKED anchor kept"
printf ';;REVOKED\n%s\n' "$(cat "$T_TMP/root.key.seed")" >"$T_TMP/rev.seed"
rm -f "$T_TMP/anchor/root.key"
out=$(SEED="$T_TMP/rev.seed" sa); assert_rc $? 1 "seed-anchor: a ;;REVOKED seed is no seed -> fails"
[ ! -e "$T_TMP/anchor/root.key" ] && t_ok "... and writes nothing" || t_fail "seeded from a revoked seed"
rm -f "$T_TMP/anchor/root.key"
out=$(SEED=/nonexistent/root.key sa); assert_rc $? 1 "seed-anchor: no dns-root-data -> fails (unit does not start; DNAT stays off)"
assert_contains "$out" "install dns-root-data" "... and says what is missing"
[ ! -e "$T_TMP/anchor/root.key" ] && [ -z "$(ls -A "$T_TMP/anchor")" ] && t_ok "... and writes nothing" || t_fail "seed-anchor wrote $(ls "$T_TMP/anchor")"
out=$(SBX_DNS_ANCHOR_DIR="$T_TMP/anchor" SBX_DNS_ANCHOR_SEED="$T_TMP/root.key.seed" bash "$D" --dry-run seed-anchor 2>&1)
assert_contains "$out" "dry-run: would seed" "seed-anchor --dry-run"; [ ! -e "$T_TMP/anchor/root.key" ] && t_ok "... writes nothing" || t_fail "dry run seeded"
assert_contains "$(cat "$D")" 'ANCHOR_DIR=${SBX_DNS_ANCHOR_DIR:-${STATE_DIRECTORY:-/var/lib/home-sandbox-dns}}' "seed-anchor writes into the unit's StateDirectory"

# #149 m1: write-config validates the config with unbound-checkconf, which refuses a missing auto-trust-anchor-file;
# on the host the anchor exists only inside the unit (BindPaths=), so the checked copy lacks that line while the
# installed config keeps it. Stub checkconf: fails like the real one on the anchor line, records what it saw.
mkdir -p "$T_TMP/ckbin" "$T_TMP/ckconf"
cat >"$T_TMP/ckbin/unbound-checkconf" <<'SH'
#!/bin/sh
cp "$1" "$CK_SEEN"
grep -q 'auto-trust-anchor-file:' "$1" && { echo 'fatal error: auto-trust-anchor-file: "..." does not exist' >&2; exit 1; }
exit 0
SH
chmod +x "$T_TMP/ckbin/unbound-checkconf"
out=$(CK_SEEN="$T_TMP/ck.seen" PATH="$T_TMP/ckbin:$PATH" SBX_ENV_FILE="$T_TMP/egress.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" \
  SBX_DNS_CONF_DIR="$T_TMP/ckconf" SBX_DNS_ANCHOR_MNT="$T_TMP/ckmnt" bash "$D" write-config 2>&1); rc=$?
assert_rc $rc 0 "write-config: checkconf passes without the host-invisible anchor"
assert_contains "$(cat "$T_TMP/ckconf/home-sandbox-dns.conf")" 'auto-trust-anchor-file: "/var/lib/unbound/home-sandbox-dns/root.key"' "... the installed config keeps the anchor"
assert_contains "$(cat "$T_TMP/ck.seen")" 'module-config: "validator iterator"' "... and checkconf saw the rest of it"
[ -d "$T_TMP/ckmnt" ] && t_ok "write-config creates the anchor mount point" || t_fail "no anchor mount point"
[ "$(ls -A "$T_TMP/ckconf")" = home-sandbox-dns.conf ] && t_ok "... and leaves no temp files" || t_fail "write-config left $(ls "$T_TMP/ckconf")"

# m6: no tempfile left behind when rendering fails.
mkdir -p "$T_TMP/cfg"
out=$(SBX_ENV_FILE="$T_TMP/bad.env" SBX_RENDER="$REPO/host/netns/sbx_render.py" SBX_DNS_CONF_DIR="$T_TMP/cfg" bash "$D" write-config 2>&1); rc=$?
assert_rc $rc 1 "write-config fails on an invalid egress.env"
[ -z "$(ls -A "$T_TMP/cfg")" ] && t_ok "... and leaves no temp file behind" || t_fail "write-config left $(ls "$T_TMP/cfg")"
t_done
