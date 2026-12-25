#!/bin/sh
# install.sh: install Home Sandbox on an existing x86_64 Linux host (Ubuntu 24.04, Debian 12/13) with /dev/kvm.
# Nothing is wiped: the pool is a directory (or Btrfs subvolumes) on a filesystem the host already has.
# POSIX sh (dash-safe), so `curl -fsSL <url>/install.sh | sudo sh -s -- [options]` works without bash.
#
#   install.sh [options]                 install or update (idempotent)
#
# Re-run / upgrade: every option not given keeps what the existing install uses (egress.env, daemon.env and
# /var/lib/home-sandbox/install.state): egress profile, subnet, DNS, uplink, tunnel name, OCI / router / HTTP bridge
# ports and upstream, DNSSEC, pool, Btrfs layout, bind and sizing profile. A different egress profile needs an explicit
# --egress; a different pool or pool layout needs --reinit.
#   install.sh --uninstall [--purge]     remove units and binaries; --purge also /etc/home-sandbox, the pool and state
#
# Options:
#   --profile balanced|thread-tier|workstation   sizing profile (hsbx init / home-sandboxd --autosize; default balanced)
#   --pool DIR              pool root (default /var/lib/home-sandbox/pool; /srv/sandbox with --btrfs-subvols)
#   --btrfs-subvols         the pool's @bases @oci-cache @vms @snapshots-cold @tmp are Btrfs subvolumes (created when
#                           missing on a Btrfs pool) and the daemon refuses to start on anything else
#   --bind loopback|tailscale|ADDR:PORT   API listener (default loopback = 127.0.0.1:7420; tailscale = this host's
#                           Tailscale IPv4 :7420). Alias: --listen
#   --egress direct-nat|wireguard-killswitch|wireguard-vpn|none   sandbox egress (default direct-nat; wireguard-killswitch
#                           when --wg-conf is given)
#   --wg-conf FILE          a wg-quick config for the sandboxes' tunnel (installed 0600 as /etc/home-sandbox/wg.conf)
#   --wan-if IF             direct-nat: the uplink to NAT out of (default: the IPv4 default route's device)
#   --dns IP                the sandboxes' resolver (default 1.1.1.1; with --wg-conf its DNS= address)
#   --subnet CIDR           the sandbox subnet, an IPv4 /16../24 (default 10.200.0.0/16); refused when it overlaps
#                           any route of this host
#   --bases LIST            comma-separated subset of base,dev,docker (default base,dev). Alias: --base
#   --with-docker           add docker to --bases
#   --with-dnssec           a DNSSEC-validating resolver for the sandboxes (wireguard-killswitch only)
#   --without-dnssec        drop it again on a re-run (its unit is disabled and removed)
#   --with-http-bridge A.B.C.D:PORT   an HTTP allow-list bridge from the sandboxes to one upstream, on the bridge
#                           address port 8318 (--http-bridge-port)
#   --without-http-bridge   drop it again on a re-run (its socket and service are disabled and removed, its port
#                           closed); a bare re-run keeps an existing bridge as it is
#   --release-tag TAG       release to install (default latest). Alias: --version
#   --release-base-url URL  where the release files are (default https://github.com/OWNER/REPO/releases, OWNER/REPO
#                           stamped into a released install.sh by its release build, else $HSBX_RELEASE_REPO)
#   --offline-dir DIR       install from a local release directory (SHA256SUMS + files): no network. Alias: --from-dir
#   --from-tarball FILE     install from a tar(.gz) of a release directory: no network
#   --reinit                regenerate daemon.env and the API token (default: existing ones are kept)
#   --allow-small-pool      accept 6 GiB free for the pool instead of 20 GiB (small test VMs)
#   --no-smoke              skip the live smoke test (hsbx doctor --smoke)
#   --dry-run               check everything, print what would change, change nothing
#   --yes                   no questions (--purge asks otherwise)
#   --root DIR              lay everything out under DIR (tests): no host checks, packages, users, systemctl or smoke
#
# Every downloaded or offline file is checked against the release's SHA256SUMS before a byte of it is installed.
# The API token is written 0600 and never printed.
set -eu
umask 022

ME=home-sandbox-install
# The repository whose GitHub releases are the default source. Empty in the source tree (no default: an unstamped
# install.sh needs --release-base-url, --offline-dir, --from-tarball or HSBX_RELEASE_REPO); a release build stamps it.
DEFAULT_RELEASE_REPO=''  # stamped by scripts/build-release.sh --release-repo
RELEASE_REPO=${HSBX_RELEASE_REPO:-$DEFAULT_RELEASE_REPO}
DEFAULT_SUBNET=10.200.0.0/16
BRIDGE=br-sbx
HTTP_BRIDGE_PORT=8318

PROFILE=balanced POOL="" BTRFS=0 BIND=loopback EGRESS="" WG_IN="" WAN_IF="" DNS="" SUBNET=$DEFAULT_SUBNET
BASES=base,dev WITH_DOCKER=0 WITH_DNSSEC=0 HTTP_UPSTREAM="" WITHOUT_HTTP=0 RELEASE_TAG=latest RELEASE_BASE_URL="" OFFLINE_DIR=""
FROM_TARBALL="" REINIT=0 SMALL_POOL=0 NO_SMOKE=0 DRY=0 YES=0 R="" UNINSTALL=0 PURGE=0
STAGE="" MANIFEST_NEW="" GUARD_PENDING=0 APT_UPDATED=0
# Options given on this command line (re-runs keep the existing install's value for every other one).
GIVEN=" "
WG_IF=wg-sbx OCI_PORTS="" ROUTER_BRIDGE_PORT="" EGRESS_EXTRA=""

log() { printf '%s: %s\n' "$ME" "$*" >&2; }
warn() { log "WARN: $*"; }
die() { log "ERROR: $*"; exit 1; }
run() {
  if [ "$DRY" = 1 ]; then
    printf 'DRY-RUN:' >&2
    for a in "$@"; do printf ' %s' "$a" >&2; done
    printf '\n' >&2
    return 0
  fi
  "$@"
}
need() { [ "$1" -ge 2 ] || die "$2 needs a value"; }
cleanup() {
  if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then rm -rf "$STAGE"; fi
  # Once activate() enabled the units (or paused the timer for the smoke test), the guard timer is enabled and started
  # whatever failed after: it is the egress recovery path (#706 m1).
  if [ "$GUARD_PENDING" = 1 ]; then systemctl enable --now home-sandbox-egress-guard.timer >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

while [ $# -gt 0 ]; do
  case $1 in
    --profile) need $# "$1"; PROFILE=$2; GIVEN="$GIVEN profile "; shift 2 ;;
    --pool) need $# "$1"; POOL=$2; GIVEN="$GIVEN pool "; shift 2 ;;
    --btrfs-subvols) BTRFS=1; GIVEN="$GIVEN btrfs "; shift ;;
    --bind | --listen) need $# "$1"; BIND=$2; GIVEN="$GIVEN bind "; shift 2 ;;
    --egress) need $# "$1"; EGRESS=$2; GIVEN="$GIVEN egress "; shift 2 ;;
    --wg-conf) need $# "$1"; WG_IN=$2; shift 2 ;;
    --wan-if) need $# "$1"; WAN_IF=$2; GIVEN="$GIVEN wan_if "; shift 2 ;;
    --dns) need $# "$1"; DNS=$2; GIVEN="$GIVEN dns "; shift 2 ;;
    --subnet) need $# "$1"; SUBNET=$2; GIVEN="$GIVEN subnet "; shift 2 ;;
    --bases | --base) need $# "$1"; BASES=$2; shift 2 ;;
    --with-docker) WITH_DOCKER=1; shift ;;
    --with-dnssec) WITH_DNSSEC=1; GIVEN="$GIVEN dnssec "; shift ;;
    --without-dnssec) WITH_DNSSEC=0; GIVEN="$GIVEN dnssec "; shift ;;
    --with-oci-cache) die "--with-oci-cache is not available in this installer yet (the release carries no OCI cache)" ;;
    --with-http-bridge) need $# "$1"; HTTP_UPSTREAM=$2; GIVEN="$GIVEN http "; shift 2 ;;
    --without-http-bridge) WITHOUT_HTTP=1; GIVEN="$GIVEN http "; shift ;;
    --http-bridge-port) need $# "$1"; HTTP_BRIDGE_PORT=$2; GIVEN="$GIVEN http_port "; shift 2 ;;
    --release-tag | --version) need $# "$1"; RELEASE_TAG=$2; shift 2 ;;
    --release-base-url) need $# "$1"; RELEASE_BASE_URL=$2; shift 2 ;;
    --offline-dir | --from-dir) need $# "$1"; OFFLINE_DIR=$2; shift 2 ;;
    --from-tarball) need $# "$1"; FROM_TARBALL=$2; shift 2 ;;
    --reinit) REINIT=1; shift ;;
    --allow-small-pool) SMALL_POOL=1; shift ;;
    --no-smoke) NO_SMOKE=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --yes | -y) YES=1; shift ;;
    --root) need $# "$1"; R=$2; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    # The whole header comment, up to the first line that is not one (#714 n3): no option is ever clipped.
    -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0" 2>/dev/null; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# --- validation ------------------------------------------------------------------------------------------------------
safe_path() { # an absolute path of plain characters, no `..`
  case $1 in /*) ;; *) return 1 ;; esac
  case $1 in *..* | *//* | *[!A-Za-z0-9._/@-]*) return 1 ;; esac
  return 0
}
if [ -n "$R" ]; then
  case $R in /*) ;; *) R=$(pwd)/$R ;; esac
  safe_path "$R" || die "--root $R: an absolute path of plain characters"
  R=${R%/}
fi
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || die "--purge only goes with --uninstall"
[ "$WITHOUT_HTTP" = 0 ] || [ -z "$HTTP_UPSTREAM" ] || die "--with-http-bridge and --without-http-bridge exclude each other"

ETC=$R/etc/home-sandbox
BIN=$R/usr/local/bin
SBIN=$R/usr/local/sbin
LIB=$R/usr/local/lib/home-sandbox
SHARE=$R/usr/local/share/home-sandbox
UNITS=$R/etc/systemd/system
TMPFILES=$R/etc/tmpfiles.d/home-sandbox-vms.conf
STATE=$R/var/lib/home-sandbox
MANIFEST=$STATE/installed-files
UNIT_NAMES="home-sandboxd.service home-sandbox-egress.service home-sandbox-egress-guard.service home-sandbox-egress-guard.timer home-sandbox-dns.service home-sandbox-http-bridge.socket home-sandbox-http-bridge.service"

live() { [ -z "$R" ] && [ "$DRY" = 0 ]; }

# record PATH: remember an installed path (host path, without --root) for --uninstall.
record() {
  [ -n "$MANIFEST_NEW" ] || return 0
  printf '%s\n' "${1#"$R"}" >>"$MANIFEST_NEW"
}

# put MODE DEST: stdin into DEST atomically (a fresh file beside it, then rename), root-owned.
put() {
  if [ "$DRY" = 1 ]; then cat >/dev/null; log "dry-run: would write $2 ($1)"; return 0; fi
  mkdir -p "$(dirname "$2")"
  rm -f "$2.hsbx-new"
  (umask 077 && cat >"$2.hsbx-new") || die "cannot write $2"
  chmod "$1" "$2.hsbx-new"
  [ -n "$R" ] || chown root:root "$2.hsbx-new"
  mv -f "$2.hsbx-new" "$2"
  record "$2"
}
# putf MODE SRC DEST
putf() { put "$1" "$3" <"$2"; }

# --- uninstall -------------------------------------------------------------------------------------------------------
pool_from_env() { sed -n 's/^SBX_POOL_ROOT=//p' "$ETC/daemon.env" 2>/dev/null | tr -d '"' | tail -n 1; }

do_uninstall() {
  [ -n "$R" ] || [ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
  pool=$(pool_from_env)
  if [ "$PURGE" = 1 ] && [ "$YES" = 0 ] && [ "$DRY" = 0 ]; then
    [ -t 0 ] || die "--purge deletes /etc/home-sandbox and every sandbox in ${pool:-the pool}: pass --yes to confirm"
    printf 'Delete /etc/home-sandbox, %s and %s (every sandbox and base)? Type "purge": ' "$STATE" "${pool:-the pool}" >&2
    read -r answer || answer=""
    [ "$answer" = purge ] || die "not confirmed"
  fi
  if [ -z "$R" ]; then
    for u in $UNIT_NAMES; do
      if systemctl cat "$u" >/dev/null 2>&1; then run systemctl disable --now "$u" >/dev/null 2>&1 || true; fi
    done
    if [ -x /usr/local/sbin/home-sandbox-egress ]; then run /usr/local/sbin/home-sandbox-egress down --all || true; fi
  fi
  for u in $UNIT_NAMES; do
    if [ -e "$UNITS/$u" ]; then run rm -f "$UNITS/$u"; fi
  done
  if [ -e "$TMPFILES" ]; then run rm -f "$TMPFILES"; fi
  if [ -f "$MANIFEST" ]; then
    while IFS= read -r f; do
      case $f in
        /usr/local/bin/* | /usr/local/sbin/* | /usr/local/lib/home-sandbox/* | /usr/local/share/home-sandbox/*)
          if [ -f "$R$f" ] || [ -L "$R$f" ]; then run rm -f "$R$f"; fi ;;
      esac
    done <"$MANIFEST"
  fi
  for d in "$LIB" "$SHARE"; do
    if [ -d "$d" ]; then run rm -rf "$d"; fi
  done
  if [ -z "$R" ]; then run systemctl daemon-reload; fi
  if [ "$PURGE" = 1 ]; then
    if [ -n "$pool" ]; then
      safe_path "$pool" && [ "$pool" != / ] || die "refusing to purge pool '$pool'"
      for sv in bases oci-cache vms snapshots-cold tmp @bases @oci-cache @vms @snapshots-cold @tmp; do
        p=$R$pool/$sv
        [ -e "$p" ] || continue
        if [ -z "$R" ] && btrfs subvolume show "$p" >/dev/null 2>&1; then
          run btrfs subvolume delete -R "$p" >/dev/null 2>&1 || run rm -rf "$p"
        else
          run rm -rf "$p"
        fi
      done
      rmdir "$R$pool" 2>/dev/null || true
    fi
    run rm -rf "$ETC" "$STATE"
    log "purged: $ETC, $STATE${pool:+, $pool}"
  else
    if [ -f "$MANIFEST" ]; then run rm -f "$MANIFEST"; fi
    log "kept: $ETC (settings, API token)${pool:+ and the pool $pool}; --uninstall --purge removes them"
  fi
  log "uninstalled (the system user home-sandbox-vm is kept)"
}

if [ "$UNINSTALL" = 1 ]; then do_uninstall; exit 0; fi

# --- an existing install: what it uses now (#691 P1-1, P2-5) -------------------------------------------------------
given() { case $GIVEN in *" $1 "*) return 0 ;; esac; return 1; }
INSTALL_STATE=$STATE/install.state
# kv FILE KEY: KEY's value in a KEY=VALUE file (last one wins; quotes and a trailing comment dropped), checked to be
# plain characters; empty when absent. Never sourced.
kv() {
  [ -f "$1" ] || return 0
  v=$(sed -n "s/^[[:space:]]*$2=//p" "$1" | tail -n 1 | sed -e 's/[[:space:]]*#.*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/")
  case $v in *[!A-Za-z0-9._:/,@-]*) die "$1: $2 has unexpected characters" ;; esac
  printf '%s' "$v"
}
# has_kv FILE KEY: KEY is set (even to empty) in FILE.
has_kv() { [ -f "$1" ] && grep -Eq "^[[:space:]]*$2=" "$1"; }
canon_egress() { case $1 in wireguard-vpn | wireguard-killswitch) echo wireguard-killswitch ;; *) echo "$1" ;; esac; }
PREV_EGRESS=""
if [ -f "$ETC/egress.env" ] || [ -f "$ETC/daemon.env" ] || [ -f "$INSTALL_STATE" ]; then
  E0=$ETC/egress.env D0=$ETC/daemon.env S0=$INSTALL_STATE
  if [ -f "$E0" ]; then
    # Absent in egress.env means wireguard-killswitch (sbx_render.py's default: hosts from before Phase 3).
    PREV_EGRESS=$(canon_egress "$(kv "$E0" SBX_EGRESS_PROFILE)")
    [ -n "$PREV_EGRESS" ] || PREV_EGRESS=wireguard-killswitch
  else
    PREV_EGRESS=$(canon_egress "$(kv "$S0" egress)")
  fi
  if [ -n "$PREV_EGRESS" ] && ! given egress; then
    if [ -n "$WG_IN" ] && [ "$PREV_EGRESS" != wireguard-killswitch ]; then
      die "this host's egress profile is $PREV_EGRESS: switching to the WireGuard kill switch needs --egress wireguard-killswitch"
    fi
    EGRESS=$PREV_EGRESS
    log "existing install: egress $EGRESS kept (--egress changes it)"
  elif [ -n "$PREV_EGRESS" ] && [ "$(canon_egress "$EGRESS")" != "$PREV_EGRESS" ]; then
    log "existing install: egress profile changes $PREV_EGRESS -> $(canon_egress "$EGRESS") (--egress)"
  fi
  same_egress=0
  [ "$(canon_egress "$EGRESS")" != "$PREV_EGRESS" ] || same_egress=1
  if [ -f "$E0" ]; then
    given subnet || { v=$(kv "$E0" SBX_SUBNET); [ -z "$v" ] || SUBNET=$v; }
    # The resolver, the uplink and DNSSEC belong to a profile: kept only while the profile stays.
    if [ "$same_egress" = 1 ]; then
      # A new --wg-conf brings its own DNS= (configure_egress reads it, else 1.1.1.1), as on a first install (#706 P2-A).
      if ! given dns && [ -z "$WG_IN" ]; then DNS=$(kv "$E0" SBX_DNS); fi
      if ! given wan_if && [ "$EGRESS" = direct-nat ]; then WAN_IF=$(kv "$E0" SBX_WAN_IF); fi
    fi
    v=$(kv "$E0" SBX_WG_IF); [ -z "$v" ] || WG_IF=$v
    # Absent keys mean sbx_render.py's defaults (OCI 5000, router bridge 8317): a pre-Phase-3 file keeps them.
    if has_kv "$E0" SBX_OCI_PORTS; then OCI_PORTS=$(kv "$E0" SBX_OCI_PORTS); else OCI_PORTS=5000; fi
    if has_kv "$E0" SBX_ROUTER_BRIDGE_PORT; then ROUTER_BRIDGE_PORT=$(kv "$E0" SBX_ROUTER_BRIDGE_PORT); else ROUTER_BRIDGE_PORT=8317; fi
    if ! given http_port; then v=$(kv "$E0" SBX_HTTP_BRIDGE_PORT); [ -z "$v" ] || HTTP_BRIDGE_PORT=$v; fi
  fi
  if [ -f "$S0" ]; then
    given profile || { v=$(kv "$S0" profile); [ -z "$v" ] || PROFILE=$v; }
    given http || HTTP_UPSTREAM=$(kv "$S0" http_upstream)
    if ! given dnssec && [ "$same_egress" = 1 ] && [ "$(kv "$S0" with_dnssec)" = 1 ]; then WITH_DNSSEC=1; fi
  else
    if ! given dnssec && [ "$same_egress" = 1 ] && [ -f "$UNITS/home-sandbox-dns.service" ]; then WITH_DNSSEC=1; fi
  fi
  # No upstream on record but the bridge's unit is installed: carried from the unit itself, so a bare re-run never
  # drops a working bridge (only --without-http-bridge does, #714 n4).
  if ! given http && [ -z "$HTTP_UPSTREAM" ] && [ -f "$UNITS/home-sandbox-http-bridge.service" ]; then
    HTTP_UPSTREAM=$(sed -n 's/^ExecStart=[^ ]* --upstream=\([^ ]*\).*/\1/p' "$UNITS/home-sandbox-http-bridge.service" | head -n 1)
  fi
  # The pool and its layout: from daemon.env (what the daemon uses), else install.state.
  prev_pool=$(kv "$D0" SBX_POOL_ROOT)
  [ -n "$prev_pool" ] || prev_pool=$(kv "$S0" pool)
  prev_btrfs=0
  if [ "$(kv "$D0" SBX_REQUIRE_BTRFS_SUBVOLS)" = 1 ] || [ "$(kv "$S0" btrfs_subvols)" = 1 ]; then prev_btrfs=1; fi
  if [ -n "$prev_pool" ]; then
    given pool || POOL=$prev_pool
    given btrfs || BTRFS=$prev_btrfs
    if [ "${POOL%/}" != "${prev_pool%/}" ] || [ "$BTRFS" != "$prev_btrfs" ]; then
      [ "$REINIT" = 1 ] || die "the pool is $prev_pool ($([ "$prev_btrfs" = 1 ] && echo btrfs-subvols || echo directories)): moving it or changing its layout needs --reinit (new daemon.env and token)"
    fi
  fi
  # The API listener: daemon.env's address unless --bind is given (then daemon.env follows it).
  if ! given bind; then v=$(kv "$D0" SBX_BIND); [ -z "$v" ] || BIND=$v; fi
  if [ -f "$E0" ]; then EGRESS_EXTRA=$E0; fi
fi

case $PROFILE in balanced | thread-tier | workstation) ;; *) die "--profile $PROFILE: balanced|thread-tier|workstation" ;; esac
[ "$EGRESS" != "" ] || { if [ -n "$WG_IN" ]; then EGRESS=wireguard-killswitch; else EGRESS=direct-nat; fi; }
case $EGRESS in
  wireguard-vpn | wireguard-killswitch) EGRESS=wireguard-killswitch ;;
  direct-nat | none) ;;
  *) die "--egress $EGRESS: direct-nat|wireguard-killswitch|wireguard-vpn|none" ;;
esac
# DNSSEC carried from an earlier WireGuard install goes when the profile changes away from it.
if [ "$WITH_DNSSEC" = 1 ] && [ "$EGRESS" != wireguard-killswitch ] && ! given dnssec; then WITH_DNSSEC=0; fi
[ -z "$WG_IN" ] || [ "$EGRESS" = wireguard-killswitch ] || die "--wg-conf needs --egress wireguard-killswitch"
[ "$WITH_DNSSEC" = 0 ] || [ "$EGRESS" = wireguard-killswitch ] ||
  die "--with-dnssec runs its resolver inside the WireGuard netns: only with --egress wireguard-killswitch"
[ -z "$WAN_IF" ] || [ "$EGRESS" = direct-nat ] || die "--wan-if is for --egress direct-nat"
case $WAN_IF in *[!A-Za-z0-9._-]*) die "--wan-if $WAN_IF: not an interface name" ;; esac
[ "$WITH_DOCKER" = 0 ] || BASES="$BASES,docker"
BASE_LIST=""
for b in $(printf '%s' "$BASES" | tr ',' ' '); do
  case $b in base | dev | docker) ;; *) die "--bases: $b is not one of base, dev, docker" ;; esac
  case " $BASE_LIST " in *" $b "*) ;; *) BASE_LIST="${BASE_LIST:+$BASE_LIST }$b" ;; esac
done
[ -n "$BASE_LIST" ] || die "--bases is empty"
if [ -z "$POOL" ]; then
  if [ "$BTRFS" = 1 ]; then POOL=/srv/sandbox; else POOL=/var/lib/home-sandbox/pool; fi
fi
safe_path "$POOL" && [ "$POOL" != / ] || die "--pool $POOL: an absolute path of plain characters, not /"
POOL=${POOL%/}
case $RELEASE_TAG in latest | v[0-9]*) ;; *) die "--release-tag $RELEASE_TAG: latest or vX.Y.Z" ;; esac
case $RELEASE_TAG in *[!A-Za-z0-9.+_-]*) die "--release-tag $RELEASE_TAG: bad characters" ;; esac
if [ -z "$RELEASE_BASE_URL" ] && [ -z "$OFFLINE_DIR" ] && [ -z "$FROM_TARBALL" ]; then
  [ -n "$RELEASE_REPO" ] || die "no release source: pass --release-base-url URL, --offline-dir DIR or --from-tarball FILE (or set HSBX_RELEASE_REPO=OWNER/REPO); this install.sh names no release repository"
  printf '%s\n' "$RELEASE_REPO" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$' ||
    die "release repository '$RELEASE_REPO': OWNER/REPO"
fi
case $RELEASE_BASE_URL in '' | https://*) ;; *) die "--release-base-url must be https://" ;; esac
case $HTTP_BRIDGE_PORT in '' | *[!0-9]*) die "--http-bridge-port $HTTP_BRIDGE_PORT: a number" ;; esac
[ -z "$OFFLINE_DIR" ] || [ -z "$FROM_TARBALL" ] || die "--offline-dir and --from-tarball exclude each other"
[ -z "$R" ] || [ -n "$OFFLINE_DIR" ] || [ -n "$FROM_TARBALL" ] || die "--root needs --offline-dir or --from-tarball"
# apt_update: refresh the package lists once per run before installing anything (a fresh cloud image has none).
apt_update() {
  [ "$APT_UPDATED" = 0 ] || return 0
  APT_UPDATED=1
  run env DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null || warn "apt-get update failed; trying the install anyway"
}
command -v python3 >/dev/null 2>&1 || {
  if [ -z "$R" ] && [ "$DRY" = 0 ] && command -v apt-get >/dev/null 2>&1; then
    log "installing python3"; apt_update; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 >/dev/null
  else
    die "python3 is required"
  fi
}

# subnet facts: "GATEWAY PREFIX NETMASK FIRST LAST" (python3: stdlib ipaddress), or an error.
SUBNET_INFO=$(python3 -I - "$SUBNET" <<'PY'
import ipaddress, sys
try:
    n = ipaddress.ip_network(sys.argv[1], strict=True)
except ValueError as e:
    sys.exit(f"--subnet {sys.argv[1]}: {e}")
if n.version != 4 or not 16 <= n.prefixlen <= 24:
    sys.exit(f"--subnet {n}: an IPv4 network of /16 to /24")
for b in ("0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16", "224.0.0.0/3",
          "10.201.0.0/30"):
    if n.overlaps(ipaddress.ip_network(b)):
        sys.exit(f"--subnet {n} overlaps {b} (LAN, tailnet, loopback, link-local, multicast or the egress transit)")
last = n.broadcast_address - (257 if n.prefixlen <= 23 else 1)
print(n.network_address + 1, n.prefixlen, n.netmask, n.network_address + 10, last)
PY
) || die "bad --subnet"
# shellcheck disable=SC2086  # five words by construction
set -- $SUBNET_INFO
GATEWAY=$1 PREFIX=$2 NETMASK=$3 IP_FIRST=$4 IP_LAST=$5

if [ -n "$HTTP_UPSTREAM" ]; then
  python3 -I - "$HTTP_UPSTREAM" "$HTTP_BRIDGE_PORT" <<'PY' || die "bad --with-http-bridge / --http-bridge-port"
import ipaddress, sys
host, _, port = sys.argv[1].rpartition(":")
a = ipaddress.IPv4Address(host)
if not port.isdigit() or not 0 < int(port) < 65536 or a.is_unspecified or a.is_multicast:
    sys.exit(f"--with-http-bridge {sys.argv[1]}: a numeric IPv4 address and port")
if not 1024 <= int(sys.argv[2]) <= 65535:
    sys.exit("--http-bridge-port: 1024..65535")
PY
fi

# --- preflight -------------------------------------------------------------------------------------------------------
pf_fail=0
pf() { log "preflight: FAIL $*"; pf_fail=1; }
pf_ok() { log "preflight: ok   $*"; }
# The deepest existing ancestor of a path.
existing_ancestor() {
  p=$1
  while [ ! -e "$p" ]; do p=$(dirname "$p"); done
  printf '%s\n' "$p"
}
# The daemon does not start without Landlock (SBX_VMM_LANDLOCK=enforce, the default). Kernels since 5.13 have it, but a
# custom lsm= boot parameter can leave it out. $1: the kernel's list of active LSMs; $2: SBX_VMM_LANDLOCK of a kept daemon.env.
check_landlock() {
  if ! lsms=$(cat "$1" 2>/dev/null) || [ -z "$lsms" ]; then
    warn "cannot read $1: not checked whether this kernel runs Landlock (home-sandboxd --check-config will)"
    return 0
  fi
  case ,$lsms, in *,landlock,*) pf_ok "Landlock"; return 0 ;; esac
  case $2 in
    best-effort | off) warn "Landlock is not active (LSMs: $lsms): sandboxes run without it, as SBX_VMM_LANDLOCK=$2 allows" ;;
    *) pf "Landlock is not active (LSMs: $lsms): add landlock to the lsm= boot parameter (or CONFIG_LSM) and reboot" ;;
  esac
}
preflight() {
  if [ -n "$R" ]; then log "preflight: skipped (--root $R)"; return 0; fi
  [ "$(uname -s)" = Linux ] && pf_ok "Linux" || pf "not Linux ($(uname -s))"
  [ "$(uname -m)" = x86_64 ] && pf_ok "x86_64" || pf "not x86_64 ($(uname -m)): Firecracker releases here are x86_64"
  kv=$(uname -r)
  kmaj=${kv%%.*} krest=${kv#*.}
  kmin=${krest%%.*}
  case $kmaj$kmin in *[!0-9]*) kmaj=0 kmin=0 ;; esac
  if [ "$kmaj" -gt 6 ] || { [ "$kmaj" -eq 6 ] && [ "$kmin" -ge 1 ]; }; then pf_ok "kernel $kv"; else pf "kernel $kv is older than 6.1"; fi
  ll=""
  [ "$REINIT" = 1 ] || ll=$(kv "$ETC/daemon.env" SBX_VMM_LANDLOCK)
  check_landlock /sys/kernel/security/lsm "$ll"
  if [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    pf_ok "/dev/kvm"
  else
    pf "/dev/kvm is missing or not read-write: enable virtualization (VT-x/AMD-V) in the firmware, load kvm_intel or kvm_amd, and on a VM turn on nested virtualization"
  fi
  if [ "$DRY" = 0 ]; then
    [ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] && pf_ok "systemd is PID 1" || pf "PID 1 is not systemd"
    [ "$(id -u)" = 0 ] || pf "not root (run with sudo)"
  fi
  mem=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 0)
  if [ "$mem" -lt 4096 ]; then pf "only ${mem} MiB of RAM (at least 4 GiB, 8 GiB recommended)"
  elif [ "$mem" -lt 7500 ]; then warn "${mem} MiB of RAM: below the 8 GiB this is sized for"; pf_ok "RAM ${mem} MiB"
  else pf_ok "RAM ${mem} MiB"; fi
  anc=$(existing_ancestor "$POOL")
  free_k=$(df -Pk "$anc" 2>/dev/null | awk 'NR == 2 {print $4}')
  want_g=20
  [ "$SMALL_POOL" = 0 ] || want_g=6
  if [ "$((${free_k:-0} / 1048576))" -ge "$want_g" ]; then pf_ok "$(( ${free_k:-0} / 1048576 )) GiB free at $anc"
  else pf "$(( ${free_k:-0} / 1048576 )) GiB free at $anc (pool $POOL): needs $want_g GiB (--allow-small-pool: 6)"; fi
  # The sandbox subnet must not overlap any route this host has (except our own bridge's, on a re-run).
  routes=$(ip -4 route show table all 2>/dev/null || true)
  if clash=$(HSBX_ROUTES=$routes python3 -I - "$SUBNET" "$BRIDGE" <<'PY'
import ipaddress, os, sys
net, br = ipaddress.ip_network(sys.argv[1]), sys.argv[2]
for line in os.environ.get("HSBX_ROUTES", "").splitlines():
    w = line.split()
    if not w or f"dev {br}" in line:
        continue
    if w[0] in ("broadcast", "local", "unicast", "unreachable", "prohibit", "blackhole", "throw", "anycast", "multicast"):
        w = w[1:]
    if not w or w[0] == "default":
        continue
    try:
        dst = ipaddress.ip_network(w[0], strict=False)
    except ValueError:
        continue
    if dst.version == 4 and dst.overlaps(net) and dst.prefixlen > 0:
        print(line.strip())
        sys.exit(1)
PY
  ); then
    pf_ok "subnet $SUBNET overlaps no route"
  else
    pf "subnet $SUBNET overlaps the host route '$clash': pick a free one with --subnet CIDR (e.g. --subnet 10.231.0.0/16)"
  fi
  if [ "$BIND" = tailscale ]; then
    command -v tailscale >/dev/null 2>&1 && tailscale ip -4 >/dev/null 2>&1 && pf_ok "tailscale" ||
      pf "--bind tailscale: tailscale is not installed or not connected"
  fi
  [ "$pf_fail" = 0 ] || die "preflight failed (see above)"
}

ensure_packages() {
  [ -z "$R" ] || return 0
  pkgs=""
  for pair in nft:nftables ip:iproute2 mkfs.ext4:e2fsprogs e2fsck:e2fsprogs mkfs.erofs:erofs-utils zstd:zstd \
    curl:curl sha256sum:coreutils newuidmap:uidmap; do
    command -v "${pair%%:*}" >/dev/null 2>&1 || pkgs="$pkgs ${pair#*:}"
  done
  [ "$EGRESS" != wireguard-killswitch ] || command -v wg >/dev/null 2>&1 || pkgs="$pkgs wireguard-tools"
  if [ "$WITH_DNSSEC" = 1 ]; then
    [ -x /usr/sbin/unbound ] || pkgs="$pkgs unbound"
    [ -s /usr/share/dns/root.key ] || pkgs="$pkgs dns-root-data"
  fi
  [ -n "$pkgs" ] || { log "packages: all present"; return 0; }
  command -v apt-get >/dev/null 2>&1 || die "missing:$pkgs (install them, then re-run)"
  log "installing:$pkgs"
  apt_update
  # shellcheck disable=SC2086  # a word list
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pkgs
}

# --- the release -----------------------------------------------------------------------------------------------------
# sum_of NAME: the SHA-256 SHA256SUMS lists for NAME (exactly one line), or empty.
sum_of() { awk -v n="$1" '{f=$2; sub(/^\*/, "", f)} f == n {print $1}' "$SUMS" | head -n 1; }
# names matching a shell pattern in SHA256SUMS.
# shellcheck disable=SC2254  # $1 is a pattern on purpose
names_like() { awk '{f=$2; sub(/^\*/, "", f); print f}' "$SUMS" | while IFS= read -r f; do case $f in $1) printf '%s\n' "$f" ;; esac; done; }
fetch() { # fetch NAME -> $STAGE/dl/NAME
  url=$BASE_URL/$1
  log "fetching $url"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$STAGE/dl/$1" "$url" ||
    die "download failed: $url"
}
# get NAME: the file into $STAGE/dl (copied from the offline source or fetched), then checked against SHA256SUMS.
get() {
  want=$(sum_of "$1")
  case $want in *[!0-9a-f]* | '') die "SHA256SUMS has no valid checksum for $1 (refusing an unlisted file)" ;; esac
  [ "${#want}" = 64 ] || die "SHA256SUMS: bad checksum for $1"
  if [ -n "$SRC" ]; then
    [ -f "$SRC/$1" ] || die "$SRC/$1 is missing"
    cp "$SRC/$1" "$STAGE/dl/$1"
  else
    fetch "$1"
  fi
  got=$(sha256sum "$STAGE/dl/$1" | cut -d' ' -f1)
  [ "$got" = "$want" ] || die "checksum mismatch for $1 (SHA256SUMS $want, file $got): refusing to install"
  log "verified $1"
}

stage_release() {
  STAGE=$(mktemp -d "${TMPDIR:-/tmp}/home-sandbox-install.XXXXXX")
  chmod 0700 "$STAGE"
  mkdir -p "$STAGE/dl" "$STAGE/rel"
  MANIFEST_NEW=$STAGE/manifest
  : >"$MANIFEST_NEW"
  SRC=""
  if [ -n "$FROM_TARBALL" ]; then
    [ -f "$FROM_TARBALL" ] || die "--from-tarball $FROM_TARBALL: no such file"
    mkdir -p "$STAGE/bundle"
    if tar -tf "$FROM_TARBALL" | grep -Eq '^/|(^|/)\.\.(/|$)'; then die "$FROM_TARBALL has absolute or .. paths"; fi
    tar -xf "$FROM_TARBALL" -C "$STAGE/bundle" --no-same-owner --no-same-permissions
    SRC=$(dirname "$(find "$STAGE/bundle" -name SHA256SUMS -type f | head -n 1)")
    [ -f "$SRC/SHA256SUMS" ] || die "$FROM_TARBALL holds no SHA256SUMS"
  elif [ -n "$OFFLINE_DIR" ]; then
    [ -f "$OFFLINE_DIR/SHA256SUMS" ] || die "--offline-dir $OFFLINE_DIR: no SHA256SUMS"
    SRC=$OFFLINE_DIR
  else
    if [ -n "$RELEASE_BASE_URL" ]; then BASE_URL=${RELEASE_BASE_URL%/}
    elif [ "$RELEASE_TAG" = latest ]; then BASE_URL=https://github.com/$RELEASE_REPO/releases/latest/download
    else BASE_URL=https://github.com/$RELEASE_REPO/releases/download/$RELEASE_TAG; fi
    case $BASE_URL in https://*) ;; *) die "--release-base-url must be https://" ;; esac
  fi
  SUMS=$STAGE/dl/SHA256SUMS
  if [ -n "$SRC" ]; then cp "$SRC/SHA256SUMS" "$SUMS"; else fetch SHA256SUMS; fi
  # Every name is a plain file name.
  if awk '{f=$2; sub(/^\*/, "", f); print f}' "$SUMS" | grep -q '[^A-Za-z0-9._+-]'; then die "SHA256SUMS lists a name with a path"; fi
  TARBALL=$(names_like 'home-sandbox-v*-linux-x86_64.tar.gz')
  FC=$(names_like 'firecracker-v*-x86_64')
  VMLINUX=$(names_like 'vmlinux-*')
  for v in "TARBALL:$TARBALL" "FC:$FC" "VMLINUX:$VMLINUX"; do
    n=$(printf '%s\n' "${v#*:}" | grep -c . || true)
    [ "$n" = 1 ] || die "SHA256SUMS must list exactly one ${v%%:*} file (found $n)"
  done
  VERSION=${TARBALL#home-sandbox-}
  VERSION=${VERSION%-linux-x86_64.tar.gz}
  log "release $VERSION"
  if [ "$DRY" = 1 ] && [ -z "$SRC" ]; then
    log "dry-run: would fetch and verify $TARBALL $FC $VMLINUX$(for b in $BASE_LIST; do printf ' %s.erofs' "$b"; done)"
    return 0
  fi
  get "$TARBALL"
  get "$FC"
  get "$VMLINUX"
  for b in $BASE_LIST; do get "$b.erofs"; done
  if tar -tzf "$STAGE/dl/$TARBALL" | grep -Eq '^/|(^|/)\.\.(/|$)'; then die "$TARBALL has absolute or .. paths"; fi
  tar -xzf "$STAGE/dl/$TARBALL" -C "$STAGE/rel" --no-same-owner
  REL=$STAGE/rel/home-sandbox-$VERSION
  for f in bin/home-sandboxd bin/hsbx libexec/sandbox-egress.sh libexec/sbx_render.py; do
    [ -f "$REL/$f" ] || die "$TARBALL lacks $f"
  done
}

# --- install steps ---------------------------------------------------------------------------------------------------
install_binaries() {
  [ -n "${REL:-}" ] || { log "dry-run: would install the release's binaries"; return 0; }
  for f in "$REL"/bin/*; do
    [ -f "$f" ] || continue
    putf 0755 "$f" "$BIN/$(basename "$f")"
  done
  putf 0755 "$STAGE/dl/$FC" "$BIN/firecracker"
  putf 0755 "$REL/libexec/sandbox-egress.sh" "$SBIN/home-sandbox-egress"
  putf 0755 "$REL/libexec/sbx_render.py" "$LIB/sbx_render.py"
  if [ "$WITH_DNSSEC" = 1 ]; then
    [ -f "$REL/libexec/dns-resolver.sh" ] || die "$TARBALL lacks libexec/dns-resolver.sh"
    putf 0755 "$REL/libexec/dns-resolver.sh" "$SBIN/home-sandbox-dns"
  fi
  for f in install.sh uninstall.sh; do
    if [ -f "$REL/installer/$f" ]; then putf 0755 "$REL/installer/$f" "$LIB/$f"; fi
  done
  if [ -f "$REL/api/openapi.yaml" ]; then putf 0644 "$REL/api/openapi.yaml" "$SHARE/openapi.yaml"; fi
  log "binaries installed: $(for f in "$REL"/bin/*; do printf '%s ' "${f##*/}"; done)firecracker home-sandbox-egress"
}

is_btrfs() { [ "$(stat -f -c %T "$1" 2>/dev/null)" = btrfs ]; }
is_subvol() { btrfs subvolume show "$1" >/dev/null 2>&1; }

pool_layout() {
  if [ "$BTRFS" = 1 ]; then PFX=@; else PFX=""; fi
  P=$R$POOL
  BD=$P/${PFX}bases VD=$P/${PFX}vms SD=$P/${PFX}snapshots-cold TD=$P/${PFX}tmp OD=$P/${PFX}oci-cache
  run install -d -m 0755 "$P"
  for d in "$BD" "$OD" "$VD" "$SD" "$TD"; do
    if [ "$BTRFS" = 1 ] && [ -z "$R" ]; then
      if [ -e "$d" ]; then
        is_subvol "$d" || die "$d exists and is not a Btrfs subvolume (--btrfs-subvols)"
      elif is_btrfs "$P" || [ "$DRY" = 1 ]; then
        run btrfs subvolume create "$d" >/dev/null
      else
        die "--btrfs-subvols: $P is not on Btrfs"
      fi
    else
      run install -d "$d"
    fi
  done
  run install -d -m 0755 "$BD/.store" "$BD/kernel" "$BD/.upper-templates" "$VD/jailer"
  run install -d -m 0700 "$VD/.trash"
  run chmod 0755 "$BD" "$OD"
  run chmod 0711 "$VD"
  run chmod 0700 "$SD" "$TD"
  run install -d -m 0755 "$STATE"
  put 0644 "$TMPFILES" <<'EOF'
d /run/home-sandboxd 0755 root root -
d /run/home-sandboxd/vms 0711 root root -
EOF
  if live; then
    systemd-tmpfiles --create "$TMPFILES" 2>/dev/null || install -d -m 0711 /run/home-sandboxd/vms
    getent group kvm >/dev/null 2>&1 || groupadd --system kvm
    if ! id home-sandbox-vm >/dev/null 2>&1; then
      useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --groups kvm home-sandbox-vm
      log "created system user home-sandbox-vm (group kvm)"
    elif ! id -nG home-sandbox-vm | tr ' ' '\n' | grep -qx kvm; then
      usermod -aG kvm home-sandbox-vm
    fi
  fi
  log "pool $POOL ($([ "$BTRFS" = 1 ] && echo "Btrfs subvolumes" || echo "directories")): ${BD#"$R"} ${VD#"$R"} ${SD#"$R"} ${TD#"$R"}"
}

# The kernel and the bases into the refcounted store: .store/<sha256>.erofs (0444), <name>.erofs -> .store/<sha>.
link_atomic() { # link_atomic TARGET LINK
  if [ "$DRY" = 1 ]; then log "dry-run: would link $2 -> $1"; return 0; fi
  rm -f "$2.hsbx-new"
  ln -s "$1" "$2.hsbx-new"
  mv -f "$2.hsbx-new" "$2"
}
install_images() {
  [ -n "${REL:-}" ] || { log "dry-run: would install the kernel and bases"; return 0; }
  kname=${VMLINUX}
  if [ ! -f "$BD/kernel/$kname" ] || ! cmp -s "$STAGE/dl/$VMLINUX" "$BD/kernel/$kname"; then
    putf 0444 "$STAGE/dl/$VMLINUX" "$BD/kernel/$kname"
  fi
  link_atomic "$kname" "$BD/kernel/vmlinux"
  for b in $BASE_LIST; do
    sha=$(sum_of "$b.erofs")
    # A blob already in the store is trusted only after re-hashing it (its name is not proof of its content).
    if [ -f "$BD/.store/$sha.erofs" ] && [ "$DRY" = 0 ] && [ "$(sha256sum "$BD/.store/$sha.erofs" | cut -d' ' -f1)" != "$sha" ]; then
      warn "$BD/.store/$sha.erofs does not match its name: replacing it with the verified $b.erofs"
      rm -f "$BD/.store/$sha.erofs"
    fi
    if [ ! -f "$BD/.store/$sha.erofs" ]; then
      [ "$DRY" = 1 ] || { cp "$STAGE/dl/$b.erofs" "$BD/.store/.$sha.erofs.new" && chmod 0444 "$BD/.store/.$sha.erofs.new" &&
        mv -f "$BD/.store/.$sha.erofs.new" "$BD/.store/$sha.erofs"; }
    fi
    link_atomic ".store/$sha.erofs" "$BD/$b.erofs"
    log "base $b -> .store/$(printf '%s' "$sha" | cut -c1-12)…"
  done
}

# daemon.env + api-token: hsbx init (autosize) on a first install or --reinit; kept as they are otherwise.
configure_daemon() {
  if [ -z "${REL:-}" ]; then log "dry-run: would run hsbx init"; return 0; fi
  hsbx=$BIN/hsbx daemon=$BIN/home-sandboxd
  [ "$DRY" = 0 ] || { hsbx=$REL/bin/hsbx; daemon=$REL/bin/home-sandboxd; }
  case $BIND in
    loopback) BIND_ADDR=127.0.0.1:7420 ;;
    tailscale)
      if [ -n "$R" ]; then BIND_ADDR=100.64.0.1:7420; else
        ts=$(tailscale ip -4 2>/dev/null | head -n 1)
        [ -n "$ts" ] || die "--bind tailscale: no Tailscale IPv4 address"
        BIND_ADDR=$ts:7420
      fi ;;
    *) BIND_ADDR=$BIND ;;
  esac
  case $BIND_ADDR in *[!0-9.:]* | *:*:*) die "--bind $BIND: loopback, tailscale or IPv4:PORT" ;; esac
  case $BIND_ADDR in 0.0.0.0:*) die "--bind 0.0.0.0 would expose the API to every network: bind one address" ;; esac
  case $BIND_ADDR in "$GATEWAY":*) die "--bind on the sandbox bridge address would expose the API to the sandboxes" ;; esac
  if [ -f "$ETC/daemon.env" ] && [ -f "$ETC/api-token" ] && [ "$REINIT" = 0 ]; then
    log "daemon.env and api-token exist: kept (--reinit regenerates them)"
  else
    yes=""
    if [ -e "$ETC/daemon.env" ] || [ -e "$ETC/api-token" ]; then yes=--yes; fi
    if [ "$DRY" = 1 ]; then
      HSBX_DAEMON_BIN=$daemon "$hsbx" init --profile "$PROFILE" --pool "$POOL" --egress "$EGRESS" --bind "$BIND_ADDR" \
        --output-dir "$ETC" --dry-run >&2 || die "hsbx init --dry-run failed"
      return 0
    fi
    install -d -m 0700 "$ETC"
    # shellcheck disable=SC2086  # $yes is one optional word
    HSBX_DAEMON_BIN=$daemon "$hsbx" init --profile "$PROFILE" --pool "$POOL" --egress "$EGRESS" --bind "$BIND_ADDR" \
      --output-dir "$ETC" $yes >/dev/null || die "hsbx init failed"
    record "$ETC/daemon.env"
    record "$ETC/api-token"
    log "wrote $ETC/daemon.env and $ETC/api-token (0600; the token is never printed)"
  fi
  # Settings that follow this run's options (never the token): the guests' resolver, the subnet, the subvolume guard.
  # --bind given on a re-run: daemon.env follows it (activate waits on exactly this address).
  if given bind; then set_env "$ETC/daemon.env" SBX_BIND "$BIND_ADDR"; fi
  set_env "$ETC/daemon.env" SBX_DNS "$DNS"
  set_env "$ETC/daemon.env" SBX_GATEWAY "$GATEWAY"
  set_env "$ETC/daemon.env" SBX_NETMASK "$NETMASK"
  set_env "$ETC/daemon.env" SBX_IP_FIRST "$IP_FIRST"
  set_env "$ETC/daemon.env" SBX_IP_LAST "$IP_LAST"
  if [ "$BTRFS" = 1 ]; then set_env "$ETC/daemon.env" SBX_REQUIRE_BTRFS_SUBVOLS 1; fi
  if [ -z "$R" ] && [ "$DRY" = 0 ]; then
    "$daemon" --config "$ETC/daemon.env" --check-config >/dev/null || die "home-sandboxd --check-config refused $ETC/daemon.env"
    log "home-sandboxd --check-config: ok"
  fi
}

# set_env FILE KEY VALUE: KEY=VALUE replaced in place (appended when missing), the file's 0600 kept.
set_env() {
  [ "$DRY" = 0 ] || return 0
  python3 -I - "$1" "$2" "$3" <<'PY' || die "cannot set $2 in $1"
import os, re, sys
path, key, val = sys.argv[1:4]
if not re.fullmatch(r"[A-Za-z0-9./:_-]*", val):
    sys.exit(f"bad value for {key}")
lines = open(path).read().splitlines()
out, done = [], False
for ln in lines:
    if re.match(rf"^\s*{key}=", ln):
        if not done:
            out.append(f"{key}={val}")
            done = True
        continue
    out.append(ln)
if not done:
    out.append(f"{key}={val}")
tmp = f"{path}.hsbx-new"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("\n".join(out) + "\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY
}

# egress.env (0644) from the options, validated by sbx_render.py; wg.conf (0600) when given.
configure_egress() {
  render=$LIB/sbx_render.py
  [ -n "${REL:-}" ] && [ "$DRY" = 1 ] && render=$REL/libexec/sbx_render.py
  [ -f "$render" ] || { log "dry-run: would write $ETC/egress.env"; return 0; }
  if [ -z "$DNS" ]; then
    DNS=1.1.1.1
    if [ -n "$WG_IN" ]; then
      wgdns=$(sed -n 's/^[[:space:]]*DNS[[:space:]]*=[[:space:]]*//p' "$WG_IN" | tr ',' '\n' | tr -d ' ' |
        grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)
      [ -z "$wgdns" ] || DNS=$wgdns
    fi
  fi
  http_port=""
  [ -z "$HTTP_UPSTREAM" ] || http_port=$HTTP_BRIDGE_PORT
  tmp=$STAGE/egress.env
  cat >"$tmp" <<EOF
# Home Sandbox egress settings, written by install.sh (validated by sbx_render.py; unknown keys are refused).
SBX_EGRESS_PROFILE=$EGRESS
SBX_BRIDGE=$BRIDGE
SBX_SUBNET=$SUBNET
SBX_BRIDGE_ADDR=$GATEWAY/$PREFIX
SBX_DNS=$DNS
SBX_WAN_IF=$WAN_IF
SBX_WG_IF=$WG_IF
SBX_OCI_PORTS=$OCI_PORTS
SBX_ROUTER_BRIDGE_PORT=$ROUTER_BRIDGE_PORT
SBX_HTTP_BRIDGE_PORT=$http_port
EOF
  # Every other setting of an existing egress.env (netns / veth names, table, ports, MTU...) is carried over as it is;
  # a key set twice keeps its last value, as sbx_render.py reads it (#706 m3).
  if [ -n "$EGRESS_EXTRA" ] && [ -f "$EGRESS_EXTRA" ]; then
    grep -E '^[[:space:]]*SBX_[A-Z0-9_]+=' "$EGRESS_EXTRA" | sed 's/^[[:space:]]*//' |
      grep -Ev '^SBX_(EGRESS_PROFILE|BRIDGE|SUBNET|BRIDGE_ADDR|DNS|WAN_IF|WG_IF|OCI_PORTS|ROUTER_BRIDGE_PORT|HTTP_BRIDGE_PORT)=' |
      awk -F= '{ if (!($1 in v)) k[++n] = $1; v[$1] = $0 } END { for (i = 1; i <= n; i++) print v[k[i]] }' >>"$tmp" || true
  fi
  python3 -I "$render" env --env "$tmp" >/dev/null || die "the egress settings do not validate (sbx_render.py)"
  if [ -n "$WG_IN" ]; then
    [ -f "$WG_IN" ] || die "--wg-conf $WG_IN: no such file"
    python3 -I "$render" wg-validate --conf "$WG_IN" --env "$tmp" >/dev/null || die "--wg-conf $WG_IN is not a usable wg-quick config"
    put 0600 "$ETC/wg.conf" <"$WG_IN"
    log "installed $ETC/wg.conf (0600)"
  fi
  if [ -f "$ETC/egress.env" ] && ! cmp -s "$tmp" "$ETC/egress.env" && [ "$DRY" = 0 ]; then
    cp -p "$ETC/egress.env" "$ETC/egress.env.bak"
    log "egress.env changed (previous kept as egress.env.bak)"
  fi
  put 0644 "$ETC/egress.env" <"$tmp"
  log "egress: $EGRESS, subnet $SUBNET, dns $DNS"
}

# The units, rendered for this pool.
install_units() {
  src=""
  if [ -n "${REL:-}" ]; then src=$REL/installer/systemd; fi
  [ -n "$src" ] && [ -d "$src" ] || { log "dry-run: would install the systemd units"; return 0; }
  rw="${VD#"$R"} ${TD#"$R"} ${SD#"$R"} ${BD#"$R"}"
  req=""
  if [ -z "$R" ] && command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$POOL"; then req="RequiresMountsFor=$POOL\\n"; fi
  sed -e "s|@READ_WRITE_PATHS@|$rw|" -e "s|@REQUIRES_MOUNTS@|$req|" "$src/home-sandboxd.service.in" |
    put 0644 "$UNITS/home-sandboxd.service"
  for u in home-sandbox-egress.service home-sandbox-egress-guard.service home-sandbox-egress-guard.timer; do
    putf 0644 "$src/$u" "$UNITS/$u"
  done
  if [ "$WITH_DNSSEC" = 1 ]; then putf 0644 "$src/home-sandbox-dns.service" "$UNITS/home-sandbox-dns.service"
  elif [ -e "$UNITS/home-sandbox-dns.service" ]; then
    # DNSSEC dropped (--without-dnssec, or a profile other than wireguard-killswitch): its unit runs inside the
    # WireGuard netns and is wanted by the egress unit, so a stale one restart-loops (226/NAMESPACE) from the next
    # boot (#706 m2). Disabled, stopped and removed.
    if live; then systemctl disable --now home-sandbox-dns.service >/dev/null 2>&1 || true; fi
    run rm -f "$UNITS/home-sandbox-dns.service"
    log "DNSSEC resolver removed (home-sandbox-dns.service)"
  fi
  if [ -n "$HTTP_UPSTREAM" ]; then
    for u in socket service; do
      sed -e "s|@BRIDGE_IP@|$GATEWAY|g" -e "s|@PORT@|$HTTP_BRIDGE_PORT|g" -e "s|@BRIDGE@|$BRIDGE|g" \
        -e "s|@SUBNET@|$SUBNET|g" -e "s|@UPSTREAM@|$HTTP_UPSTREAM|g" -e "s|@UPSTREAM_IP@|${HTTP_UPSTREAM%:*}|g" \
        "$src/home-sandbox-http-bridge.$u.in" | put 0644 "$UNITS/home-sandbox-http-bridge.$u"
    done
  elif [ -e "$UNITS/home-sandbox-http-bridge.socket" ] || [ -e "$UNITS/home-sandbox-http-bridge.service" ] ||
    [ -e "$ETC/http-bridge.env" ]; then
    # --without-http-bridge (#714 n4): the socket is wanted by the egress unit, so a stale one would come back with
    # it. Disabled, stopped and removed; egress.env closes its port (SBX_HTTP_BRIDGE_PORT empty).
    if live; then
      systemctl disable --now home-sandbox-http-bridge.socket >/dev/null 2>&1 || true
      systemctl stop home-sandbox-http-bridge.service >/dev/null 2>&1 || true
    fi
    run rm -f "$UNITS/home-sandbox-http-bridge.socket" "$UNITS/home-sandbox-http-bridge.service" \
      "$UNITS/home-sandbox-egress.service.wants/home-sandbox-http-bridge.socket" "$ETC/http-bridge.env"
    log "HTTP bridge removed (home-sandbox-http-bridge.socket, .service)"
  fi
  if grep -q '@[A-Z_]*@' "$UNITS"/home-sandbox*.service "$UNITS"/home-sandbox*.socket 2>/dev/null; then die "unrendered placeholder in a unit"; fi
}

activate() {
  live || { log "systemd: skipped (${R:+--root}${R:+ }$([ "$DRY" = 1 ] && echo --dry-run))"; return 0; }
  systemctl daemon-reload
  # The guard timer starts after the smoke test (start_guard): its table reload would reset the drop counters the
  # smoke reads (#691 M3). On a re-run it is paused meanwhile; cleanup() restarts it whatever fails.
  GUARD_PENDING=1
  if systemctl is-active -q home-sandbox-egress-guard.timer; then systemctl stop home-sandbox-egress-guard.timer; fi
  enable="home-sandbox-egress.service home-sandboxd.service"
  [ "$WITH_DNSSEC" = 0 ] || enable="$enable home-sandbox-dns.service"
  [ -z "$HTTP_UPSTREAM" ] || enable="$enable home-sandbox-http-bridge.socket"
  if systemctl is-active -q home-sandbox-egress.service; then
    # A restart of the egress unit would restart the daemon (Requires=) and destroy running sandboxes: reload it.
    systemctl reload home-sandbox-egress.service
  fi
  # shellcheck disable=SC2086  # a unit list
  systemctl enable --now $enable
  if [ "${DAEMON_CHANGED:-0}" = 1 ] && systemctl is-active -q home-sandboxd.service; then
    log "NOTE: home-sandboxd was updated; restart it when no sandbox is running: systemctl restart home-sandboxd"
  fi
  i=0
  while ! "$BIN/hsbx" --url "http://$BIND_ADDR" --token-file "$ETC/api-token" status >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || die "home-sandboxd did not answer on $BIND_ADDR within 60 s (journalctl -u home-sandboxd)"
    sleep 1
  done
  log "home-sandboxd answers on http://$BIND_ADDR"
}

# install.state: this install's effective options, the defaults of the next re-run (#691 P1-1). Plain KEY=VALUE.
write_state() {
  [ "$DRY" = 0 ] || return 0
  put 0644 "$INSTALL_STATE" <<EOF
# Written by install.sh: the options this host was installed with (a re-run keeps every one not given).
egress=$EGRESS
subnet=$SUBNET
dns=$DNS
wan_if=$WAN_IF
wg_if=$WG_IF
oci_ports=$OCI_PORTS
router_bridge_port=$ROUTER_BRIDGE_PORT
http_bridge_port=$HTTP_BRIDGE_PORT
http_upstream=$HTTP_UPSTREAM
with_dnssec=$WITH_DNSSEC
pool=$POOL
btrfs_subvols=$BTRFS
bind=${BIND_ADDR:-$BIND}
profile=$PROFILE
EOF
}

# The forward-drop counters of the isolation table (packets, summed): proof that a probe was dropped.
drop_counter() {
  nft list chain inet home_sandbox forward 2>/dev/null |
    awk '/sandbox-blocked4-drop|sandbox-fallthrough|sandbox-egress-none/ { for (i = 1; i < NF; i++) if ($i == "packets") s += $(i + 1) } END { print s + 0 }'
}

smoke() {
  if ! live || [ "$NO_SMOKE" = 1 ]; then log "smoke: skipped"; return 0; fi
  before=$(drop_counter)
  smoke_base=base
  case " $BASE_LIST " in *" base "*) ;; *) smoke_base=${BASE_LIST%% *} ;; esac
  if ! "$BIN/hsbx" --url "http://$BIND_ADDR" --token-file "$ETC/api-token" doctor --smoke --base "$smoke_base" >&2; then
    die "hsbx doctor --smoke failed (see above)"
  fi
  after=$(drop_counter)
  # In profile none bridge forwarding is off, so the probes die before the forward hook: no counter to move.
  [ "$EGRESS" = none ] || [ "$after" -gt "$before" ] || die "the isolation table's drop counters did not move ($before -> $after): the probe was not dropped by table inet home_sandbox"
  log "smoke: ok (isolation drops $before -> $after)"
}

start_guard() {
  live || return 0
  systemctl enable --now home-sandbox-egress-guard.timer
  GUARD_PENDING=0
}

summary() {
  # What `home-sandbox-egress check` still warns about or fails (e.g. Docker's iptables FORWARD DROP) (#691 M2).
  notes=""
  if live && [ -x "$SBIN/home-sandbox-egress" ]; then
    notes=$("$SBIN/home-sandbox-egress" check 2>&1 | grep -E '^(WARN|FAIL) ' || true)
  fi
  cat >&2 <<EOF

Home Sandbox ${VERSION:-} installed$([ "$DRY" = 1 ] && echo " (dry run: nothing changed)")
  url          http://${BIND_ADDR:-127.0.0.1:7420}
  profile      $PROFILE
  egress       $EGRESS
  subnet       $SUBNET
  pool         $POOL ($([ "$BTRFS" = 1 ] && echo btrfs-subvols || echo directories))
  bases        $BASE_LIST
  token file   /etc/home-sandbox/api-token (0600)

Next:
  sudo hsbx --token-file /etc/home-sandbox/api-token run --base ${BASE_LIST%% *} -- uname -a
  sudo hsbx --token-file /etc/home-sandbox/api-token create --persistent --name work
EOF
  if [ -n "$notes" ]; then
    printf '\nhome-sandbox-egress check: sandbox egress needs attention\n' >&2
    printf '%s\n' "$notes" | sed 's/^/  /' >&2
  fi
}

main() {
  preflight
  [ -n "$R" ] || [ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
  ensure_packages
  stage_release
  old_daemon=$(sha256sum "$BIN/home-sandboxd" 2>/dev/null | cut -d' ' -f1 || true)
  install_binaries
  new_daemon=$(sha256sum "$BIN/home-sandboxd" 2>/dev/null | cut -d' ' -f1 || true)
  DAEMON_CHANGED=0
  [ -z "$old_daemon" ] || [ "$old_daemon" = "$new_daemon" ] || DAEMON_CHANGED=1
  pool_layout
  install_images
  configure_egress
  configure_daemon
  install_units
  write_state
  if [ "$DRY" = 0 ] && [ -n "$MANIFEST_NEW" ]; then
    mkdir -p "$STATE"
    { cat "$MANIFEST" 2>/dev/null || true; cat "$MANIFEST_NEW"; } | sort -u >"$STAGE/manifest.all"
    cp "$STAGE/manifest.all" "$MANIFEST"
    chmod 0644 "$MANIFEST"
  fi
  activate
  smoke
  start_guard
  summary
}

main
