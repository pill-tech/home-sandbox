#!/bin/bash
# launch-kexec-live.sh: zero-touch path from a running Linux host into the pinned Ubuntu 24.04.5 live RAM system,
# from which installer/baremetal/wipe-and-install.sh reinstalls the machine as a Home Sandbox host.
#
# Runs ON the current host as root, self-contained (also through `ssh root@host 'bash -s' -- ARGS` with
# --versions-env). It changes nothing on the disks: the kernel, initrd and overlay live in a tmpfs, and the
# kexec'd live system runs entirely in RAM. If anything goes wrong before wipe-and-install.sh, a power cycle boots
# the untouched installed system again.
#
# What the live system gets (an extra cpio appended to the official hwe-initrd and a casper-bottom hook):
#   * the official live-server ISO fetched by casper (url=, plain HTTP), VERIFIED BEFORE casper MOUNTS IT: the
#     overlay's scripts/casper is the stock one with one line changed in do_urlmount,
#         if wget "${URL}" -O "${target}" && /usr/lib/home-sandbox/verify-iso "${target}"; then
#     verify-iso checks the exact size and the whole-file sha256 (openssl, or sha256sum if present). On any
#     failure it deletes the file, logs to kmsg + console and reboots (it never returns), so no byte of an
#     unverified medium is ever mounted or executed. `prepare` refuses unless that exact line occurs once in the
#     real initrd's scripts/casper;
#   * only after that (casper-bottom hook, which also requires verify-iso's marker): root SSH with the given
#     authorized_keys (keys only) and, optionally, this host's own Tailscale identity (tailscaled.state + its
#     static binaries, 0600), so the host stays reachable at its usual tailnet address.
# The live initramfs (ip=dhcp) is wired-only and the live system has no WiFi, so the uplink must be a wired
# interface with carrier: by default the interface of the IPv4 default route (--wired-if overrides); a wireless
# default route is refused.
#
#   launch-kexec-live.sh check                      read-only preflight (default)
#   launch-kexec-live.sh prepare [--dry-run]        download + verify ISO into tmpfs, build initrd, kexec -s -l (load only)
#   launch-kexec-live.sh exec --i-understand-this-reboots-into-ram    clean shutdown + kexec into the live system
#   launch-kexec-live.sh unload                     kexec -u and drop the tmpfs
#
# Options: --versions-env FILE (ISO_NAME/ISO_URL/ISO_SHA256/ISO_BYTES; default provision/versions.env of this tree,
#          or versions.env beside the installer in a release / on the ISO), --workdir DIR (/run/home-sandbox-live),
#          --authorized-keys FILE (/root/.ssh/authorized_keys), --tailscale-state FILE, --no-tailscale,
#          --iso-file FILE (an already-downloaded ISO; still verified), --wired-if IF (auto: default route),
#          --disks A[,B] + --expect-serials S1[,S2] (the disks wipe-and-install.sh will be given: `check` verifies
#          they exist as internal whole disks with these serials before leaving this system), --min-mem-gib N (12).
# Secrets (tailscaled.state) are only copied 0600 into the tmpfs/initrd; never printed.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

ISO_NAME="" ISO_URL="" ISO_SHA256="" ISO_BYTES=""
VERSIONS_ENV=""
W=/run/home-sandbox-live
AUTH_KEYS=/root/.ssh/authorized_keys
TS_STATE=/var/lib/tailscale/tailscaled.state
TS_MODE=auto
WIRED_IF=""
DISKS=""
EXPECT_SERIALS=""
MIN_DISK_BYTES=68719476736
WITH_TS=0
ISO_FILE=""
DRY=${HS_DRY_RUN:-0}
ACK=0
MIN_MEM_GIB=12
TMPFS_SIZE=7G

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
die() { log "REFUSED: $*"; exit 1; }
run() {
  if [ "$DRY" = 1 ]; then printf 'DRY-RUN:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; return 0; fi
  "$@"
}

usage() { sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//'; }

# Test-only fixture roots, honoured only in dry-run (a real run always reads the live kernel state).
sysfs() { if [ "$DRY" = 1 ] && [ -n "${HS_SYSFS:-}" ]; then printf '%s' "$HS_SYSFS"; else printf /sys; fi; }
meminfo() { if [ "$DRY" = 1 ] && [ -n "${HS_MEMINFO:-}" ]; then cat "$HS_MEMINFO"; else cat /proc/meminfo; fi; }

# load_versions: the pins come from a versions env file only (never a literal here), then are checked.
load_versions() {
  local f="" c root
  root=$(cd "$HERE/../.." && pwd)
  if [ -n "$VERSIONS_ENV" ]; then
    [ -f "$VERSIONS_ENV" ] || die "versions env $VERSIONS_ENV does not exist"
    f=$VERSIONS_ENV
  else
    for c in "${HS_VERSIONS_ENV:-}" "$root/provision/versions.env" "$root/versions.env"; do
      if [ -n "$c" ] && [ -f "$c" ]; then f=$c; break; fi
    done
  fi
  [ -n "$f" ] || die "no versions.env found (pass --versions-env FILE)"
  # shellcheck source=/dev/null
  . "$f"
  [[ $ISO_SHA256 =~ ^[0-9a-f]{64}$ ]] || die "$f: ISO_SHA256 is not a sha256"
  [[ $ISO_BYTES =~ ^[0-9]+$ ]] || die "$f: ISO_BYTES is not a size"
  [[ $ISO_URL == http://* || $ISO_URL == https://* ]] && [ -n "$ISO_NAME" ] || die "$f: ISO_URL / ISO_NAME missing"
}

render_cmdline() {
  # Official netboot parameters (casper downloads url= into RAM) + ours. No quiet/splash: the console shows all.
  printf 'boot=casper url=%s ip=dhcp root=/dev/ram0 ramdisk_size=1500000 cloud-config-url=/dev/null console=ttyS0,115200 console=tty0 panic=30 fsck.mode=skip' "$ISO_URL"
}

# verifier_script: /usr/lib/home-sandbox/verify-iso, run by the patched do_urlmount right after wget and BEFORE
# `mount -o ro`. busybox sh + the initrd's own openssl. Exit 0 only when verified; otherwise it deletes the
# download and reboots, and never returns (so casper never mounts or runs anything from it).
verifier_script() {
  cat <<'VERIFY'
#!/bin/sh
f=$1
src=${HS_HOOK_SRC:-/home-sandbox}
marker=${HS_VERIFY_MARKER:-/run/home-sandbox-iso-verified}
say() { echo "home-sandbox-live: $*" 2>/dev/null >/dev/kmsg || echo "home-sandbox-live: $*"; }
fail() {
  rm -f "$f" "$marker"
  say "$1: the downloaded ISO is NOT mounted; rebooting into the installed system in 30 s"
  echo "home-sandbox-live: $1: rebooting in 30 s" 2>/dev/null >/dev/console || true
  sleep 30
  reboot -f
  while :; do sleep 3600; done
}
want=$(cat "$src/iso.sha256" 2>/dev/null) || fail "no pinned checksum"
bytes=$(cat "$src/iso.bytes" 2>/dev/null) || fail "no pinned size"
if [ -z "$f" ] || [ ! -f "$f" ]; then fail "no downloaded ISO"; fi
size=$(stat -c %s "$f") || fail "cannot stat the download"
[ "$size" = "$bytes" ] || fail "ISO is $size bytes, not $bytes"
if command -v openssl >/dev/null 2>&1; then
  out=$(openssl dgst -sha256 -r "$f") || fail "openssl dgst failed"
elif command -v sha256sum >/dev/null 2>&1; then
  out=$(sha256sum "$f") || fail "sha256sum failed"
else
  fail "no sha256 tool in the initramfs"
fi
got=${out%% *}
[ "$got" = "$want" ] || fail "ISO checksum MISMATCH"
mkdir -p "$(dirname "$marker")"
echo "$want" >"$marker"
say "ISO verified before mount ($size bytes, sha256 ${want%"${want#????????????}"}...)"
exit 0
VERIFY
}

# patch_casper ORIG OUT: the stock scripts/casper with verify-iso chained after do_urlmount's wget. Refuses unless
# the stock line occurs exactly once (any other casper version must be re-reviewed first).
CASPER_WGET_LINE='    if wget "${URL}" -O "${target}"; then'
CASPER_WGET_PATCHED='    if wget "${URL}" -O "${target}" && /usr/lib/home-sandbox/verify-iso "${target}"; then'
patch_casper() {
  local orig=$1 out=$2 n
  n=$(grep -cxF -- "$CASPER_WGET_LINE" "$orig" || true)
  [ "$n" = 1 ] || die "scripts/casper: do_urlmount's wget line found $n times, not once: refusing to build an unverified live medium"
  OLD=$CASPER_WGET_LINE NEW=$CASPER_WGET_PATCHED awk '$0 == ENVIRON["OLD"] { print ENVIRON["NEW"]; next } { print }' "$orig" >"$out"
  [ "$(grep -cxF -- "$CASPER_WGET_PATCHED" "$out" || true)" = 1 ] &&
    [ "$(grep -cxF -- "$CASPER_WGET_LINE" "$out" || true)" = 0 ] || die "scripts/casper patch did not apply cleanly"
  [ "$(wc -l <"$orig")" = "$(wc -l <"$out")" ] || die "scripts/casper patch changed the line count"
}

# hook_script: the casper-bottom hook (busybox sh, runs in the initramfs after casper mounted the live root).
# The ISO was already verified before the mount (verify-iso); the hook only refuses to run without that
# verification's marker, then enables SSH (+ Tailscale when staged).
hook_script() {
  cat <<'HOOK'
#!/bin/sh
# home-sandbox live hook: require verify-iso's marker, then enable root SSH + the staged Tailscale identity.
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "$1" in prereqs) prereqs; exit 0 ;; esac
src=${HS_HOOK_SRC:-/home-sandbox}
marker=${HS_VERIFY_MARKER:-/run/home-sandbox-iso-verified}
r=${rootmnt:-/root}
say() { echo "home-sandbox-live: $*" 2>/dev/null >/dev/kmsg || echo "home-sandbox-live: $*"; }
[ -d "$src" ] || exit 0
want=$(cat "$src/iso.sha256")
fail() {
  say "$1: NOT enabling SSH or Tailscale; rebooting into the installed system in 30 s"
  echo "home-sandbox-live: $1: rebooting in 30 s" 2>/dev/null >/dev/console || true
  sleep 30
  reboot -f
  exit 1
}
[ -f "$marker" ] || fail "the ISO was not verified before mount (no $marker)"
[ "$(cat "$marker")" = "$want" ] || fail "verification marker does not match the pinned checksum"
say "ISO was verified before mount"
mkdir -p "$r/etc/home-sandbox-live"
echo verified >"$r/etc/home-sandbox-live/iso"
mkdir -p "$r/root/.ssh"
cp "$src/authorized_keys" "$r/root/.ssh/authorized_keys"
chmod 700 "$r/root/.ssh"
chmod 600 "$r/root/.ssh/authorized_keys"
mkdir -p "$r/etc/ssh/sshd_config.d"
printf 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n' >"$r/etc/ssh/sshd_config.d/00-home-sandbox-live.conf"
if [ -e "$r/usr/lib/systemd/system/ssh.socket" ]; then
  mkdir -p "$r/etc/systemd/system/sockets.target.wants"
  ln -sf /usr/lib/systemd/system/ssh.socket "$r/etc/systemd/system/sockets.target.wants/ssh.socket"
else
  mkdir -p "$r/etc/systemd/system/multi-user.target.wants"
  ln -sf /usr/lib/systemd/system/ssh.service "$r/etc/systemd/system/multi-user.target.wants/ssh.service"
fi
if [ -s "$src/tailscaled" ] && [ -s "$src/tailscaled.state" ]; then
  mkdir -p "$r/usr/local/sbin" "$r/usr/local/bin" "$r/var/lib/tailscale" "$r/etc/systemd/system/multi-user.target.wants"
  cp "$src/tailscaled" "$r/usr/local/sbin/tailscaled"
  cp "$src/tailscale" "$r/usr/local/bin/tailscale"
  chmod 755 "$r/usr/local/sbin/tailscaled" "$r/usr/local/bin/tailscale"
  chmod 700 "$r/var/lib/tailscale"
  cp "$src/tailscaled.state" "$r/var/lib/tailscale/tailscaled.state"
  chmod 600 "$r/var/lib/tailscale/tailscaled.state"
  cp "$src/hs-live-tailscaled.service" "$r/etc/systemd/system/hs-live-tailscaled.service"
  ln -sf ../hs-live-tailscaled.service "$r/etc/systemd/system/multi-user.target.wants/hs-live-tailscaled.service"
fi
say "root SSH enabled"
exit 0
HOOK
}

tailscaled_unit() {
  cat <<'UNIT'
[Unit]
Description=home-sandbox live: tailscaled with the host's own identity (RAM only)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state --statedir=/var/lib/tailscale --socket=/run/tailscale/tailscaled.sock --port=41641
RuntimeDirectory=tailscale
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
}

# patch_order ORIG OUT: the original casper-bottom ORDER with our hook appended once, last.
patch_order() {
  local orig=$1 out=$2
  grep -v '99home_sandbox_live' "$orig" >"$out" || true
  printf '%s\n%s\n' '/scripts/casper-bottom/99home_sandbox_live "$@"' '[ -e /conf/param.conf ] && . /conf/param.conf' >>"$out"
}

# pack_initrd ORIG OVERLAY_CPIO OUT: append our uncompressed cpio to the stock initrd at a 4-byte-aligned offset
# (the kernel only takes an uncompressed "070701" cpio at an aligned offset; NULs between segments are skipped).
pack_initrd() {
  local orig=$1 ov=$2 out=$3 size pad
  size=$(stat -c %s "$orig")
  pad=$(((4 - size % 4) % 4))
  ( umask 077
    { cat "$orig"; head -c "$pad" /dev/zero; cat "$ov"; } >"$out" )
  [ $(((size + pad) % 4)) = 0 ] || die "internal: overlay offset not 4-byte aligned"
  [ "$(stat -c %s "$out")" = $((size + pad + $(stat -c %s "$ov"))) ] || die "internal: packed initrd has the wrong size"
}

build_overlay() {
  local sd=$1 o=$2
  mkdir -p "$o/scripts/casper-bottom" "$o/usr/lib/home-sandbox"
  chmod 0755 "$o/scripts" "$o/scripts/casper-bottom" "$o/usr" "$o/usr/lib" "$o/usr/lib/home-sandbox"
  ( umask 077; mkdir -p "$o/home-sandbox" )
  patch_casper "$sd/casper" "$o/scripts/casper"
  chmod 0755 "$o/scripts/casper"
  verifier_script >"$o/usr/lib/home-sandbox/verify-iso"
  chmod 0755 "$o/usr/lib/home-sandbox/verify-iso"
  patch_order "$sd/casper-bottom/ORDER" "$o/scripts/casper-bottom/ORDER"
  hook_script >"$o/scripts/casper-bottom/99home_sandbox_live"
  chmod 0755 "$o/scripts/casper-bottom/99home_sandbox_live"
  chmod 0644 "$o/scripts/casper-bottom/ORDER"
  printf '%s\n' "$ISO_SHA256" >"$o/home-sandbox/iso.sha256"
  printf '%s\n' "$ISO_BYTES" >"$o/home-sandbox/iso.bytes"
  install -m 0600 "$AUTH_KEYS" "$o/home-sandbox/authorized_keys"
  if [ "$WITH_TS" = 1 ]; then
    install -m 0755 "$(command -v tailscaled)" "$o/home-sandbox/tailscaled"
    install -m 0755 "$(command -v tailscale)" "$o/home-sandbox/tailscale"
    install -m 0600 "$TS_STATE" "$o/home-sandbox/tailscaled.state"
    tailscaled_unit >"$o/home-sandbox/hs-live-tailscaled.service"
  fi
}

# detect_wired: the uplink the live initramfs will DHCP on: --wired-if, else the IPv4 default route's interface.
# Refuses a wireless interface (no WiFi in the initramfs or the live system) and one without carrier.
detect_wired() {
  local sys c
  sys=$(sysfs)
  if [ -z "$WIRED_IF" ]; then
    WIRED_IF=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
    [ -n "$WIRED_IF" ] || die "no IPv4 default route: cannot tell which wired interface the live system should use (--wired-if IF)"
    log "uplink (default route): $WIRED_IF"
  fi
  [[ $WIRED_IF =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "bad interface name '$WIRED_IF'"
  [ -e "$sys/class/net/$WIRED_IF" ] || die "$WIRED_IF does not exist"
  if [ -e "$sys/class/net/$WIRED_IF/wireless" ] || [ -e "$sys/class/net/$WIRED_IF/phy80211" ]; then
    die "$WIRED_IF is wireless: the live initramfs (ip=dhcp) and the live system have no WiFi; connect a wired port (--wired-if IF)"
  fi
  c=$(cat "$sys/class/net/$WIRED_IF/carrier" 2>/dev/null || echo 0)
  [ "$c" = 1 ] || die "$WIRED_IF has no carrier: the live initramfs fetches the ISO over the wire"
}

# check_disks: the disks wipe-and-install.sh will be given (if named) exist as internal whole disks of the
# expected serials, at least 64 GiB each. Read-only.
check_disks() {
  local d line re k n=0 bad=0 want got serials=""
  [ -n "$DISKS" ] || { log "no --disks given: not checking the targets before leaving this system"; return 0; }
  [ -n "$EXPECT_SERIALS" ] || die "--disks needs --expect-serials (the serials wipe-and-install.sh will be confirmed with)"
  for d in ${DISKS//,/ }; do
    [[ $d =~ ^/dev/[a-z][a-z0-9]*$ ]] || die "'$d' is not a whole-disk /dev path"
    line=$(lsblk -dnbP -o NAME,TYPE,TRAN,RM,HOTPLUG,SIZE,SERIAL "$d" 2>/dev/null | head -1 || true)
    [ -n "$line" ] || { log "$d does not exist"; bad=1; continue; }
    for k in TYPE TRAN RM SIZE SERIAL; do
      re="(^|[[:space:]])$k=\"([^\"]*)\""
      if [[ $line =~ $re ]]; then printf -v "_$k" '%s' "${BASH_REMATCH[2]}"; else printf -v "_$k" '%s' ""; fi
    done
    [ "$_TYPE" = disk ] || { log "$d is TYPE=${_TYPE:-?}, not a whole disk"; bad=1; }
    [ "$_TRAN" != usb ] || { log "$d is a USB disk"; bad=1; }
    [ "$_RM" != 1 ] || { log "$d is removable"; bad=1; }
    [[ $_SIZE =~ ^[0-9]+$ ]] && [ "$_SIZE" -ge "$MIN_DISK_BYTES" ] || { log "$d is ${_SIZE:-?} bytes (< 64 GiB)"; bad=1; }
    [ -n "$_SERIAL" ] || { log "$d reports no serial"; bad=1; }
    serials="$serials${serials:+,}$_SERIAL"
    n=$((n + 1))
  done
  [ "$n" -ge 1 ] && [ "$n" -le 2 ] || { log "name 1 or 2 disks (got $n)"; bad=1; }
  want=$(printf '%s\n' "${EXPECT_SERIALS//,/$'\n'}" | sed '/^$/d' | sort | paste -sd, -)
  got=$(printf '%s\n' "${serials//,/$'\n'}" | sed '/^$/d' | sort | paste -sd, -)
  [ "$want" = "$got" ] || { log "the disks' serials do not match --expect-serials"; bad=1; }
  [ "$bad" = 0 ] || die "wipe-and-install.sh would refuse these disks (see above); fix that before leaving this system"
  log "targets ok: $DISKS"
}

resolve_tailscale() {
  case $TS_MODE in
    off) WITH_TS=0 ;;
    on) WITH_TS=1 ;;
    auto)
      if [ -s "$TS_STATE" ] && command -v tailscaled >/dev/null 2>&1 && command -v tailscale >/dev/null 2>&1; then WITH_TS=1; else WITH_TS=0; fi
      ;;
  esac
}

preflight() {
  local mem wd t
  [ "$(id -u)" = 0 ] || [ "$DRY" = 1 ] || die "run as root"
  [ "$(uname -m)" = x86_64 ] || die "not x86_64"
  [ -d "$(sysfs)/firmware/efi" ] || die "not booted with UEFI"
  for t in kexec unmkinitramfs cpio curl sha256sum ip lsblk; do
    command -v "$t" >/dev/null 2>&1 || die "missing $t (apt-get install kexec-tools initramfs-tools-core cpio curl iproute2 util-linux)"
  done
  mem=$(meminfo | awk '/^MemAvailable:/{print $2}')
  [ "${mem:-0}" -ge $((MIN_MEM_GIB * 1024 * 1024)) ] || die "only ${mem:-0} kB RAM available; need ${MIN_MEM_GIB} GiB"
  [ -s "$AUTH_KEYS" ] || die "$AUTH_KEYS is empty: the live system would have no SSH access"
  resolve_tailscale
  if [ "$WITH_TS" = 1 ]; then
    [ -s "$TS_STATE" ] || die "$TS_STATE missing (pass --no-tailscale to boot LAN-only)"
    command -v tailscaled >/dev/null && command -v tailscale >/dev/null || die "tailscale binaries missing"
    log "the live system keeps this host's Tailscale identity"
  else
    log "no Tailscale in the live system: reach it on the LAN (DHCP on $WIRED_IF's network)"
  fi
  # A hardware watchdog left running across kexec resets the box during casper's ISO download.
  wd=$(systemctl show -p KexecWatchdogUSec --value 2>/dev/null || echo unknown)
  case $wd in 0 | "" | off | unknown) ;; *) die "systemd KexecWatchdogSec=$wd would keep the hardware watchdog armed across kexec" ;; esac
  if [ "$(cat "$(sysfs)/module/sp5100_tco/parameters/nowayout" 2>/dev/null || echo N)" = Y ]; then
    die "sp5100_tco nowayout=Y: the watchdog cannot be stopped before kexec"
  fi
  detect_wired
  check_disks
  if [ -r "$(sysfs)/kernel/security/lockdown" ]; then log "kernel lockdown: $(tr -d '\n' <"$(sysfs)/kernel/security/lockdown") (kexec -s with the Canonical-signed kernel)"; fi
  curl -fsSI --max-time 30 "$ISO_URL" >/dev/null || die "cannot reach $ISO_URL (the live initramfs needs it too)"
  log "preflight ok"
}

prepare() {
  local iso order
  preflight
  if [ "$DRY" = 1 ]; then
    run mount -t tmpfs -o "size=$TMPFS_SIZE,mode=0700" tmpfs "$W"
    run curl -fL -o "$W/$ISO_NAME" "$ISO_URL"
    log "dry-run: would verify sha256 ${ISO_SHA256:0:12}... ($ISO_BYTES bytes), extract casper/hwe-vmlinuz + hwe-initrd, append the overlay cpio"
    run kexec -s -l "$W/vmlinuz" --initrd="$W/initrd-live" --command-line="$(render_cmdline)"
    return 0
  fi
  mkdir -p "$W"
  mountpoint -q "$W" || mount -t tmpfs -o "size=$TMPFS_SIZE,mode=0700" tmpfs "$W"
  iso=$W/$ISO_NAME
  if [ -n "$ISO_FILE" ]; then cp "$ISO_FILE" "$iso"; elif [ ! -s "$iso" ]; then curl -fL --retry 3 -o "$iso" "$ISO_URL"; fi
  [ "$(stat -c %s "$iso")" = "$ISO_BYTES" ] || { rm -f "$iso"; die "ISO is not $ISO_BYTES bytes"; }
  [ "$(sha256sum "$iso" | awk '{print $1}')" = "$ISO_SHA256" ] || { rm -f "$iso"; die "ISO checksum mismatch"; }
  log "ISO verified"
  mkdir -p "$W/iso"
  mount -o loop,ro "$iso" "$W/iso"
  install -m 0600 "$W/iso/casper/hwe-vmlinuz" "$W/vmlinuz"
  install -m 0600 "$W/iso/casper/hwe-initrd" "$W/initrd-orig"
  umount "$W/iso"
  rm -f "$iso"   # casper downloads its own copy at boot; free the RAM now
  rm -rf "$W/unpacked" "$W/overlay"
  unmkinitramfs "$W/initrd-orig" "$W/unpacked"
  order=$(find "$W/unpacked" -path '*/scripts/casper-bottom/ORDER' | head -1)
  [ -n "$order" ] || die "hwe-initrd has no scripts/casper-bottom/ORDER"
  [ -f "$(dirname "$(dirname "$order")")/casper" ] || die "hwe-initrd has no scripts/casper"
  build_overlay "$(dirname "$(dirname "$order")")" "$W/overlay"
  rm -rf "$W/unpacked"
  ( cd "$W/overlay" && find . -print0 | sort -z | cpio --null -o -H newc -R 0:0 --quiet ) >"$W/overlay.cpio"
  pack_initrd "$W/initrd-orig" "$W/overlay.cpio" "$W/initrd-live"
  rm -rf "$W/overlay" "$W/overlay.cpio"
  kexec -s -l "$W/vmlinuz" --initrd="$W/initrd-live" --command-line="$(render_cmdline)"
  [ "$(cat /sys/kernel/kexec_loaded)" = 1 ] || die "kexec did not load"
  log "live system loaded (not started). Command line: $(render_cmdline)"
  log "next: $0 exec --i-understand-this-reboots-into-ram"
}

do_exec() {
  [ "$ACK" = 1 ] || die "missing --i-understand-this-reboots-into-ram"
  [ "$DRY" = 1 ] || [ "$(cat /sys/kernel/kexec_loaded 2>/dev/null)" = 1 ] || die "nothing loaded: run prepare first"
  log "kexec into the live RAM system now; reconnect in ~5-10 min (ISO download) via ssh root@<this host's address>"
  log "if it never comes back: a power cycle boots the untouched installed system"
  run systemctl kexec
}

unload() {
  run kexec -u || true
  if mountpoint -q "$W" 2>/dev/null; then run umount "$W"; fi
}

main() {
  local cmd=check
  while [ $# -gt 0 ]; do
    case $1 in
      check | prepare | exec | unload) cmd=$1 ;;
      --dry-run) DRY=1 ;;
      --versions-env) VERSIONS_ENV=${2:?}; shift ;;
      --workdir) W=${2:?}; shift ;;
      --authorized-keys) AUTH_KEYS=${2:?}; shift ;;
      --tailscale-state) TS_STATE=${2:?}; TS_MODE=on; shift ;;
      --no-tailscale) TS_MODE=off ;;
      --wired-if) WIRED_IF=${2:?}; shift ;;
      --disks) DISKS=${2:?}; shift ;;
      --expect-serials) EXPECT_SERIALS=${2:?}; shift ;;
      --min-mem-gib) MIN_MEM_GIB=${2:?}; shift ;;
      --iso-file) ISO_FILE=${2:?}; shift ;;
      --i-understand-this-reboots-into-ram) ACK=1 ;;
      -h | --help) usage; exit 0 ;;
      *) die "unknown argument: $1" ;;
    esac
    shift
  done
  [[ $MIN_MEM_GIB =~ ^[0-9]+$ ]] || die "--min-mem-gib needs a number"
  load_versions
  case $cmd in
    check) preflight; log "cmdline: $(render_cmdline)" ;;
    prepare) prepare ;;
    exec) do_exec ;;
    unload) unload ;;
  esac
}

if [ -z "${HS_SOURCE_ONLY:-}" ]; then main "$@"; fi
