#!/bin/bash
# wipe-and-install.sh: erase 1 or 2 named disks and install Ubuntu 24.04 (HWE) as a Home Sandbox host, whose first
# boot runs the existing-host installer (installer/host/install.sh) on the Btrfs pool.
# Runs ONLY inside the Ubuntu 24.04.5 live RAM environment (launch-kexec-live.sh, or the installer ISO built by
# build-iso.sh, or the stock live-server ISO).
#
# Layouts (GPT; root = clamp(20 % of the smallest disk, 32 GiB, 128 GiB); the pool takes the rest):
#   one disk                               two disks (identical GPT on both)
#   p1 1 GiB  EF00 FAT32 ESP  /boot/efi     p1 1 GiB  EF00 FAT32 ESP0 / ESP1 (home-sandbox-esp-sync keeps them equal)
#   p2 2 GiB  8300 ext4       /boot         p2 2 GiB  FD00 /dev/md/hs-boot RAID-1 (metadata 1.0) ext4 /boot
#   p3 root   8300 ext4       /             p3 root   FD00 /dev/md/hs-root RAID-1 (metadata 1.2) ext4 /
#   p4 rest   8300 Btrfs                    p4 rest   8300 Btrfs -d raid0 -m raid1
#   Btrfs "sandbox-pool" at /srv/sandbox (compress=zstd:3,discard=async,noatime,space_cache=v2) with the
#   subvolumes @bases @oci-cache @vms @snapshots-cold @tmp.
#
# Usage (as root, in the live system):
#   wipe-and-install.sh --config-dir DIR [--dry-run] [--i-understand-this-wipes-target-disks] [--reboot|--poweroff]
#   wipe-and-install.sh --disks /dev/nvme0n1[,/dev/nvme1n1] --authorized-keys FILE [options] --dry-run
#   wipe-and-install.sh --disks /dev/vda --authorized-keys FILE --i-understand-this-wipes-target-disks \
#       --confirm-serials SERIAL [--reboot|--poweroff]
#
# Settings: either --config-dir DIR (host.yaml + companion files, see lib/config_parse.py and README.md), or:
#   --disks A[,B] | --target-disk A [--target-disk B]   the disks to ERASE (whole disks, 1 or 2)
#   --authorized-keys FILE | --ssh-pubkey-file FILE      root's SSH public keys on the installed host (required)
#   --hostname NAME (home-sandbox)  --profile balanced|thread-tier|workstation  --bases base,dev[,docker]
#   --egress direct-nat|wireguard-killswitch|none  --wg-conf FILE  --subnet CIDR  --admin-cidr CIDR
#   --tailscale-authkey-file FILE [--tailscale-bind]  --with-oci-cache  --with-dnssec
#   --root-password-hash FILE  --netplan FILE
#   --offline-dir DIR | --release-tag TAG | --release-base-url URL   where first boot takes the release from
# Confirmation (required for anything but --dry-run; a terminal may type the serials instead):
#   --i-understand-this-wipes-target-disks | --yes-wipe-disk    and   --confirm-serials S1[,S2]
# Other: --dry-run (every guard runs, nothing changes; prints the plan), --reboot, --poweroff (what the ISO's
#   unattended hook uses: the installer and HSBXCFG media come out before the next power-on), --reinstall (allow
#   disks that already hold a Home Sandbox install; host.yaml `reinstall: true` says the same), --versions-env FILE,
#   --mirror URL, --offline-debootstrap (no network preflight; --mirror points at a local mirror),
#   --skip-iso-verify, --disk-only (storage stages + staged first-boot files only, left mounted at the target for
#   inspection; for the loop-device gate),
#   --target DIR (dry runs and HS_TEST_LOOP=1 only).
#
# Guards (all run in --dry-run too): live RAM root with boot=casper, each disk a whole disk (not USB, not
# removable, not the live medium, nothing mounted or swapped, no device-mapper/LVM holder), >= 64 GiB, two disks
# within 10 % of each other, no Home Sandbox install on them already (partition labels hs-esp/hs-root/hs-pool)
# unless reinstall, /dev/md/hs-boot and /dev/md/hs-root free, the offline release (offline_dir) present and matching
# its SHA256SUMS, the wipe flag and the serials typed back, the live medium's checksum, the network (mirror,
# keyrings) before the first destructive command. Every destructive command on a /dev path goes through hs_run_disk.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"

VERSION=oss-baremetal-1
T=/target
CONFIG_DIR=""
VERSIONS_ENV=""
DO_REBOOT=0
DO_POWEROFF=0
REINSTALL=0
SKIP_ISO_VERIFY=0
DISK_ONLY=0
OFFLINE_DEBOOTSTRAP=0
MIRROR=""
GEN_DIR=""
WGETRC_LIVE=/run/home-sandbox/wgetrc
# CLI settings (turned into a generated config directory, validated like any --config-dir).
CLI_SET=0
C_DISKS="" C_KEYS="" C_HOST="" C_PROFILE="" C_BASES="" C_EGRESS="" C_WG="" C_SUBNET="" C_ADMIN="" C_TSKEY=""
C_TSBIND=0 C_OCI=0 C_DNSSEC=0 C_ROOTPW="" C_NETPLAN="" C_OFFLINE="" C_TAG="" C_URL=""

usage() { sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'; }

cli() { CLI_SET=1; }
parse_args() {
  HS_WIPE_ACK=0
  while [ $# -gt 0 ]; do
    case $1 in
      --config-dir) CONFIG_DIR=${2:?}; shift ;;
      --disks) cli; C_DISKS=${2:?}; shift ;;
      --target-disk) cli; C_DISKS="$C_DISKS${C_DISKS:+,}${2:?}"; shift ;;
      --authorized-keys | --ssh-pubkey-file) cli; C_KEYS=${2:?}; shift ;;
      --hostname) cli; C_HOST=${2:?}; shift ;;
      --profile) cli; C_PROFILE=${2:?}; shift ;;
      --bases) cli; C_BASES=${2:?}; shift ;;
      --egress) cli; C_EGRESS=${2:?}; shift ;;
      --wg-conf) cli; C_WG=${2:?}; shift ;;
      --subnet) cli; C_SUBNET=${2:?}; shift ;;
      --admin-cidr) cli; C_ADMIN=${2:?}; shift ;;
      --tailscale-authkey-file) cli; C_TSKEY=${2:?}; shift ;;
      --tailscale-bind) cli; C_TSBIND=1 ;;
      --with-oci-cache) cli; C_OCI=1 ;;
      --with-dnssec) cli; C_DNSSEC=1 ;;
      --root-password-hash) cli; C_ROOTPW=${2:?}; shift ;;
      --netplan) cli; C_NETPLAN=${2:?}; shift ;;
      --offline-dir) cli; C_OFFLINE=${2:?}; shift ;;
      --release-tag) cli; C_TAG=${2:?}; shift ;;
      --release-base-url) cli; C_URL=${2:?}; shift ;;
      --dry-run) HS_DRY_RUN=1 ;;
      --i-understand-this-wipes-target-disks | --yes-wipe-disk) HS_WIPE_ACK=1 ;;
      --confirm-serials) HS_CONFIRM_SERIALS=${2:?}; shift ;;
      --versions-env) VERSIONS_ENV=${2:?}; shift ;;
      --mirror) MIRROR=${2:?}; shift ;;
      --offline-debootstrap) OFFLINE_DEBOOTSTRAP=1 ;;
      --skip-iso-verify) SKIP_ISO_VERIFY=1 ;;
      --disk-only) DISK_ONLY=1 ;;
      --target) T=${2:?}; shift ;;
      --reboot) DO_REBOOT=1 ;;
      --poweroff) DO_POWEROFF=1 ;;
      --reinstall) REINSTALL=1 ;;
      -h | --help) usage; exit 0 ;;
      *) hs_die "unknown argument: $1 (see --help)" ;;
    esac
    shift
  done
  if [ -n "$CONFIG_DIR" ] && [ "$CLI_SET" = 1 ]; then hs_die "use either --config-dir or the explicit settings, not both"; fi
  [ -n "$CONFIG_DIR" ] || [ "$CLI_SET" = 1 ] || hs_die "--config-dir DIR or --disks/--authorized-keys is required (see --help)"
  [ "$T" = /target ] || [ "$HS_DRY_RUN" = 1 ] || [ "$HS_TEST_LOOP" = 1 ] || hs_die "--target is only for dry runs"
  [ "$DO_REBOOT" = 0 ] || [ "$DO_POWEROFF" = 0 ] || hs_die "--reboot and --poweroff exclude each other"
  export HS_DRY_RUN HS_WIPE_ACK
}

stage() { hs_log "== stage: $* =="; }

# --- configuration ------------------------------------------------------------------------------------------
safe_value() { [[ $2 =~ ^[A-Za-z0-9._:/@+=,-]+$ ]] || hs_die "$1: empty value, whitespace or a shell metacharacter (refused)"; }

# yaml_list A,B: [A, B]
yaml_list() { printf '[%s]' "${1//,/, }"; }

# build_config_dir: the explicit flags as a config directory (0700, secrets 0600), so one validator
# (lib/config_parse.py) checks both ways of calling this script.
build_config_dir() {
  local d f
  [ -n "$C_DISKS" ] || hs_die "--disks (or --target-disk) is required"
  [ -n "$C_KEYS" ] || hs_die "--authorized-keys (or --ssh-pubkey-file) is required (root would be locked out)"
  d=$(mktemp -d "${TMPDIR:-/tmp}/hs-config.XXXXXX")
  chmod 0700 "$d"
  GEN_DIR=$d
  {
    # The disks and serials stay out of the generated host.yaml: hs_select_targets / hs_confirm check them (a
    # terminal may type the serials).
    safe_value --disks "$C_DISKS"
    if [ -n "$C_HOST" ]; then safe_value --hostname "$C_HOST"; printf 'hostname: %s\n' "$C_HOST"; fi
    if [ -n "$C_PROFILE" ]; then safe_value --profile "$C_PROFILE"; printf 'profile: %s\n' "$C_PROFILE"; fi
    if [ -n "$C_BASES" ]; then safe_value --bases "$C_BASES"; printf 'bases: %s\n' "$(yaml_list "$C_BASES")"; fi
    if [ -n "$C_EGRESS" ]; then
      safe_value --egress "$C_EGRESS"; printf 'egress_profile: %s\n' "$C_EGRESS"
    elif [ -n "$C_WG" ]; then
      printf 'egress_profile: wireguard-killswitch\n'
    fi
    if [ -n "$C_SUBNET" ]; then safe_value --subnet "$C_SUBNET"; printf 'subnet: %s\n' "$C_SUBNET"; fi
    if [ -n "$C_ADMIN" ]; then safe_value --admin-cidr "$C_ADMIN"; printf 'admin_cidr: %s\n' "$C_ADMIN"; fi
    if [ -n "$C_OFFLINE" ]; then safe_value --offline-dir "$C_OFFLINE"; printf 'offline_dir: %s\n' "$C_OFFLINE"; fi
    if [ -n "$C_TAG" ]; then safe_value --release-tag "$C_TAG"; printf 'release_tag: %s\n' "$C_TAG"; fi
    if [ -n "$C_URL" ]; then safe_value --release-base-url "$C_URL"; printf 'release_base_url: %s\n' "$C_URL"; fi
    [ "$C_TSBIND" = 0 ] || printf 'tailscale_bind: true\n'
    [ "$C_OCI" = 0 ] || printf 'oci_cache: true\n'
    [ "$C_DNSSEC" = 0 ] || printf 'dnssec: true\n'
  } >"$d/host.yaml"
  [ -f "$C_KEYS" ] || hs_die "$C_KEYS does not exist"
  install -m 0644 "$C_KEYS" "$d/authorized_keys"
  for f in "wg.conf:$C_WG" "tailscale-authkey:$C_TSKEY" "root-password.hash:$C_ROOTPW" "netplan.yaml:$C_NETPLAN"; do
    [ -n "${f#*:}" ] || continue
    [ -f "${f#*:}" ] || hs_die "${f#*:} does not exist"
    ( umask 077; cat "${f#*:}" >"$d/${f%%:*}" )
    chmod 0600 "$d/${f%%:*}"
  done
  CONFIG_DIR=$d
}

load_config() {
  local env
  [ -n "$CONFIG_DIR" ] || build_config_dir
  env=$(python3 -I "$HERE/lib/config_parse.py" --config-dir "$CONFIG_DIR" --emit-env) || hs_die "config $CONFIG_DIR is not valid (see above)"
  eval "$env"
  if [ -n "$GEN_DIR" ]; then HS_CFG_DISKS=$C_DISKS; fi
  [ -n "${HS_CFG_DISKS:-}" ] || hs_die "no disks in the config: nothing would be installed (host.yaml disks + confirm_serials)"
  if [ -z "${HS_CONFIRM_SERIALS:-}" ] && [ -n "${HS_CFG_CONFIRM_SERIALS:-}" ]; then HS_CONFIRM_SERIALS=$HS_CFG_CONFIRM_SERIALS; fi
  if [ -n "${HS_CONFIRM_SERIALS:-}" ] && [ -n "${HS_CFG_CONFIRM_SERIALS:-}" ] &&
    [ "$(hs_norm_serials "$HS_CONFIRM_SERIALS")" != "$(hs_norm_serials "$HS_CFG_CONFIRM_SERIALS")" ]; then
    hs_die "--confirm-serials differs from host.yaml's confirm_serials"
  fi
  hs_log "config: hostname=$HS_CFG_HOSTNAME profile=$HS_CFG_PROFILE egress=$HS_CFG_EGRESS_PROFILE bases=$HS_CFG_BASES disks=$HS_CFG_DISKS"
}

# check_offline_dir: the release first boot installs from (offline_dir) exists in the live system and matches its
# SHA256SUMS, before anything is wiped (P2-4): found missing after the wipe, the host would be erased and unbootable.
check_offline_dir() {
  local d=${HS_CFG_OFFLINE_DIR:-}
  [ -n "$d" ] || return 0
  [ -d "$d" ] || hs_die "offline_dir $d is not a directory in the live system"
  [ -f "$d/SHA256SUMS" ] || hs_die "offline_dir $d has no SHA256SUMS"
  if grep -q '[^A-Za-z0-9._+-]' <<<"$(awk '{f=$2; sub(/^\*/, "", f); print f}' "$d/SHA256SUMS")"; then
    hs_die "offline_dir $d: SHA256SUMS lists a name with a path"
  fi
  (cd "$d" && sha256sum -c --quiet --strict SHA256SUMS) >&2 || hs_die "offline_dir $d does not match its SHA256SUMS"
  hs_log "offline release $d verified ($(wc -l <"$d/SHA256SUMS") checksummed files)"
}

# check_release_source: first boot's install.sh must have somewhere to take the release from: offline_dir,
# release_base_url, or the repository a release build stamped into it (scripts/build-release.sh --release-repo; the
# release ISO carries that install.sh, build-iso.sh --install-sh). An unstamped one (a source tree) refuses at
# first boot, after the wipe; so it is refused here, before. HS_INSTALL_SH stands in for it in dry-run tests.
check_release_source() {
  local f repo
  if [ -n "${HS_CFG_OFFLINE_DIR:-}" ] || [ -n "${HS_CFG_RELEASE_BASE_URL:-}" ]; then return 0; fi
  f=$(hs_input HS_INSTALL_SH "$ROOT/installer/host/install.sh")
  [ -f "$f" ] || hs_die "$f is missing: first boot would have no installer"
  repo=$(hs_install_sh_repo "$f")
  [ -n "$repo" ] || hs_die "no release source for first boot: this installer's install.sh names no release repository (an unstamped source tree; release ISOs are built by scripts/build-release.sh with a stamped install.sh). Set release_base_url (--release-base-url) or offline_dir (--offline-dir)"
  hs_log "first boot takes the release from github.com/$repo (${HS_CFG_RELEASE_TAG:-latest})"
}

needs_tailscale() { [ "$HS_CFG_TAILSCALE_BIND" = 1 ] || [ "$HS_CFG_HAS_TAILSCALE_AUTHKEY" = 1 ]; }
is_dual() { [ "${#HS_TARGETS[@]}" = 2 ]; }

# --- preflight (read-only) -------------------------------------------------------------------------------
check_partition_plan() {
  local min
  min=$(hs_min_size)
  HS_PLAN_ROOT_MIB=$(hs_root_mib "$min")
  hs_pool_part_bytes "$min" >/dev/null || hs_die "disk too small for the layout"
  hs_log "partition plan (per disk; root ${HS_PLAN_ROOT_MIB} MiB = clamp(20 % of $min B, 32 GiB, 128 GiB)):"
  hs_partition_plan "$min" | while read -r n s e b; do hs_log "  $n lba $s-$e ($b bytes)"; done
  if is_dual; then hs_log "  layout: dual-disk (/dev/md/hs-boot + /dev/md/hs-root RAID-1, Btrfs -d raid0 -m raid1)"; else hs_log "  layout: single-disk (ext4 /boot + /, Btrfs single)"; fi
}

verify_live_medium() {
  local src file sum
  if [ "$SKIP_ISO_VERIFY" = 1 ] || [ "$HS_TEST_LOOP" = 1 ]; then hs_warn "live medium verification skipped"; return 0; fi
  if [ "$HS_DRY_RUN" = 1 ]; then hs_log "dry-run: would verify /cdrom against $ISO_NAME (sha256 ${ISO_SHA256:0:12}...) or the installer ISO's manifest"; return 0; fi
  # The installer ISO (build-iso.sh) carries a manifest of its own files and of the pinned live layers.
  if [ -f /cdrom/home-sandbox/MANIFEST.sha256 ]; then
    (cd /cdrom && sha256sum -c --quiet home-sandbox/MANIFEST.sha256) || hs_die "installer ISO manifest check failed"
    # The live layers are the pinned ISO's own (build-iso.sh checked its sha256): Ubuntu's md5sum.txt covers them.
    (cd /cdrom && grep -E '^[0-9a-f]{32}  \./casper/' md5sum.txt | md5sum -c --quiet) || hs_die "installer ISO live layers do not match md5sum.txt"
    hs_log "installer ISO verified (home-sandbox/MANIFEST.sha256, casper/ against md5sum.txt)"
    return 0
  fi
  src=$(findmnt -no SOURCE /cdrom 2>/dev/null || true)
  [ -n "$src" ] || hs_die "/cdrom is not mounted; cannot verify the live medium (--skip-iso-verify to override)"
  if [[ $src == /dev/loop* ]]; then
    file=$(losetup -nO BACK-FILE "$src" | sed 's/[[:space:]]*$//')
    [ -n "$file" ] && [ -r "$file" ] || file=$src
  else
    file=$src
  fi
  if hs_dev_on_targets "$src"; then hs_die "the live medium is on a target disk"; fi
  sum=$(medium_sha256 "$file") || hs_die "cannot read the live medium $file (wrong size or not a file/device)"
  [ "$sum" = "$ISO_SHA256" ] || hs_die "live medium checksum mismatch (got ${sum:0:12}..., want ${ISO_SHA256:0:12}...)"
  hs_log "live medium matches $ISO_NAME"
}

medium_sha256() {
  local f=$1 size out
  if [ -f "$f" ]; then
    size=$(stat -c %s "$f") || return 1
    [ "$size" = "$ISO_BYTES" ] || { hs_warn "$f is $size bytes, not $ISO_BYTES"; return 1; }
    out=$(sha256sum "$f") || return 1
  elif [ -b "$f" ]; then
    out=$(head -c "$ISO_BYTES" "$f" | sha256sum) || return 1
  else
    return 1
  fi
  printf '%s\n' "${out%% *}"
}

ensure_live_tools() {
  local -a need=() pkgs=()
  local t
  for t in sgdisk:gdisk mkfs.btrfs:btrfs-progs mkfs.vfat:dosfstools mkfs.ext4:e2fsprogs wipefs:util-linux \
    blkdiscard:util-linux partprobe:parted curl:curl python3:python3; do
    command -v "${t%%:*}" >/dev/null 2>&1 || { need+=("${t%%:*}"); pkgs+=("${t#*:}"); }
  done
  if is_dual && ! command -v mdadm >/dev/null 2>&1; then need+=(mdadm); pkgs+=(mdadm); fi
  if [ "$DISK_ONLY" = 0 ]; then
    for t in debootstrap:debootstrap efibootmgr:efibootmgr; do
      command -v "${t%%:*}" >/dev/null 2>&1 || { need+=("${t%%:*}"); pkgs+=("${t#*:}"); }
    done
  fi
  if [ "${#need[@]}" -gt 0 ]; then
    hs_log "installing into the live RAM system: ${pkgs[*]}"
    hs_run apt-get update -qq
    hs_run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
  fi
}

network_preflight() {
  local tmp sum
  if [ "$DISK_ONLY" = 1 ]; then hs_log "disk-only: no network preflight"; return 0; fi
  if [ "$OFFLINE_DEBOOTSTRAP" = 1 ]; then hs_log "offline debootstrap from $MIRROR: no network preflight"; return 0; fi
  if [ "$HS_DRY_RUN" = 1 ]; then hs_log "dry-run: would check $MIRROR$(needs_tailscale && echo " and the pinned Tailscale keyring")"; return 0; fi
  curl -fsS --max-time 30 -o /dev/null "$MIRROR/dists/$UBUNTU_SUITE/Release" || hs_die "mirror $MIRROR is not reachable"
  if needs_tailscale; then
    tmp=$(mktemp)
    curl -fsSL --max-time 60 -o "$tmp" "$TAILSCALE_KEYRING_URL" || { rm -f "$tmp"; hs_die "cannot download the Tailscale keyring"; }
    sum=$(sha256sum "$tmp" | awk '{print $1}')
    [ "$sum" = "$TAILSCALE_KEYRING_SHA256" ] || { rm -f "$tmp"; hs_die "Tailscale keyring checksum changed; update the versions env after review"; }
    install -D -m 0644 "$tmp" /run/home-sandbox/tailscale-archive-keyring.gpg
    rm -f "$tmp"
  fi
  hs_log "network preflight ok"
}

# --- destructive -------------------------------------------------------------------------------------------
teardown_targets() {
  local md d p n name
  stage "teardown"
  for md in "$(hs_sysfs)"/block/md*; do
    [ -e "$md" ] || continue
    name=${md##*/}
    if hs_dev_on_targets "$name"; then hs_run mdadm --stop "/dev/$name"; fi
  done
  hs_run btrfs device scan --forget || true
  for d in "${HS_TARGETS[@]}"; do
    for n in 1 2 3 4 5 6 7 8 9; do
      p=$(hs_part "$d" "$n")
      [ -b "$p" ] || continue
      hs_run_disk wipefs -a -q "$p" || true
      if command -v mdadm >/dev/null 2>&1; then hs_run_disk mdadm --zero-superblock --force "$p" 2>/dev/null || true; fi
    done
    hs_run_disk wipefs -a -q "$d"
    hs_run_disk sgdisk --zap-all "$d" || hs_warn "sgdisk --zap-all $d failed (continuing: the disk is wiped and repartitioned below)"
    hs_run_disk blkdiscard -f "$d" || hs_warn "blkdiscard $d failed (continuing; partitions are wiped individually)"
  done
}

partition_targets() {
  local d raid=8300
  stage "partition"
  is_dual && raid=FD00
  for d in "${HS_TARGETS[@]}"; do
    hs_run_disk sgdisk --clear \
      -n "1:0:+${HS_ESP_MIB}M" -t 1:EF00 -c "1:hs-esp" \
      -n "2:0:+${HS_BOOT_MIB}M" -t "2:$raid" -c "2:hs-boot" \
      -n "3:0:+${HS_PLAN_ROOT_MIB}M" -t "3:$raid" -c "3:hs-root" \
      -n 4:0:0 -t 4:8300 -c "4:hs-pool" "$d"
    hs_run_disk partprobe "$d" || true
  done
  hs_run udevadm settle || true
  [ "$HS_DRY_RUN" = 1 ] || verify_partitions
}

verify_partitions() {
  local d n want got tol=$((8 * 1048576)) line i
  for d in "${HS_TARGETS[@]}"; do
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -b "$(hs_part "$d" 4)" ] && break; sleep 1; done
    while read -r line; do
      n=${line%% *}
      want=$(printf '%s' "$line" | awk '{print $4}')
      [ "$n" = p4 ] && continue   # p4 runs to each disk's own end
      got=$(blockdev --getsize64 "$(hs_part "$d" "${n#p}")")
      if [ $((got > want ? got - want : want - got)) -gt "$tol" ]; then
        hs_die "$(hs_part "$d" "${n#p}") is $got bytes, plan says $want"
      fi
    done < <(hs_partition_plan "$(hs_min_size)")
  done
  hs_log "partitions match the plan"
}

zero_ends() {
  local part=$1 size
  hs_run_disk dd if=/dev/zero of="$part" bs=1M count=4 conv=fsync status=none
  if [ "$HS_DRY_RUN" = 1 ]; then printf 'DRY-RUN: zero the last 4 MiB of %s\n' "$part" >&2; return 0; fi
  size=$(blockdev --getsize64 "$part")
  hs_run_disk dd if=/dev/zero of="$part" bs=1M count=4 seek=$((size / 1048576 - 4)) conv=fsync status=none
}

BOOT_DEV="" ROOT_DEV=""
make_filesystems() {
  local d0=${HS_TARGETS[0]} d1 p d
  stage "filesystems"
  for p in 1 2 3 4; do
    for d in "${HS_TARGETS[@]}"; do
      hs_run_disk wipefs -a -q "$(hs_part "$d" $p)"
      zero_ends "$(hs_part "$d" $p)"
    done
  done
  hs_run_disk mkfs.vfat -F 32 -n ESP0 "$(hs_part "$d0" 1)"
  if is_dual; then
    d1=${HS_TARGETS[1]}
    hs_run_disk mkfs.vfat -F 32 -n ESP1 "$(hs_part "$d1" 1)"
    # Named arrays (mdadm picks a free md number and links /dev/md/<name>): a foreign array the live system
    # auto-assembled as md0 / md1 can no longer collide with them (M7; hs_guard_named_arrays checked the names).
    hs_run_disk mdadm --create /dev/md/hs-boot --run --level=1 --raid-devices=2 --metadata=1.0 --name=hs-boot \
      "$(hs_part "$d0" 2)" "$(hs_part "$d1" 2)"
    hs_run_disk mdadm --create /dev/md/hs-root --run --level=1 --raid-devices=2 --metadata=1.2 --bitmap=internal \
      --name=hs-root "$(hs_part "$d0" 3)" "$(hs_part "$d1" 3)"
    BOOT_DEV=/dev/md/hs-boot ROOT_DEV=/dev/md/hs-root
    if [ "$HS_DRY_RUN" != 1 ]; then
      hs_run udevadm settle || true
      [ -b "$BOOT_DEV" ] && [ -b "$ROOT_DEV" ] || hs_die "mdadm built the arrays but $BOOT_DEV / $ROOT_DEV did not appear"
    fi
    hs_run_disk mkfs.ext4 -F -q -L hs-boot "$BOOT_DEV"
    hs_run_disk mkfs.ext4 -F -q -L hs-root "$ROOT_DEV"
    hs_run_disk mkfs.btrfs -f -q -L sandbox-pool -d raid0 -m raid1 "$(hs_part "$d0" 4)" "$(hs_part "$d1" 4)"
  else
    BOOT_DEV=$(hs_part "$d0" 2) ROOT_DEV=$(hs_part "$d0" 3)
    hs_run_disk mkfs.ext4 -F -q -L hs-boot "$BOOT_DEV"
    hs_run_disk mkfs.ext4 -F -q -L hs-root "$ROOT_DEV"
    hs_run_disk mkfs.btrfs -f -q -L sandbox-pool "$(hs_part "$d0" 4)"
  fi
  hs_run udevadm settle || true
}

mount_target() {
  local d0=${HS_TARGETS[0]} sv
  stage "mount"
  hs_run mkdir -p "$T"
  hs_run_disk mount "$ROOT_DEV" "$T"
  hs_run mkdir -p "$T/boot"
  hs_run_disk mount "$BOOT_DEV" "$T/boot"
  hs_run mkdir -p "$T/boot/efi" "$T/srv/sandbox"
  # The empty mountpoint on / is immutable: if the pool ever fails to mount (it is nofail), nothing can write
  # sandbox data into / by accident.
  hs_run chmod 0711 "$T/srv/sandbox"
  hs_run chattr +i "$T/srv/sandbox"
  hs_run_disk mount -t vfat -o umask=0077 "$(hs_part "$d0" 1)" "$T/boot/efi"
  hs_run_disk mount -t btrfs -o "$HS_POOL_OPTS" "$(hs_part "$d0" 4)" "$T/srv/sandbox"
  for sv in "${HS_SUBVOLS[@]}"; do hs_run btrfs subvolume create "$T/srv/sandbox/$sv"; done
  hs_run chmod 0711 "$T/srv/sandbox"
}

uuid_of() {
  if [ "$HS_DRY_RUN" = 1 ]; then printf 'DRYRUN-UUID-%s' "${1##*/}"; return; fi
  blkid -s UUID -o value "$1"
}

in_target() { hs_run chroot "$T" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 "$@"; }

chroot_up() {
  hs_run mount --rbind /dev "$T/dev"
  hs_run mount --make-rslave "$T/dev"
  hs_run mount -t proc proc "$T/proc"
  hs_run mount --rbind /sys "$T/sys"
  hs_run mount --make-rslave "$T/sys"
  hs_run mount -t tmpfs -o mode=0755 tmpfs "$T/run"
  hs_run mkdir -p "$T/run/systemd/resolve"
  if [ -s /run/systemd/resolve/resolv.conf ]; then
    hs_run cp /run/systemd/resolve/resolv.conf "$T/run/systemd/resolve/stub-resolv.conf"
  else
    hs_run cp -L /etc/resolv.conf "$T/run/systemd/resolve/stub-resolv.conf"
  fi
  hs_run cp "$T/run/systemd/resolve/stub-resolv.conf" "$T/run/systemd/resolve/resolv.conf"
}

# write_file PATH MODE < content (content never echoed, also not in dry-run)
write_file() {
  local path=$1 mode=$2 dir
  if [ "$HS_DRY_RUN" = 1 ]; then
    if [ -n "${HS_DRY_SHOW:-}" ]; then printf 'DRY-RUN: write %s (mode %s):\n' "$path" "$mode" >&2; sed 's/^/  | /' >&2; return 0; fi
    cat >/dev/null
    printf 'DRY-RUN: write %s (mode %s)\n' "$path" "$mode" >&2
    return 0
  fi
  dir=$(dirname "$path")
  [ -d "$dir" ] || install -d -m 0755 "$dir"
  ( umask 077; cat >"$path.hs-new" )
  chmod "$mode" "$path.hs-new"
  mv -f "$path.hs-new" "$path"
}

copy_secret() { hs_run install -D -m 0600 -o root -g root "$1" "$2"; }

packages() {
  local -a p=(
    linux-generic-hwe-24.04 linux-firmware initramfs-tools btrfs-progs e2fsprogs dosfstools gdisk efibootmgr
    grub-efi-amd64 grub-efi-amd64-signed shim-signed openssh-server systemd-resolved systemd-timesyncd
    netplan.io ca-certificates curl gnupg nftables iproute2 zstd erofs-utils python3 uidmap sudo locales
    tzdata less jq rsync iputils-ping kmod
  )
  is_dual && p+=(mdadm)
  [ "$HS_CFG_EGRESS_PROFILE" = wireguard-killswitch ] && p+=(wireguard-tools)
  [ "$HS_CFG_DNSSEC" = 1 ] && p+=(unbound dns-root-data)
  needs_tailscale && p+=(tailscale)
  printf '%s\n' "${p[@]}"
}

install_os() {
  local -a pkgs
  stage "debootstrap"
  hs_run install -d -m 0700 "$(dirname "$WGETRC_LIVE")"
  write_file "$WGETRC_LIVE" 0644 <<'EOF'
# home-sandbox wipe-and-install: debootstrap downloads (live RAM system only)
inet4_only = on
connect_timeout = 15
read_timeout = 30
tries = 5
EOF
  hs_run env WGETRC="$WGETRC_LIVE" debootstrap --arch=amd64 --components=main,restricted,universe,multiverse "$UBUNTU_SUITE" "$T" "$MIRROR"
  chroot_up
  stage "apt sources + packages"
  write_file "$T/etc/apt/sources.list.d/ubuntu.sources" 0644 <<EOF
Types: deb
URIs: $MIRROR
Suites: $UBUNTU_SUITE $UBUNTU_SUITE-updates $UBUNTU_SUITE-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: $UBUNTU_SECURITY_MIRROR
Suites: $UBUNTU_SUITE-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
  hs_run rm -f "$T/etc/apt/sources.list"
  if needs_tailscale; then
    hs_run install -D -m 0644 /run/home-sandbox/tailscale-archive-keyring.gpg "$T/usr/share/keyrings/tailscale-archive-keyring.gpg"
    write_file "$T/etc/apt/sources.list.d/tailscale.list" 0644 <<EOF
deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] $TAILSCALE_REPO $UBUNTU_SUITE main
EOF
  fi
  write_base_config
  in_target debconf-set-selections /root/home-sandbox-debconf.txt
  in_target apt-get update -qq
  mapfile -t pkgs < <(packages)
  in_target apt-get install -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${pkgs[@]}"
  in_target apt-get purge -y -qq snapd cloud-init 2>/dev/null || true
}

write_fstab() {
  local d0=${HS_TARGETS[0]}
  write_file "$T/etc/fstab" 0644 <<EOF
# Home Sandbox ($VERSION, $(is_dual && echo dual-disk || echo single-disk)). UUID based. /boot, the ESP and the pool
# are nofail so a lost disk or pool still boots to SSH for remote repair; sandbox services require /srv/sandbox.
UUID=$(uuid_of "$ROOT_DEV") / ext4 errors=remount-ro 0 1
UUID=$(uuid_of "$BOOT_DEV") /boot ext4 defaults,nofail,x-systemd.device-timeout=30s 0 2
UUID=$(uuid_of "$(hs_part "$d0" 1)") /boot/efi vfat umask=0077,nofail,x-systemd.device-timeout=30s 0 1
UUID=$(uuid_of "$(hs_part "$d0" 4)") /srv/sandbox btrfs $HS_POOL_OPTS,nofail,x-systemd.device-timeout=60s 0 0
EOF
}

write_base_config() {
  stage "base configuration"
  write_file "$T/etc/hostname" 0644 <<<"$HS_CFG_HOSTNAME"
  write_file "$T/etc/hosts" 0644 <<EOF
127.0.0.1 localhost
127.0.1.1 $HS_CFG_HOSTNAME
::1 localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
EOF
  write_fstab
  if is_dual; then
    hs_run mkdir -p "$T/etc/mdadm"
    if [ "$HS_DRY_RUN" = 1 ]; then
      printf 'DRY-RUN: write %s/etc/mdadm/mdadm.conf from mdadm --detail --scan\n' "$T" >&2
    else
      { echo "HOMEHOST <ignore>"; echo "MAILADDR root"; mdadm --detail --scan; } >"$T/etc/mdadm/mdadm.conf"
    fi
  fi
  write_file "$T/etc/default/locale" 0644 <<<"LANG=C.UTF-8"
  hs_run ln -sf /usr/share/zoneinfo/Etc/UTC "$T/etc/localtime"
  write_file "$T/etc/default/grub.d/90-home-sandbox.cfg" 0644 <<'EOF'
# Home Sandbox: unattended; boot messages always visible on the console and the first serial port.
GRUB_DEFAULT=0
GRUB_TIMEOUT_STYLE=menu
GRUB_TIMEOUT=3
GRUB_RECORDFAIL_TIMEOUT=3
GRUB_DISABLE_OS_PROBER=true
GRUB_TERMINAL=console
GRUB_CMDLINE_LINUX_DEFAULT=""
GRUB_CMDLINE_LINUX="console=ttyS0,115200 console=tty0 panic=10 fsck.repair=yes"
EOF
  write_debconf_answers
}

# by_id_of PART: a stable /dev/disk/by-id path for PART (serial based), or PART itself.
by_id_of() {
  local part=$1 l
  if [ "$HS_DRY_RUN" != 1 ]; then
    for l in /dev/disk/by-id/*; do
      [ -e "$l" ] || continue
      case ${l##*/} in wwn-* | *eui.* | nvme-nvme.* | *_[0-9] | *_[0-9]-part*) continue ;; esac
      if [ "$(readlink -f "$l")" = "$part" ]; then printf '%s' "$l"; return; fi
    done
  fi
  printf '%s' "$part"
}

write_debconf_answers() {
  local d devs=""
  for d in "${HS_TARGETS[@]}"; do devs="$devs${devs:+, }$(by_id_of "$(hs_part "$d" 1)")"; done
  write_file "$T/root/home-sandbox-debconf.txt" 0600 <<EOF
grub-efi-amd64 grub-efi/install_devices multiselect $devs
grub-efi-amd64 grub-efi/install_devices_empty boolean false
grub-efi-amd64 grub2/update_nvram boolean false
grub-efi-amd64 grub2/no_efi_extra_removable boolean false
grub-pc grub-pc/install_devices_empty boolean true
EOF
  hs_run mkdir -p "$T/var/cache/debconf"
}

configure_system() {
  stage "system configuration"
  # /root stays 0700 whatever created it (debootstrap, or nothing yet under --disk-only).
  hs_run install -d -m 0700 "$T/root" "$T/root/.ssh"
  hs_run install -m 0600 "$HS_CFG_DIR/authorized_keys" "$T/root/.ssh/authorized_keys"
  write_file "$T/etc/ssh/sshd_config.d/10-home-sandbox.conf" 0644 <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
  if [ "$HS_CFG_HAS_ROOT_PASSWORD_HASH" = 1 ] && [ "$DISK_ONLY" = 0 ]; then
    # chpasswd -e reads "root:HASH" on stdin: the hash never appears on a command line or in the log.
    if [ "$HS_DRY_RUN" = 1 ]; then
      printf 'DRY-RUN: chpasswd -e root (hash from the config dir, stdin)\n' >&2
    else
      { printf 'root:'; tr -d '\n' <"$HS_CFG_DIR/root-password.hash"; printf '\n'; } | chroot "$T" chpasswd -e
    fi
  fi
  if [ "$HS_CFG_HAS_NETPLAN_YAML" = 1 ]; then
    copy_secret "$HS_CFG_DIR/netplan.yaml" "$T/etc/netplan/50-home-sandbox.yaml"
  else
    write_file "$T/etc/netplan/01-home-sandbox-wired.yaml" 0600 <<'EOF'
# Home Sandbox: DHCP on every wired port (matched by name, so a replaced NIC still works).
# optional: boot never waits for the network.
network:
  version: 2
  renderer: networkd
  ethernets:
    hs-wired:
      match:
        name: "e*"
      dhcp4: true
      dhcp6: false
      optional: true
      dhcp-identifier: mac
      dhcp4-overrides:
        route-metric: 100
EOF
  fi
  hs_run install -d -m 0755 "$T/etc/home-sandbox"
  if [ -n "${HS_CFG_ADMIN_CIDR:-}" ]; then write_admin_acl; fi
}

# write_admin_acl: SSH (22) and the sandbox API (7420) answer only from HS_CFG_ADMIN_CIDR and loopback; IPv6 to
# them is dropped (the CIDR is IPv4). Everything else on the host is untouched. Loaded before the network by
# home-sandbox-admin-acl.service.
write_admin_acl() {
  write_file "$T/etc/home-sandbox/admin-acl.nft" 0644 <<EOF
# Generated by wipe-and-install.sh (--admin-cidr): SSH and the sandbox API only from $HS_CFG_ADMIN_CIDR.
table inet home_sandbox_admin
delete table inet home_sandbox_admin
table inet home_sandbox_admin {
  chain input {
    type filter hook input priority filter - 20; policy accept;
    iifname "lo" accept
    ct state established,related accept
    meta nfproto ipv4 tcp dport { 22, 7420 } ip saddr $HS_CFG_ADMIN_CIDR accept
    tcp dport { 22, 7420 } counter drop comment "home-sandbox-admin-acl"
  }
}
EOF
  hs_run install -D -m 0644 "$HERE/files/home-sandbox-admin-acl.service" "$T/etc/systemd/system/home-sandbox-admin-acl.service"
  hs_run mkdir -p "$T/etc/systemd/system/multi-user.target.wants"
  hs_run ln -sf ../home-sandbox-admin-acl.service "$T/etc/systemd/system/multi-user.target.wants/home-sandbox-admin-acl.service"
}

# firstboot_args: the existing-host installer's arguments, one per line (all values validated by config_parse.py).
firstboot_args() {
  printf '%s\n' --yes --btrfs-subvols --pool /srv/sandbox --profile "$HS_CFG_PROFILE" --egress "$HS_CFG_EGRESS_PROFILE" \
    --bases "$HS_CFG_BASES" --subnet "$HS_CFG_SUBNET"
  [ "$HS_CFG_HAS_WG_CONF" = 0 ] || printf '%s\n' --wg-conf /etc/home-sandbox/wg.conf
  [ "$HS_CFG_TAILSCALE_BIND" = 0 ] || printf '%s\n' --bind tailscale
  [ "$HS_CFG_DNSSEC" = 0 ] || printf '%s\n' --with-dnssec
  [ "$HS_CFG_OCI_CACHE" = 0 ] || printf '%s\n' --with-oci-cache
  if [ -n "${HS_CFG_OFFLINE_DIR:-}" ]; then printf '%s\n' --offline-dir /opt/home-sandbox/release; fi
  if [ -n "${HS_CFG_RELEASE_TAG:-}" ]; then printf '%s\n' --release-tag "$HS_CFG_RELEASE_TAG"; fi
  if [ -n "${HS_CFG_RELEASE_BASE_URL:-}" ]; then printf '%s\n' --release-base-url "$HS_CFG_RELEASE_BASE_URL"; fi
}

# stage_firstboot: the installer tree, the release (if offline), secrets for first boot, the one-shot unit.
stage_firstboot() {
  local d
  stage "first-boot handoff"
  hs_run install -d -m 0755 "$T/opt/home-sandbox" "$T/opt/home-sandbox/host" "$T/etc/home-sandbox" "$T/usr/local/sbin"
  hs_run cp -a "$ROOT/installer" "$T/opt/home-sandbox/"
  if [ -d "$ROOT/host/netns" ]; then hs_run cp -a "$ROOT/host/netns" "$T/opt/home-sandbox/host/"; fi
  # offline_dir was verified in the guards stage (check_offline_dir), before the wipe.
  if [ -n "${HS_CFG_OFFLINE_DIR:-}" ]; then hs_run cp -a "$HS_CFG_OFFLINE_DIR" "$T/opt/home-sandbox/release"; fi
  if [ "$HS_CFG_HAS_WG_CONF" = 1 ]; then copy_secret "$HS_CFG_DIR/wg.conf" "$T/etc/home-sandbox/wg.conf"; fi
  if [ "$HS_CFG_HAS_TAILSCALE_AUTHKEY" = 1 ]; then copy_secret "$HS_CFG_DIR/tailscale-authkey" "$T/etc/home-sandbox/tailscale-authkey"; fi
  firstboot_args | write_file "$T/etc/home-sandbox/firstboot.args" 0600
  hs_run install -m 0755 "$HERE/files/home-sandbox-firstboot" "$T/usr/local/sbin/home-sandbox-firstboot"
  hs_run install -D -m 0644 "$HERE/files/home-sandbox-firstboot.service" "$T/etc/systemd/system/home-sandbox-firstboot.service"
  hs_run mkdir -p "$T/etc/systemd/system/multi-user.target.wants"
  hs_run ln -sf ../home-sandbox-firstboot.service "$T/etc/systemd/system/multi-user.target.wants/home-sandbox-firstboot.service"
  write_esp_partuuids
  if is_dual; then
    hs_run install -m 0755 "$HERE/files/home-sandbox-esp-sync" "$T/usr/local/sbin/home-sandbox-esp-sync"
    hs_run install -D -m 0644 "$HERE/files/home-sandbox-esp-sync.service" "$T/etc/systemd/system/home-sandbox-esp-sync.service"
    hs_run install -D -m 0644 "$HERE/files/home-sandbox-esp-sync.timer" "$T/etc/systemd/system/home-sandbox-esp-sync.timer"
    hs_run install -D -m 0644 "$HERE/files/99home-sandbox-esp-sync" "$T/etc/apt/apt.conf.d/99home-sandbox-esp-sync"
    hs_run mkdir -p "$T/etc/systemd/system/timers.target.wants"
    hs_run ln -sf ../home-sandbox-esp-sync.timer "$T/etc/systemd/system/timers.target.wants/home-sandbox-esp-sync.timer"
  fi
}

partuuid_of() {
  if [ "$HS_DRY_RUN" = 1 ]; then printf 'DRYRUN-PARTUUID-%s' "${1##*/}"; return; fi
  blkid -p -s PART_ENTRY_UUID -o value "$1" | tr '[:upper:]' '[:lower:]'
}

# write_esp_partuuids: the PARTUUIDs of the ESPs this run created, one per line. home-sandbox-esp-sync syncs and
# registers only these, never another disk's hs-esp (a former Home Sandbox disk attached later; P2-6).
write_esp_partuuids() {
  local d u list=""
  for d in "${HS_TARGETS[@]}"; do
    u=$(partuuid_of "$(hs_part "$d" 1)" || true)
    [ -n "$u" ] || hs_die "no PARTUUID for $(hs_part "$d" 1)"
    list="$list$u"$'\n'
  done
  printf '%s' "$list" | write_file "$T/etc/home-sandbox/esp-partuuids" 0644
}

install_bootloader() {
  local i d esp
  stage "bootloader ($(is_dual && echo both ESPs || echo ESP))"
  in_target update-initramfs -u -k all
  in_target update-grub
  in_target grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ubuntu \
    --uefi-secure-boot --no-nvram --recheck
  ensure_esp_boot "$T/boot/efi"
  if is_dual; then
    esp=/run/hs-esp1
    hs_run mkdir -p "$T$esp"
    hs_run_disk mount -t vfat -o umask=0077 "$(hs_part "${HS_TARGETS[1]}" 1)" "$T$esp"
    in_target grub-install --target=x86_64-efi --efi-directory="$esp" --bootloader-id=ubuntu \
      --uefi-secure-boot --no-nvram --recheck
    ensure_esp_boot "$T$esp"
    hs_run umount "$T$esp"
  fi
  if [ "$HS_DRY_RUN" != 1 ] && { [ ! -d /sys/firmware/efi/efivars ] || ! efibootmgr >/dev/null 2>&1; }; then
    hs_warn "UEFI variables not reachable (kexec?): the ESP(s) carry EFI/BOOT/BOOTX64.EFI$(is_dual && echo "; home-sandbox-esp-sync adds the entries on first boot")"
    return 0
  fi
  i=0
  for d in "${HS_TARGETS[@]}"; do
    hs_run_disk efibootmgr -q -c -d "$d" -p 1 -L "ubuntu-disk$i" -l '\EFI\ubuntu\shimx64.efi'
    i=$((i + 1))
  done
}

ensure_esp_boot() {
  local d=$1 pair from to
  if [ "$HS_DRY_RUN" = 1 ]; then
    printf 'DRY-RUN: check %s/EFI/ubuntu/shimx64.efi and %s/EFI/BOOT/BOOTX64.EFI (copy from EFI/ubuntu if missing)\n' "$d" "$d" >&2
    return 0
  fi
  [ -s "$d/EFI/ubuntu/shimx64.efi" ] || hs_die "grub-install left no EFI/ubuntu/shimx64.efi on $d"
  for pair in shimx64.efi:BOOTX64.EFI grubx64.efi:grubx64.efi mmx64.efi:mmx64.efi; do
    from=$d/EFI/ubuntu/${pair%%:*}
    to=$d/EFI/BOOT/${pair#*:}
    [ -s "$from" ] || continue
    if ! cmp -s "$from" "$to"; then install -D -m 0644 "$from" "$to"; fi
  done
  [ -s "$d/EFI/BOOT/BOOTX64.EFI" ] || hs_die "no removable path EFI/BOOT/BOOTX64.EFI on $d"
}

write_stamp() {
  stage "stamp"
  write_file "$T/etc/home-sandbox/installed" 0644 <<EOF
version=$VERSION
installed_at=$(hs_ts)
layout=$(is_dual && echo dual-disk || echo single-disk)
git_commit=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || cat "$ROOT/.git-commit" 2>/dev/null || echo unknown)
iso=$ISO_NAME
disks=$(hs_norm_serials "${HS_TARGET_SERIALS[*]}")
EOF
}

cleanup() {
  if [ -n "$GEN_DIR" ]; then rm -rf "$GEN_DIR"; fi
  [ "$HS_DRY_RUN" = 1 ] && return 0
  if [ "${MOUNTED:-0}" = 1 ] && mountpoint -q "$T" 2>/dev/null; then
    sync
    umount -R "$T" 2>/dev/null || umount -R -l "$T" 2>/dev/null || true
  fi
}

main() {
  local -a disks
  parse_args "$@"
  if [ "$HS_DRY_RUN" != 1 ] && [ "$(id -u)" != 0 ]; then hs_die "run as root"; fi
  trap cleanup EXIT
  if [ "$HS_DRY_RUN" != 1 ]; then
    install -d -m 0700 /run/home-sandbox
    HS_LOG_FILE=/run/home-sandbox/install.log
  fi
  hs_load_versions "$(hs_find_versions_env "$VERSIONS_ENV")"
  MIRROR=${MIRROR:-$UBUNTU_MIRROR}
  hs_log "wipe-and-install $VERSION (dry-run=$HS_DRY_RUN)"
  stage "guards"
  load_config
  check_offline_dir
  IFS=, read -r -a disks <<<"$HS_CFG_DISKS"
  hs_select_targets "${disks[@]}"
  hs_guard_live_root
  hs_guard_holders
  hs_guard_named_arrays
  if [ "${HS_CFG_REINSTALL:-0}" = 1 ]; then REINSTALL=1; fi
  hs_guard_existing_install "$REINSTALL"
  check_partition_plan
  hs_confirm
  check_release_source
  verify_live_medium
  ensure_live_tools
  network_preflight
  MOUNTED=1
  teardown_targets
  partition_targets
  make_filesystems
  mount_target
  if [ "$DISK_ONLY" = 1 ]; then
    hs_run install -d -m 0755 "$T/etc"
    write_fstab
    configure_system
    stage_firstboot
    write_stamp
    stage "done (disk-only)"
    # Left mounted on purpose: --disk-only exists so the caller (the CI gate) can inspect the result.
    MOUNTED=0
    hs_log "storage and first-boot files are in place under $T, left mounted (no OS installed: --disk-only)"
    return 0
  fi
  install_os
  configure_system
  stage_firstboot
  install_bootloader
  write_stamp
  stage "done"
  hs_log "installed. $(is_dual && echo "Arrays resync in the background (cat /proc/mdstat). ")First boot runs installer/host/install.sh (journalctl -u home-sandbox-firstboot)."
  cleanup
  trap - EXIT
  if [ "$DO_POWEROFF" = 1 ]; then
    hs_log "powering off: remove the installer medium and any HSBXCFG medium, then power on into the installed host"
    hs_run systemctl poweroff
  elif [ "$DO_REBOOT" = 1 ]; then
    hs_run systemctl reboot
  else
    hs_log "next: remove the installer medium, then reboot (or rerun with --reboot / --poweroff)"
  fi
}

if [ -z "${HS_SOURCE_ONLY:-}" ]; then main "$@"; fi
