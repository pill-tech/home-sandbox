#!/bin/bash
# Shared helpers of the generic Home Sandbox bare-metal installer (sourced, never executed).
#
# Safety model:
#   * The operator names the target disks (1 or 2 whole disks: NVMe, VirtIO, SATA/SCSI). Nothing is picked
#     automatically. Every named disk must be a whole-disk block device that is not USB, not removable, not the
#     live medium or the running root, has nothing mounted and no active swap, is at least 64 GiB, and has a
#     non-empty serial that the operator typed back (--confirm-serials, set-equal, order-independent).
#   * Every command that changes a disk goes through hs_run_disk, which refuses any /dev path that is not an
#     approved target, one of its partitions, the two named arrays it builds (/dev/md/hs-boot, /dev/md/hs-root)
#     or /dev/zero. Named arrays, not /dev/md0 / md1: a foreign array the live system auto-assembled can hold those
#     numbers (M7).
#   * A disk that already carries a Home Sandbox install (GPT partition labels hs-esp / hs-root / hs-pool) is only
#     wiped with an explicit reinstall (hs_guard_existing_install); a disk held by an active device-mapper / LVM
#     device is never wiped (hs_guard_holders).
#   * With HS_DRY_RUN=1 hs_run only prints; detection and guards still run for real, so a dry run proves the
#     guards. Test-only input overrides (HS_LSBLK_FILE, HS_MOUNTINFO, HS_CMDLINE, HS_SWAPS, HS_SYSFS,
#     HS_CASPER_MARKER) are honoured ONLY in dry-run mode: a real run always reads the live kernel state.
#   * HS_TEST_LOOP=1 (the CI gate only) accepts /dev/loopN targets (TYPE=loop) and skips the live-root
#     check. It refuses every target that is not a loop device, so it can never reach a real disk.
#   * Nothing here prints file contents. Secrets are copied with install -m 0600, never echoed.

HS_DRY_RUN=${HS_DRY_RUN:-0}
HS_TEST_LOOP=${HS_TEST_LOOP:-0}
HS_LOG_FILE=${HS_LOG_FILE:-}
HS_TARGETS=()
HS_TARGET_SERIALS=()
HS_TARGET_SIZES=()

HS_MIN_DISK_BYTES=${HS_MIN_DISK_BYTES:-68719476736}   # 64 GiB per target disk
HS_MAX_SIZE_SKEW_PCT=10                               # two disks may differ by at most 10 %

# Layout (MiB). p3 (root) is clamp(20 % of the smallest disk, 32 GiB, 128 GiB); p4 takes the rest.
HS_ESP_MIB=1024
HS_BOOT_MIB=2048
HS_ROOT_MIN_MIB=32768
HS_ROOT_MAX_MIB=131072
HS_ALIGN_MIB=1
# shellcheck disable=SC2034  # used by wipe-and-install.sh
HS_SUBVOLS=(@bases @oci-cache @vms @snapshots-cold @tmp)
# shellcheck disable=SC2034  # used by wipe-and-install.sh
HS_POOL_OPTS="compress=zstd:3,discard=async,noatime,space_cache=v2"

hs_ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
hs_log() {
  local msg
  msg="[$(hs_ts)] $*"
  printf '%s\n' "$msg" >&2
  if [ -n "$HS_LOG_FILE" ]; then printf '%s\n' "$msg" >>"$HS_LOG_FILE" 2>/dev/null || true; fi
}
hs_warn() { hs_log "WARN: $*"; }
hs_die() {
  hs_log "REFUSED: $*"
  exit 1
}

# hs_run CMD...: run a mutating command, or print it in dry-run mode.
hs_run() {
  if [ "$HS_DRY_RUN" = 1 ]; then
    printf 'DRY-RUN:' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    return 0
  fi
  "$@"
}

# hs_run_disk CMD...: like hs_run, but every /dev/* argument must be an approved target disk, one of its
# partitions, or one of the arrays this installer builds from them (/dev/md/hs-boot, /dev/md/hs-root). The last
# line of defence against a typo or a detection bug reaching the live medium or a disk nobody named.
hs_run_disk() {
  local a v
  for a in "$@"; do
    v=$a
    case $a in *=/dev/*) v=${a#*=} ;; esac   # dd-style of=/dev/... arguments
    case $v in
      /dev/md/hs-boot | /dev/md/hs-root | /dev/zero) ;;
      /dev/*) hs_assert_target_path "$v" ;;
    esac
  done
  hs_run "$@"
}

hs_is_target_disk() {
  local d=$1 t
  for t in "${HS_TARGETS[@]}"; do [ "$d" = "$t" ] && return 0; done
  return 1
}

# hs_part DISK N: the kernel's name for partition N of DISK. A disk whose name ends in a digit (nvme0n1,
# loop0, mmcblk0) gets a "p": /dev/nvme0n1p1; others (vda, sda, xvda) do not: /dev/vda1, /dev/sda1.
hs_part() {
  case $1 in
    *[0-9]) printf '%sp%s' "$1" "$2" ;;
    *) printf '%s%s' "$1" "$2" ;;
  esac
}

# hs_assert_target_path PATH: PATH must be an approved target disk or one of its partitions 1-9.
hs_assert_target_path() {
  local p=$1 t n
  [ "${#HS_TARGETS[@]}" -ge 1 ] || hs_die "internal: no approved targets while handling $p"
  for t in "${HS_TARGETS[@]}"; do
    [ "$p" = "$t" ] && return 0
    for n in 1 2 3 4 5 6 7 8 9; do [ "$p" = "$(hs_part "$t" "$n")" ] && return 0; done
  done
  hs_die "internal: refusing to touch $p (not one of the approved targets: ${HS_TARGETS[*]})"
}

# --- inputs (live kernel state; fixtures only in dry-run) -------------------------------------------------
hs_input() {
  # hs_input VAR DEFAULT: the path to read; overrides only in dry-run.
  local var=$1 def=$2 val
  val=${!var:-}
  if [ -n "$val" ] && [ "$HS_DRY_RUN" = 1 ]; then printf '%s' "$val"; else printf '%s' "$def"; fi
}
hs_mountinfo() { cat "$(hs_input HS_MOUNTINFO /proc/self/mountinfo)"; }
hs_cmdline() { cat "$(hs_input HS_CMDLINE /proc/cmdline)"; }
hs_swaps() { cat "$(hs_input HS_SWAPS /proc/swaps)" 2>/dev/null || true; }
hs_sysfs() { hs_input HS_SYSFS /sys; }
hs_casper_marker() { hs_input HS_CASPER_MARKER /run/.casper-boot; }

# hs_kv LINE KEY: value of KEY="value" in lsblk -P output.
hs_kv() {
  local line=$1 key=$2 re
  re="(^|[[:space:]])${key}=\"([^\"]*)\""
  if [[ $line =~ $re ]]; then printf '%s' "${BASH_REMATCH[2]}"; fi
}

# hs_lsblk_line DISK: the `lsblk -dnbP` line of one device (NAME TYPE TRAN RM HOTPLUG SIZE MODEL SERIAL).
hs_lsblk_line() {
  local d=$1 f
  f=$(hs_input HS_LSBLK_FILE "")
  if [ -n "$f" ]; then
    grep -E "^NAME=\"${d#/dev/}\"" "$f" | head -1 || true
  else
    lsblk -dnbP -o NAME,TYPE,TRAN,RM,HOTPLUG,SIZE,MODEL,SERIAL "$d" 2>/dev/null | head -1 || true
  fi
}

# hs_select_targets DISK...: approve exactly the named disks (1 or 2), or refuse.
hs_select_targets() {
  local d line name type tran rm size serial
  local -a names=() serials=() sizes=()
  [ "$#" -ge 1 ] && [ "$#" -le 2 ] || hs_die "name 1 or 2 target disks (got $#)"
  for d in "$@"; do
    [[ $d =~ ^/dev/[a-z][a-z0-9]*$ ]] || hs_die "target '$d' is not a whole-disk /dev path"
    hs_is_listed "$d" "${names[@]}" && hs_die "target $d is named twice"
    line=$(hs_lsblk_line "$d")
    [ -n "$line" ] || hs_die "$d does not exist (lsblk knows no such device)"
    name=$(hs_kv "$line" NAME)
    type=$(hs_kv "$line" TYPE)
    tran=$(hs_kv "$line" TRAN)
    rm=$(hs_kv "$line" RM)
    size=$(hs_kv "$line" SIZE)
    serial=$(hs_kv "$line" SERIAL)
    [ "/dev/$name" = "$d" ] || hs_die "$d: lsblk reports '$name'"
    if [ "$HS_TEST_LOOP" = 1 ]; then
      [ "$type" = loop ] && [[ $name =~ ^loop[0-9]+$ ]] || hs_die "HS_TEST_LOOP=1 accepts only loop devices; $d is TYPE=${type:-?}"
      [ -n "$serial" ] || serial=$name   # loop devices have no serial: the test confirms their names
    else
      [ "$type" = disk ] || hs_die "$d is TYPE=${type:-?}, not a whole disk"
    fi
    [ "$tran" != usb ] || hs_die "$d is a USB disk (TRAN=usb): never a target"
    [ "$rm" != 1 ] || hs_die "$d is removable (RM=1): never a target"
    [[ $size =~ ^[0-9]+$ ]] || hs_die "$d has no readable size"
    [ "$size" -ge "$HS_MIN_DISK_BYTES" ] || hs_die "$d is $size bytes; at least $HS_MIN_DISK_BYTES (64 GiB) is required"
    [ -n "$serial" ] || hs_die "$d reports no serial number; the wipe needs one to confirm against"
    names+=("$d")
    serials+=("$serial")
    sizes+=("$size")
  done
  if [ "${#names[@]}" = 2 ]; then
    [ "${serials[0]}" != "${serials[1]}" ] || hs_die "both target disks report the same serial"
    local big=${sizes[0]} small=${sizes[1]}
    if [ "$small" -gt "$big" ]; then big=${sizes[1]}; small=${sizes[0]}; fi
    [ $(((big - small) * 100)) -le $((small * HS_MAX_SIZE_SKEW_PCT)) ] ||
      hs_die "the two target disks differ in size by more than ${HS_MAX_SIZE_SKEW_PCT}% (${sizes[0]} vs ${sizes[1]} bytes)"
  fi
  HS_TARGETS=("${names[@]}")
  HS_TARGET_SERIALS=("${serials[@]}")
  HS_TARGET_SIZES=("${sizes[@]}")
  hs_log "targets: $(hs_targets_desc)"
}

hs_is_listed() {
  local x=$1 y
  shift
  for y in "$@"; do [ "$x" = "$y" ] && return 0; done
  return 1
}

hs_targets_desc() {
  local i out=""
  for i in "${!HS_TARGETS[@]}"; do out="$out${out:+, }${HS_TARGETS[$i]} (serial ${HS_TARGET_SERIALS[$i]}, ${HS_TARGET_SIZES[$i]} bytes)"; done
  printf '%s' "$out"
}

# hs_min_size: the smallest target's size in bytes.
hs_min_size() {
  local s m=""
  for s in "${HS_TARGET_SIZES[@]}"; do if [ -z "$m" ] || [ "$s" -lt "$m" ]; then m=$s; fi; done
  printf '%s' "$m"
}

# hs_dev_on_targets DEV: true when DEV (a /dev path or kernel name) is a target disk, one of its partitions,
# or a stacked device (md, dm, loop with slaves) built on one.
hs_dev_on_targets() {
  local dev=$1 name t t2 s sys depth=${2:-0} n
  [ "$depth" -lt 8 ] || return 1
  case $dev in /dev/*) if [ -e "$dev" ] && [ "$HS_DRY_RUN" != 1 ]; then dev=$(readlink -f "$dev"); fi ;; esac
  name=${dev#/dev/}
  name=${name##*/}
  [ -n "$name" ] || return 1
  for t in "${HS_TARGETS[@]}"; do
    [ "$name" = "${t#/dev/}" ] && return 0
    for n in 1 2 3 4 5 6 7 8 9; do t2=$(hs_part "$t" "$n"); [ "$name" = "${t2#/dev/}" ] && return 0; done
  done
  sys=$(hs_sysfs)
  if [ -d "$sys/class/block/$name/slaves" ]; then
    for s in "$sys/class/block/$name/slaves"/*; do
      [ -e "$s" ] || continue
      if hs_dev_on_targets "${s##*/}" $((depth + 1)); then return 0; fi
    done
  fi
  return 1
}

# hs_target_partlabels DISK: the GPT partition labels on DISK, one per line (empty labels as empty lines). Reads
# the partition table itself (blkid -p), so it works without udev; HS_LSBLK_FILE lines NAME="<disk>N" with a
# PARTLABEL="..." stand in for it in dry-run tests.
hs_target_partlabels() {
  local name=${1#/dev/} f p line
  f=$(hs_input HS_LSBLK_FILE "")
  if [ -n "$f" ]; then
    grep -E "^NAME=\"${name}p?[0-9]+\"" "$f" | while IFS= read -r line; do printf '%s\n' "$(hs_kv "$line" PARTLABEL)"; done
    return 0
  fi
  for p in "$(hs_sysfs)/block/$name/$name"*; do
    [ -e "$p/partition" ] || continue
    blkid -p -s PART_ENTRY_NAME -o value "/dev/${p##*/}" 2>/dev/null || printf '\n'
  done
}

# hs_guard_existing_install REINSTALL: refuse targets that already hold a Home Sandbox install (partition labels
# hs-esp, hs-root or hs-pool) unless REINSTALL is 1 (host.yaml `reinstall: true` or --reinstall). An installer ISO
# that stays attached, or that a firmware boot-order reset boots again months later, must never erase the host it
# installed (P1-3).
hs_guard_existing_install() {
  local reinstall=$1 d found
  for d in "${HS_TARGETS[@]}"; do
    found=$(hs_target_partlabels "$d" | grep -xE 'hs-(esp|root|pool)' | sort -u | paste -sd, - || true)
    [ -n "$found" ] || continue
    if [ "$reinstall" = 1 ]; then
      hs_warn "$d already holds a Home Sandbox install (partition labels $found): replacing it (reinstall requested)"
      continue
    fi
    hs_die "$d already holds a Home Sandbox install (partition labels $found): refusing to wipe it unless host.yaml says reinstall: true or --reinstall is given"
  done
  return 0
}

# hs_guard_holders: refuse targets (or their partitions) held by a device-mapper device (LVM, dm-crypt, multipath):
# teardown stops md arrays, never someone's dm stack, and mkfs / mdadm would fail half-way after the wipe (M7).
hs_guard_holders() {
  local sys d name h held
  sys=$(hs_sysfs)
  for d in "${HS_TARGETS[@]}"; do
    name=${d#/dev/}
    for h in "$sys/block/$name/holders/"* "$sys/block/$name/$name"*/holders/*; do
      [ -e "$h" ] || continue
      case ${h##*/} in
        dm-*)
          held=${h%/holders/*}
          hs_die "${held##*/} (on target $d) is held by the device-mapper device ${h##*/} (LVM / dm-crypt / multipath): deactivate it first (vgchange -an, cryptsetup close, dmsetup remove)"
          ;;
      esac
    done
  done
  return 0
}

# hs_guard_named_arrays: /dev/md/hs-boot and /dev/md/hs-root must be free (or built on the targets, which teardown
# stops): an array of that name on another disk would make mdadm --create fail after the wipe.
hs_guard_named_arrays() {
  local a dev
  for a in /dev/md/hs-boot /dev/md/hs-root; do
    [ -e "$a" ] || continue
    dev=$(readlink -f "$a")
    if hs_dev_on_targets "$dev"; then continue; fi
    hs_die "$a ($dev) is an array on a disk that is not a target: stop it first (mdadm --stop $a)"
  done
  return 0
}

# hs_install_sh_repo FILE: the release repository (OWNER/REPO) stamped into an installer/host/install.sh by
# scripts/build-release.sh --release-repo; prints nothing for an unstamped one (the tree's: DEFAULT_RELEASE_REPO='').
hs_install_sh_repo() {
  sed -n "s/^DEFAULT_RELEASE_REPO='\([A-Za-z0-9][A-Za-z0-9-]\{0,38\}\/[A-Za-z0-9._-]\{1,100\}\)'.*/\1/p" "$1" 2>/dev/null | head -n 1
}

# hs_unescape_mount PATH: decode \040-style escapes of /proc/self/mountinfo.
hs_unescape_mount() { printf '%b' "$1"; }

# hs_guard_live_root: refuse unless / is a RAM root (overlay/tmpfs) of a live system, and nothing on the
# targets is mounted (the live medium at /cdrom and / included) or used as swap.
hs_guard_live_root() {
  local line rest mp fstype src root_fstype="" cmdline
  while IFS= read -r line; do
    mp=$(hs_unescape_mount "$(printf '%s' "$line" | awk '{print $5}')")
    rest=${line#* - }
    fstype=${rest%% *}
    rest=${rest#* }
    src=${rest%% *}
    if [ "$mp" = / ]; then root_fstype=$fstype; fi
    case $src in
      /dev/*)
        if hs_dev_on_targets "$src"; then
          case $mp in
            /) hs_die "$src (on a target disk) backs the running root /" ;;
            /cdrom) hs_die "$src (on a target disk) is the live medium (/cdrom)" ;;
            *) hs_die "$src (on a target disk) is mounted at $mp" ;;
          esac
        fi
        ;;
    esac
  done < <(hs_mountinfo)
  while IFS= read -r line; do
    src=${line%%[[:space:]]*}
    case $src in
      /dev/*) if hs_dev_on_targets "$src"; then hs_die "$src (on a target disk) is in use as swap"; fi ;;
    esac
  done < <(hs_swaps | tail -n +2)
  if [ "$HS_TEST_LOOP" = 1 ]; then
    hs_warn "HS_TEST_LOOP=1: live-root check skipped (loop-device targets only)"
    return 0
  fi
  case $root_fstype in
    overlay | tmpfs | rootfs | ramfs) ;;
    *) hs_die "/ is '${root_fstype:-unknown}', not a live RAM root (overlay/tmpfs). Boot the live system first (launch-kexec-live.sh or the installer ISO)" ;;
  esac
  # Live evidence: boot=casper on the kernel command line, or casper's own /run/.casper-boot marker.
  cmdline=$(hs_cmdline)
  if [[ " $cmdline " != *" boot=casper "* ]] && [ ! -e "$(hs_casper_marker)" ]; then
    hs_die "neither boot=casper on the kernel command line nor /run/.casper-boot: this is not the Ubuntu live environment"
  fi
  hs_log "live root guard passed: / is $root_fstype, nothing on the targets is mounted or swapped"
}

# hs_norm_serials LIST: comma/space separated serials, sorted, comma-joined (empty entries dropped).
hs_norm_serials() { printf '%s\n' "$1" | tr -s ', ' '\n' | sed '/^$/d' | sort | paste -sd, -; }

# hs_confirm: the wipe ack (HS_WIPE_ACK=1) plus the targets' serials (HS_CONFIRM_SERIALS), as flags, or typed
# on a terminal. A terminal without the ack flag must type the serials (the typed serials are the ack).
hs_confirm() {
  local got want typed
  want=$(hs_norm_serials "${HS_TARGET_SERIALS[*]}")
  if [ -z "${HS_CONFIRM_SERIALS:-}" ] || [ "${HS_WIPE_ACK:-0}" != 1 ]; then
    if [ -t 0 ] && [ -t 2 ] && [ "$HS_DRY_RUN" != 1 ]; then
      printf 'This ERASES EVERYTHING on: %s\nType the serial(s), comma-separated, to continue: ' "$(hs_targets_desc)" >&2
      IFS= read -r typed || typed=""
      HS_CONFIRM_SERIALS=$typed
      HS_WIPE_ACK=1
    elif [ "${HS_WIPE_ACK:-0}" != 1 ]; then
      hs_die "missing --i-understand-this-wipes-target-disks (or --yes-wipe-disk)"
    else
      hs_die "no confirmation: pass --confirm-serials SERIAL[,SERIAL] (or run on a terminal)"
    fi
  fi
  got=$(hs_norm_serials "$HS_CONFIRM_SERIALS")
  [ -n "$got" ] && [ "$got" = "$want" ] || hs_die "the confirmed serials do not match the target disks"
  hs_log "wipe confirmed for ${HS_TARGETS[*]}"
}

# hs_root_mib DISK_BYTES: clamp(20 % of the disk, 32 GiB, 128 GiB) in MiB.
hs_root_mib() {
  local mib=$(($1 * 20 / 104857600))
  [ "$mib" -ge "$HS_ROOT_MIN_MIB" ] || mib=$HS_ROOT_MIN_MIB
  [ "$mib" -le "$HS_ROOT_MAX_MIB" ] || mib=$HS_ROOT_MAX_MIB
  printf '%s' "$mib"
}

# hs_partition_plan DISK_BYTES [SECTOR_BYTES]: print "pN START_LBA END_LBA BYTES" for the 4 partitions,
# matching what sgdisk does with 1 MiB alignment and "0" (= last usable sector) as the end of p4. The root
# size comes from the smallest target (HS_PLAN_ROOT_MIB, else from DISK_BYTES).
hs_partition_plan() {
  local disk_bytes=$1 sector=${2:-512} total last_usable align start end i mib root
  root=${HS_PLAN_ROOT_MIB:-$(hs_root_mib "$disk_bytes")}
  local -a sizes=("$HS_ESP_MIB" "$HS_BOOT_MIB" "$root")
  total=$((disk_bytes / sector))
  last_usable=$((total - 1 - 16384 / sector - 1))
  align=$((HS_ALIGN_MIB * 1048576 / sector))
  start=$align
  for i in 1 2 3; do
    mib=${sizes[$((i - 1))]}
    end=$((start + mib * 1048576 / sector - 1))
    printf 'p%s %s %s %s\n' "$i" "$start" "$end" $(((end - start + 1) * sector))
    start=$(((end + 1 + align - 1) / align * align))
  done
  end=$last_usable
  [ "$end" -gt "$start" ] || return 1
  printf 'p4 %s %s %s\n' "$start" "$end" $(((end - start + 1) * sector))
}

hs_pool_part_bytes() { hs_partition_plan "$@" | awk '$1=="p4"{print $4}'; }

hs_require_tools() {
  local t missing=()
  for t in "$@"; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
  [ "${#missing[@]}" -eq 0 ] || hs_die "missing tools: ${missing[*]}"
}

# hs_find_versions_env [EXPLICIT]: the pinned-inputs file (ISO_*, UBUNTU_*, TAILSCALE_*). An explicit path wins,
# then $HS_VERSIONS_ENV, the repo's provision/versions.env, and the copy beside the installer on the ISO / in a
# release (versions.env at the bundle root).
hs_find_versions_env() {
  local root c
  if [ -n "${1:-}" ]; then
    [ -f "$1" ] || hs_die "versions env $1 does not exist"
    printf '%s' "$1"
    return 0
  fi
  root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
  for c in "${HS_VERSIONS_ENV:-}" "$root/provision/versions.env" "$root/versions.env"; do
    if [ -n "$c" ] && [ -f "$c" ]; then printf '%s' "$c"; return 0; fi
  done
  hs_die "no versions.env found (pass --versions-env FILE)"
}

# hs_load_versions FILE: source the pins, then check the ones every caller needs.
hs_load_versions() {
  # shellcheck source=/dev/null
  . "$1"
  [[ ${ISO_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || hs_die "$1: ISO_SHA256 is not a sha256"
  [[ ${ISO_BYTES:-} =~ ^[0-9]+$ ]] || hs_die "$1: ISO_BYTES is not a size"
  [ -n "${ISO_URL:-}" ] && [ -n "${ISO_NAME:-}" ] || hs_die "$1: ISO_URL / ISO_NAME missing"
}
