#!/bin/bash
# installer/baremetal: wipe-and-install.sh guards, layouts (single / dual disk), the dry-run plan, hs_part, hs_run_disk,
# the first-boot handoff, the ISO's unattended hook and build-iso.sh's grub patch. No root, no disk is touched:
# lsblk / mountinfo / cmdline / swaps / sysfs come from fixtures (honoured only in dry-run).
# shellcheck disable=SC2030,SC2031  # subshells source the scripts on purpose
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
B=$REPO/installer/baremetal
W=$B/wipe-and-install.sh
GIB=1073741824
TB2=2000398934016

mkdir -p "$T_TMP/sys/class/block" "$T_TMP/sys/block" "$T_TMP/keys" "$T_TMP/bin"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYONLY op@example.com" >"$T_TMP/keys/ak"

disk() { printf 'NAME="%s" TYPE="%s" TRAN="%s" RM="%s" HOTPLUG="0" SIZE="%s" MODEL="m" SERIAL="%s"\n' "$@"; }
live_mountinfo() {
  cat <<'MI'
22 1 0:21 / / rw,relatime - overlay /cow rw,lowerdir=/rofs,upperdir=/cow/upper
23 22 7:0 / /rofs ro - squashfs /dev/loop0 ro
24 22 7:1 / /cdrom ro - iso9660 /dev/loop1 ro
25 22 0:5 / /dev rw - devtmpfs udev rw
MI
}
setup() {
  # setup [mountinfo_fn] [cmdline]; disks go to $T_TMP/lsblk.out via disk() calls by the caller
  "${1:-live_mountinfo}" >"$T_TMP/mountinfo"
  printf '%s\n' "${2:-BOOT_IMAGE=/casper/hwe-vmlinuz boot=casper ip=dhcp}" >"$T_TMP/cmdline"
  printf 'Filename\tType\tSize\tUsed\tPriority\n' >"$T_TMP/swaps"
}
# A release-stamped install.sh (scripts/build-release.sh --release-repo); the tree's own is unstamped.
sed "s|^DEFAULT_RELEASE_REPO=''|DEFAULT_RELEASE_REPO='example-org/home-sandbox'|" "$REPO/installer/host/install.sh" >"$T_TMP/install-stamped.sh"
wipe() {
  HS_INSTALL_SH=${ISH:-$T_TMP/install-stamped.sh} HS_LSBLK_FILE="$T_TMP/lsblk.out" HS_MOUNTINFO="$T_TMP/mountinfo" HS_CMDLINE="$T_TMP/cmdline" HS_SWAPS="$T_TMP/swaps" \
    HS_SYSFS="$T_TMP/sys" HS_CASPER_MARKER="${MARKER:-$T_TMP/no-casper-marker}" HS_DRY_SHOW=1 \
    bash "$W" --target "$T_TMP/target" "$@" </dev/null 2>&1
}

echo "-- hs_part / hs_run_disk"
(
  # shellcheck source=../../installer/baremetal/lib/common.sh
  HS_SOURCE_ONLY=1 . "$B/lib/common.sh"
  assert_eq "$(hs_part /dev/nvme0n1 1)" /dev/nvme0n1p1 "nvme0n1 -> nvme0n1p1"
  assert_eq "$(hs_part /dev/vda 1)" /dev/vda1 "vda -> vda1"
  assert_eq "$(hs_part /dev/sda 4)" /dev/sda4 "sda -> sda4"
  assert_eq "$(hs_part /dev/loop7 2)" /dev/loop7p2 "loop7 -> loop7p2"
  assert_eq "$(hs_part /dev/mmcblk0 3)" /dev/mmcblk0p3 "mmcblk0 -> mmcblk0p3"
  assert_eq "$(hs_root_mib $((64 * GIB)))" 32768 "root clamps up to 32 GiB on a 64 GiB disk"
  assert_eq "$(hs_root_mib $((500 * GIB)))" 102400 "root is 20 % of a 500 GiB disk"
  assert_eq "$(hs_root_mib "$TB2")" 131072 "root clamps down to 128 GiB on 2 TB"
  HS_TARGETS=(/dev/vda) HS_DRY_RUN=1
  for p in /dev/vda /dev/vda1 /dev/vda4 /dev/md/hs-boot /dev/md/hs-root of=/dev/zero; do
    out=$( (hs_run_disk wipefs "$p") 2>&1); assert_rc $? 0 "hs_run_disk allows $p"
  done
  for p in /dev/sda /dev/vdb1 /dev/vda10 /dev/vdaa of=/dev/sda /dev/md0 /dev/md1 /dev/md2 /dev/md/other /dev/nvme0n1; do
    out=$( (hs_run_disk wipefs "$p") 2>&1); assert_rc $? 1 "hs_run_disk refuses $p"
    assert_contains "$out" "refusing to touch" "... with the reason ($p)"
  done
  HS_TARGETS=()
  out=$( (hs_run_disk wipefs /dev/vda) 2>&1); assert_rc $? 1 "hs_run_disk refuses everything without approved targets"
  t_done >/dev/null; exit "$T_FAILS"
) || T_FAILS=$((T_FAILS + 1))

echo "-- single disk (VirtIO, 100 GiB), dry run"
setup
disk vda disk virtio 0 $((100 * GIB)) VSER0 >"$T_TMP/lsblk.out"
disk sr0 rom sata 1 $((4 * GIB)) CD0 >>"$T_TMP/lsblk.out"
ACK1=(--dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --i-understand-this-wipes-target-disks --confirm-serials VSER0)
out=$(wipe "${ACK1[@]}" --hostname lab1 --admin-cidr 192.0.2.0/24); rc=$?
assert_rc "$rc" 0 "single-disk dry run succeeds"
[ "$rc" = 0 ] || tail -n 15 <<<"$out" | sed 's/^/    | /'
assert_contains "$out" "layout: single-disk" "single-disk layout chosen"
assert_contains "$out" "root 32768 MiB" "root = clamp(20 %, 32 GiB, 128 GiB) = 32 GiB on 100 GiB"
assert_contains "$out" "DRY-RUN: sgdisk --clear -n 1:0:+1024M -t 1:EF00 -c 1:hs-esp -n 2:0:+2048M -t 2:8300 -c 2:hs-boot -n 3:0:+32768M -t 3:8300 -c 3:hs-root -n 4:0:0 -t 4:8300 -c 4:hs-pool /dev/vda" "single-disk GPT"
assert_contains "$out" "DRY-RUN: mkfs.vfat -F 32 -n ESP0 /dev/vda1" "ESP on vda1"
assert_contains "$out" "DRY-RUN: mkfs.ext4 -F -q -L hs-boot /dev/vda2" "/boot ext4 on vda2"
assert_contains "$out" "DRY-RUN: mkfs.ext4 -F -q -L hs-root /dev/vda3" "/ ext4 on vda3"
assert_contains "$out" "DRY-RUN: mkfs.btrfs -f -q -L sandbox-pool /dev/vda4" "single-device Btrfs pool"
assert_not_contains "$out" "mdadm --create" "no RAID on one disk"
assert_not_contains "$out" "raid0" "no raid0 on one disk"
assert_contains "$out" "compress=zstd:3\\,discard=async\\,noatime\\,space_cache=v2" "pool mount options"
for sv in @bases @oci-cache @vms @snapshots-cold @tmp; do assert_contains "$out" "btrfs subvolume create $T_TMP/target/srv/sandbox/$sv" "subvolume $sv"; done
assert_contains "$out" "DRY-RUN: dd if=/dev/zero of=/dev/vda4 bs=1M count=4" "partition edges zeroed"
assert_contains "$out" "  | --btrfs-subvols" "first boot: --btrfs-subvols"
assert_contains "$out" "  | /srv/sandbox" "first boot: --pool /srv/sandbox"
assert_contains "$out" "  | direct-nat" "first boot: default egress direct-nat"
assert_contains "$out" "  | base,dev" "first boot: default bases"
assert_contains "$out" "home-sandbox-firstboot.service $T_TMP/target/etc/systemd/system/home-sandbox-firstboot.service" "first-boot unit installed"
assert_contains "$out" "multi-user.target.wants/home-sandbox-firstboot.service" "first-boot unit enabled"
assert_not_contains "$out" "home-sandbox-esp-sync" "no ESP sync on one disk"
assert_contains "$out" "127.0.1.1 lab1" "hostname from --hostname"
assert_contains "$out" "ip saddr 192.0.2.0/24 accept" "--admin-cidr renders the admin ACL"
assert_contains "$out" "multi-user.target.wants/home-sandbox-admin-acl.service" "admin ACL unit enabled"
assert_match "$out" "grub-install .*--efi-directory=/boot/efi .*--uefi-secure-boot --no-nvram" "grub on the ESP"
assert_not_contains "$out" "hs-esp1" "one ESP only"
assert_not_contains "$out" "sr0" "the CD-ROM is never touched"
assert_contains "$out" "linux-generic-hwe-24.04" "HWE kernel installed"
pk=$(grep 'apt-get install -y -qq -o' <<<"$out")
assert_not_contains "$pk " " mdadm " "no mdadm package on one disk"
assert_not_contains "$pk " " wireguard-tools " "no wireguard-tools with direct-nat"

echo "-- dual disk (NVMe, 2 TB), dry run"
disk nvme0n1 disk nvme 0 "$TB2" NSER0 >"$T_TMP/lsblk.out"
disk nvme1n1 disk nvme 0 "$TB2" NSER1 >>"$T_TMP/lsblk.out"
# shellcheck disable=SC2054  # --confirm-serials takes a comma list
ACK2=(--dry-run --target-disk /dev/nvme0n1 --target-disk /dev/nvme1n1 --ssh-pubkey-file "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials NSER1,NSER0)
out=$(wipe "${ACK2[@]}" --bases base,dev,docker --with-oci-cache); assert_rc $? 1 "--with-oci-cache refused before any wipe"
assert_contains "$out" "oci_cache: not available" "says why"
assert_not_contains "$out" "DRY-RUN: wipefs" "nothing wiped"
out=$(wipe "${ACK2[@]}" --bases base,dev,docker); rc=$?
assert_rc "$rc" 0 "dual-disk dry run succeeds (aliases --target-disk / --ssh-pubkey-file / --yes-wipe-disk)"
[ "$rc" = 0 ] || tail -n 15 <<<"$out" | sed 's/^/    | /'
assert_contains "$out" "wipe confirmed for /dev/nvme0n1 /dev/nvme1n1" "serials confirmed in any order"
assert_contains "$out" "layout: dual-disk" "dual-disk layout chosen"
assert_contains "$out" "-n 3:0:+131072M -t 3:FD00 -c 3:hs-root -n 4:0:0 -t 4:8300 -c 4:hs-pool /dev/nvme0n1" "GPT nvme0n1 (root 128 GiB, RAID type)"
assert_contains "$out" "-t 2:FD00 -c 2:hs-boot" "p2 RAID type"
assert_contains "$out" "-c 4:hs-pool /dev/nvme1n1" "GPT nvme1n1"
assert_contains "$out" "DRY-RUN: mdadm --create /dev/md/hs-boot --run --level=1 --raid-devices=2 --metadata=1.0 --name=hs-boot /dev/nvme0n1p2 /dev/nvme1n1p2" "named array hs-boot: RAID-1 metadata 1.0 (M7)"
assert_contains "$out" "DRY-RUN: mdadm --create /dev/md/hs-root --run --level=1 --raid-devices=2 --metadata=1.2 --bitmap=internal --name=hs-root /dev/nvme0n1p3 /dev/nvme1n1p3" "named array hs-root: RAID-1 metadata 1.2 (M7)"
assert_contains "$out" "DRY-RUN: mkfs.ext4 -F -q -L hs-root /dev/md/hs-root" "/ on /dev/md/hs-root"
assert_not_contains "$out" "/dev/md0" "never /dev/md0"
assert_not_contains "$out" "/dev/md1" "never /dev/md1"
assert_contains "$out" "DRY-RUN: mkfs.btrfs -f -q -L sandbox-pool -d raid0 -m raid1 /dev/nvme0n1p4 /dev/nvme1n1p4" "Btrfs -d raid0 -m raid1"
assert_contains "$out" "mkfs.vfat -F 32 -n ESP0 /dev/nvme0n1p1" "ESP0"
assert_contains "$out" "mkfs.vfat -F 32 -n ESP1 /dev/nvme1n1p1" "ESP1"
assert_contains "$out" "UUID=DRYRUN-UUID-hs-root / ext4" "fstab / on hs-root"
assert_contains "$out" "UUID=DRYRUN-UUID-hs-boot /boot ext4" "fstab /boot on hs-boot"
assert_contains "$out" "DRY-RUN: write $T_TMP/target/etc/home-sandbox/esp-partuuids (mode 0644):" "installed ESP PARTUUIDs recorded (P2-6)"
assert_contains "$out" "  | DRYRUN-PARTUUID-nvme0n1p1" "... ESP0's"
assert_contains "$out" "  | DRYRUN-PARTUUID-nvme1n1p1" "... ESP1's"
assert_contains "$out" "UUID=DRYRUN-UUID-nvme0n1p4 /srv/sandbox btrfs" "fstab pool"
assert_contains "$out" "home-sandbox-esp-sync $T_TMP/target/usr/local/sbin/home-sandbox-esp-sync" "ESP sync installed"
assert_contains "$out" "timers.target.wants/home-sandbox-esp-sync.timer" "ESP sync timer enabled"
assert_contains "$out" "--efi-directory=/run/hs-esp1" "grub on ESP1 too"
assert_contains "$out" "  | base,dev,docker" "first boot: bases"
assert_not_contains "$out" "  | --with-oci-cache" "first boot: no --with-oci-cache"
pk=$(grep 'apt-get install -y -qq -o' <<<"$out")
assert_contains "$pk " " mdadm " "mdadm package on two disks"
for sv in @bases @oci-cache @vms @snapshots-cold @tmp; do assert_contains "$out" "srv/sandbox/$sv" "subvolume $sv"; done

echo "-- dual disk sizes"
disk sda disk sata 0 $((300 * GIB)) S0 >"$T_TMP/lsblk.out"
disk sdb disk sata 0 $((280 * GIB)) S1 >>"$T_TMP/lsblk.out"
out=$(wipe --dry-run --disks /dev/sda,/dev/sdb --authorized-keys "$T_TMP/keys/ak" --i-understand-this-wipes-target-disks --confirm-serials S0,S1)
assert_rc $? 0 "SATA disks within 10 % are accepted"
assert_contains "$out" "root $(((280 * 1024) * 20 / 100)) MiB" "root sized from the smaller disk (20 % of 280 GiB)"
assert_contains "$out" "/dev/sda3 /dev/sdb3" "md1 on sda3 + sdb3"
disk sdb disk sata 0 $((800 * GIB)) S1 >"$T_TMP/lsblk.b"
disk sda disk sata 0 $((1000 * GIB)) S0 >"$T_TMP/lsblk.out"; cat "$T_TMP/lsblk.b" >>"$T_TMP/lsblk.out"
out=$(wipe --dry-run --disks /dev/sda,/dev/sdb --authorized-keys "$T_TMP/keys/ak" --i-understand-this-wipes-target-disks --confirm-serials S0,S1)
assert_rc $? 1 "disks differing by > 10 % are refused"
assert_contains "$out" "differ in size by more than 10%" "says why"

echo "-- refusals (each exits 1 before anything is touched)"
std1() { disk vda disk virtio 0 $((100 * GIB)) VSER0 >"$T_TMP/lsblk.out"; }
refuse() {
  # refuse LABEL EXPECTED_TEXT ARGS...
  local label=$1 want=$2 out rc
  shift 2
  out=$(wipe "$@"); rc=$?
  assert_rc "$rc" 1 "refused: $label"
  assert_contains "$out" "$want" "... $label: says why"
  assert_not_contains "$out" "DRY-RUN: sgdisk" "... $label: nothing partitioned"
  assert_not_contains "$out" "DRY-RUN: wipefs" "... $label: nothing wiped"
}
setup; std1
refuse "no wipe flag" "missing --i-understand-this-wipes-target-disks" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --confirm-serials VSER0
refuse "no serials (no terminal)" "no confirmation" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --i-understand-this-wipes-target-disks
refuse "wrong serial" "do not match the target disks" "${ACK1[@]:0:5}" --i-understand-this-wipes-target-disks --confirm-serials OTHER
refuse "a subset of serials" "do not match the target disks" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials VSER0,EXTRA
refuse "no authorized_keys" "--authorized-keys" --dry-run --disks /dev/vda --yes-wipe-disk --confirm-serials VSER0
refuse "a disk that does not exist" "does not exist" --dry-run --disks /dev/vdz --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials VSER0
disk vda1 part virtio 0 $((100 * GIB)) VSER0P1 >>"$T_TMP/lsblk.out"
refuse "a partition path" "not a whole disk" --dry-run --disks /dev/vda1 --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials VSER0
refuse "three disks" "1 or 2" --dry-run --disks /dev/vda,/dev/vdb,/dev/vdc --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials A,B,C
disk sdc disk usb 0 $((100 * GIB)) USB0 >"$T_TMP/lsblk.out"
refuse "a USB disk" "USB disk" --dry-run --disks /dev/sdc --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials USB0
disk sdc disk sata 1 $((100 * GIB)) RM0 >"$T_TMP/lsblk.out"
refuse "a removable disk" "removable" --dry-run --disks /dev/sdc --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials RM0
disk vda part virtio 0 $((100 * GIB)) P0 >"$T_TMP/lsblk.out"
refuse "a non-disk device" "not a whole disk" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials P0
disk vda disk virtio 0 $((63 * GIB)) SMALL >"$T_TMP/lsblk.out"
refuse "a disk under 64 GiB" "at least 68719476736" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials SMALL
disk vda disk virtio 0 $((100 * GIB)) "" >"$T_TMP/lsblk.out"
refuse "a disk without a serial" "no serial" --dry-run --disks /dev/vda --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials X
disk vda disk virtio 0 $((100 * GIB)) SAME >"$T_TMP/lsblk.out"; disk vdb disk virtio 0 $((100 * GIB)) SAME >>"$T_TMP/lsblk.out"
refuse "two disks with one serial" "same serial" --dry-run --disks /dev/vda,/dev/vdb --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials SAME
std1
refuse "the same disk twice" "named twice" --dry-run --disks /dev/vda,/dev/vda --authorized-keys "$T_TMP/keys/ak" --yes-wipe-disk --confirm-serials VSER0
mounted() { live_mountinfo; echo '40 22 252:2 / /mnt rw - ext4 /dev/vda2 rw'; }
setup mounted; std1
refuse "a mounted target partition" "is mounted at /mnt" "${ACK1[@]}"
cdrom_on_target() { echo '22 1 0:21 / / rw - overlay /cow rw'; echo '24 22 252:1 / /cdrom ro - iso9660 /dev/vda1 ro'; }
setup cdrom_on_target; std1
refuse "the live medium on a target" "is the live medium (/cdrom)" "${ACK1[@]}"
installed() { echo '22 1 252:3 / / rw,relatime - ext4 /dev/vda3 rw'; }
setup installed; std1
refuse "the running root on a target" "backs the running root /" "${ACK1[@]}"
installed_other() { echo '22 1 259:3 / / rw,relatime - ext4 /dev/sdz3 rw'; }
setup installed_other; std1
refuse "an installed (non-live) root" "not a live RAM root" "${ACK1[@]}"
setup live_mountinfo "BOOT_IMAGE=/vmlinuz root=/dev/sdz3"; std1
refuse "no boot=casper and no casper marker" "not the Ubuntu live environment" "${ACK1[@]}"
: >"$T_TMP/casper-boot"
out=$(MARKER=$T_TMP/casper-boot wipe "${ACK1[@]}"); assert_rc $? 0 "the casper marker alone is live evidence (stock ISO grub)"
setup; std1
printf 'Filename\tType\tSize\tUsed\tPriority\n/dev/vda3 partition 8388604 0 -2\n' >"$T_TMP/swaps"
refuse "swap on a target" "in use as swap" "${ACK1[@]}"
md_mounted() { live_mountinfo; echo '41 22 9:127 / /mnt rw - ext4 /dev/md127 rw'; }
setup md_mounted; std1
mkdir -p "$T_TMP/sys/class/block/md127/slaves/vda2"
refuse "an array built on a target, mounted" "/dev/md127 (on a target disk) is mounted" "${ACK1[@]}"
rm -rf "$T_TMP/sys/class/block/md127"
setup; std1
refuse "--config-dir mixed with explicit settings" "not both" --dry-run --config-dir "$T_TMP" --disks /dev/vda
out=$(HS_TEST_LOOP=1 wipe "${ACK1[@]}"); assert_rc $? 1 "HS_TEST_LOOP=1 refuses a non-loop target"
assert_contains "$out" "accepts only loop devices" "... says so"
refuse "--target outside a dry run" "only for dry runs" --disks /dev/vda --authorized-keys "$T_TMP/keys/ak"
refuse "--reboot with --poweroff" "exclude each other" "${ACK1[@]}" --reboot --poweroff

echo "-- an existing install is only wiped on request (P1-3)"
setup; std1
printf 'NAME="vda1" TYPE="part" PARTLABEL="hs-esp"\nNAME="vda2" TYPE="part" PARTLABEL="hs-boot"\nNAME="vda3" TYPE="part" PARTLABEL="hs-root"\nNAME="vda4" TYPE="part" PARTLABEL="hs-pool"\n' >>"$T_TMP/lsblk.out"
refuse "a disk that already holds an install" "already holds a Home Sandbox install (partition labels hs-esp,hs-pool,hs-root)" "${ACK1[@]}"
out=$(wipe "${ACK1[@]}" --reinstall); rc=$?
assert_rc "$rc" 0 "--reinstall accepts it"
assert_contains "$out" "replacing it (reinstall requested)" "... and says so"
assert_contains "$out" "DRY-RUN: sgdisk --clear" "... and repartitions"
std1
printf 'NAME="vda1" TYPE="part" PARTLABEL="EFI system partition"\nNAME="vda2" TYPE="part" PARTLABEL=""\n' >>"$T_TMP/lsblk.out"
out=$(wipe "${ACK1[@]}"); assert_rc $? 0 "a disk with foreign partitions needs no --reinstall"
std1

echo "-- device-mapper holders (M7)"
mkdir -p "$T_TMP/sys/block/vda/vda3/holders/dm-0"
refuse "an LVM/dm holder on a target partition" "held by the device-mapper device dm-0" "${ACK1[@]}"
rm -rf "$T_TMP/sys/block/vda"
mkdir -p "$T_TMP/sys/block/vda/holders/dm-3"
refuse "a dm holder on the whole disk" "held by the device-mapper device dm-3" "${ACK1[@]}"
rm -rf "$T_TMP/sys/block/vda"
mkdir -p "$T_TMP/sys/block/vda/vda2/holders/md127"
out=$(wipe "${ACK1[@]}"); assert_rc $? 0 "an md holder is no refusal (teardown stops arrays on the targets)"
rm -rf "$T_TMP/sys/block/vda"

echo "-- offline_dir is checked before the wipe (P2-4)"
REL=$T_TMP/rel
refuse "offline_dir missing" "is not a directory in the live system" "${ACK1[@]}" --offline-dir "$REL"
mkdir -p "$REL"; echo data >"$REL/base.erofs"
refuse "offline_dir without SHA256SUMS" "has no SHA256SUMS" "${ACK1[@]}" --offline-dir "$REL"
(cd "$REL" && sha256sum base.erofs >SHA256SUMS)
echo tampered >"$REL/base.erofs"
refuse "offline_dir not matching its SHA256SUMS" "does not match its SHA256SUMS" "${ACK1[@]}" --offline-dir "$REL"
(cd "$REL" && sha256sum base.erofs >SHA256SUMS)
out=$(wipe "${ACK1[@]}" --offline-dir "$REL"); rc=$?
assert_rc "$rc" 0 "a verified offline_dir passes"
assert_contains "$out" "offline release $REL verified" "... checked in the guards"
assert_contains "$out" "  | /opt/home-sandbox/release" "... and handed to first boot"
pre=${out%%== stage: teardown*}
assert_contains "$pre" "offline release $REL verified" "... before the teardown stage"
refuse "a release_tag install.sh would refuse" "latest or vX.Y.Z" "${ACK1[@]}" --release-tag 0.1.0
refuse "a plain-http release_base_url" "https://" "${ACK1[@]}" --release-base-url http://mirror.example/r
refuse "a /25 subnet" "/16 to /24" "${ACK1[@]}" --subnet 10.200.0.0/25

echo "-- first boot needs a release source (P2-8)"
ISH=$REPO/installer/host/install.sh refuse "an unstamped install.sh without release_base_url / offline_dir" "names no release repository" "${ACK1[@]}"
out=$(ISH=$REPO/installer/host/install.sh wipe "${ACK1[@]}" --release-base-url https://releases.example/home-sandbox/v0.1.0); assert_rc $? 0 "... fine with --release-base-url"
out=$(ISH=$REPO/installer/host/install.sh wipe "${ACK1[@]}" --offline-dir "$REL"); assert_rc $? 0 "... fine with --offline-dir"
out=$(wipe "${ACK1[@]}"); assert_rc $? 0 "a stamped install.sh needs neither"
assert_contains "$out" "first boot takes the release from github.com/example-org/home-sandbox (latest)" "... and says where from"
ISH=$T_TMP/no-such-install.sh refuse "no install.sh at all" "first boot would have no installer" "${ACK1[@]}"

echo "-- --poweroff"
out=$(wipe "${ACK1[@]}" --poweroff); assert_rc $? 0 "--poweroff dry run"
assert_contains "$out" "DRY-RUN: systemctl poweroff" "powers off at the end"
assert_contains "$out" "remove the installer medium and any HSBXCFG medium" "... and says to remove the media"
assert_not_contains "$out" "systemctl reboot" "... never reboots"

echo "-- config dir + secrets never printed"
setup; std1
CFG=$T_TMP/cfg
mkdir -p "$CFG"; chmod 0700 "$CFG"
printf 'hostname: cfg-host\ndisks: [/dev/vda]\nconfirm_serials: [VSER0]\negress_profile: wireguard-killswitch\ntailscale_bind: true\n' >"$CFG/host.yaml"
cp "$T_TMP/keys/ak" "$CFG/authorized_keys"
K1=$(head -c 32 /dev/zero | tr '\0' '\1' | base64)
K2=$(head -c 32 /dev/zero | tr '\0' '\2' | base64)
( umask 077
  printf '[Interface]\nPrivateKey = %s\nAddress = 10.66.77.88/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$K1" "$K2" >"$CFG/wg.conf"
  printf 'tskey-%s-TSKEYMARKER0000\n' auth >"$CFG/tailscale-authkey" )
out=$(wipe --dry-run --config-dir "$CFG" --i-understand-this-wipes-target-disks); rc=$?
assert_rc "$rc" 0 "config dir: confirm_serials from host.yaml"
[ "$rc" = 0 ] || tail -n 10 <<<"$out" | sed 's/^/    | /'
assert_contains "$out" "  | wireguard-killswitch" "first boot: wireguard egress"
assert_contains "$out" "  | /etc/home-sandbox/wg.conf" "first boot: --wg-conf"
assert_contains "$out" "  | tailscale" "first boot: --bind tailscale"
assert_contains "$out" "/etc/home-sandbox/tailscale-authkey" "auth key staged for first boot"
assert_contains "$out" "wireguard-tools" "wireguard-tools installed"
assert_contains "$out" "would check http" "network preflight planned"
assert_not_contains "$out" "$K1" "WireGuard private key never printed"
assert_not_contains "$out" "TSKEYMARKER" "Tailscale auth key never printed"
out=$(wipe --dry-run --config-dir "$CFG" --i-understand-this-wipes-target-disks --confirm-serials OTHER)
assert_rc $? 1 "--confirm-serials that differs from host.yaml is refused"
chmod 0755 "$CFG"
out=$(wipe --dry-run --config-dir "$CFG" --i-understand-this-wipes-target-disks)
assert_rc $? 1 "a config dir with secrets that is not 0700 is refused"
assert_contains "$out" "must be 0700" "... says why"
chmod 0700 "$CFG"
printf 'hostname: x\n' >"$CFG/host.yaml"; rm -f "$CFG/wg.conf" "$CFG/tailscale-authkey"
out=$(wipe --dry-run --config-dir "$CFG" --i-understand-this-wipes-target-disks)
assert_rc $? 1 "a config without disks installs nothing"
assert_contains "$out" "no disks in the config" "... says why"

echo "-- first-boot script"
FB=$T_TMP/fb
mkdir -p "$FB/bin"
printf '#!/bin/sh\necho "install.sh $*" >>"%s/calls"\n' "$FB" >"$FB/install.sh"
printf '#!/bin/sh\necho "systemctl $*" >>"%s/calls"\n' "$FB" >"$FB/bin/systemctl"
printf '#!/bin/sh\necho "tailscale $*" >>"%s/calls"\n' "$FB" >"$FB/bin/tailscale"
chmod +x "$FB/bin/"*
printf -- '--yes\n--btrfs-subvols\n--pool\n/srv/sandbox\n' >"$FB/args"
echo "tskey-xx" >"$FB/authkey"
fb() { PATH="$FB/bin:$PATH" HS_FIRSTBOOT_ARGS=$FB/args HS_FIRSTBOOT_INSTALL=$FB/install.sh HS_FIRSTBOOT_DONE=$FB/state/done \
  HS_FIRSTBOOT_AUTHKEY=$FB/authkey bash "$B/files/home-sandbox-firstboot" 2>&1; }
out=$(fb); assert_rc $? 0 "first boot runs"
calls=$(cat "$FB/calls")
assert_contains "$calls" "install.sh --yes --btrfs-subvols --pool /srv/sandbox" "install.sh gets the staged arguments"
assert_contains "$calls" "tailscale up --auth-key=file:$FB/authkey" "joins Tailscale from the key file (never argv)"
assert_contains "$calls" "systemctl disable home-sandbox-firstboot.service" "disables itself"
[ -s "$FB/state/done" ] && t_ok "writes the done marker" || t_fail "no done marker"
[ ! -e "$FB/authkey" ] && t_ok "auth key removed after use" || t_fail "auth key left behind"
: >"$FB/calls"; out=$(fb)
assert_contains "$out" "already done" "a second boot does nothing"
assert_eq "$(cat "$FB/calls")" "" "... and runs nothing"
rm -rf "$FB/state"; printf -- '--pool\n/srv/sandbox;reboot\n' >"$FB/args"
out=$(fb); assert_rc $? 1 "an unexpected argument is refused"
grep -qx 'ConditionPathExists=!/var/lib/home-sandbox/firstboot.done' "$B/files/home-sandbox-firstboot.service" &&
  grep -qx 'RequiresMountsFor=/srv/sandbox' "$B/files/home-sandbox-firstboot.service" &&
  grep -qx 'ExecStart=/usr/local/sbin/home-sandbox-firstboot' "$B/files/home-sandbox-firstboot.service" &&
  t_ok "first-boot unit: once, after the pool, the staged script" || t_fail "first-boot unit"

echo "-- ISO unattended hook (never wipes without disks + serials)"
AB=$T_TMP/cdrom/home-sandbox
mkdir -p "$AB/installer/baremetal" "$T_TMP/abin"
ln -s "$B/lib" "$AB/installer/baremetal/lib"
printf '#!/bin/sh\necho "WIPE $*" >>"%s/wipe.calls"\n' "$T_TMP" >"$AB/installer/baremetal/wipe-and-install.sh"
chmod +x "$AB/installer/baremetal/wipe-and-install.sh"
printf '#!/bin/sh\nexit 2\n' >"$T_TMP/abin/blkid"; chmod +x "$T_TMP/abin/blkid"
printf 'BOOT_IMAGE=/casper/vmlinuz ds=nocloud;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0 hsbx.autoinstall=1 ---\n' >"$T_TMP/cmdline.opt-in"
printf 'BOOT_IMAGE=/casper/vmlinuz ds=nocloud;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0 hsbx.autoinstall=10 ---\n' >"$T_TMP/cmdline.default"
auto() { PATH="$T_TMP/abin:$PATH" HS_AUTO_BASE=$AB HS_AUTO_RUN=$T_TMP/arun HS_AUTO_TTYS=/dev/null \
  HS_AUTO_CMDLINE=${ACMD:-$T_TMP/cmdline.opt-in} HS_SBX_RENDER=$REPO/host/netns/sbx_render.py \
  bash "$B/files/home-sandbox-autoinstall" 2>&1; }
out=$(auto); assert_rc $? 0 "no config: exits cleanly"
assert_contains "$out" "nothing will be wiped" "no config: nothing wiped"
assert_contains "$out" "wipe-and-install.sh --disks" "no config: manual instructions"
[ ! -e "$T_TMP/wipe.calls" ] && t_ok "no config: wipe-and-install never called" || t_fail "wipe called without a config"
mkdir -p "$AB/config"
printf 'hostname: auto\n' >"$AB/config/host.yaml"; cp "$T_TMP/keys/ak" "$AB/config/authorized_keys"
out=$(auto)
assert_contains "$out" "names no disks" "config without disks: nothing wiped"
[ ! -e "$T_TMP/wipe.calls" ] && t_ok "config without disks: wipe never called" || t_fail "wipe called without disks"
printf 'hostname: auto\nbogus: 1\n' >"$AB/config/host.yaml"
out=$(auto); assert_rc $? 1 "invalid config: refused"
[ ! -e "$T_TMP/wipe.calls" ] && t_ok "invalid config: wipe never called" || t_fail "wipe called on an invalid config"
printf 'disks: [/dev/vda, /dev/vdb]\nconfirm_serials: [A1, B2]\n' >"$AB/config/host.yaml"
for c in default missing; do
  rm -rf "$T_TMP/arun"
  out=$(ACMD=$T_TMP/cmdline.$c auto); assert_rc $? 0 "default boot entry ($c cmdline), config with disks + serials: exits cleanly"
  assert_contains "$out" "booted without hsbx.autoinstall=1" "... says it is not the unattended entry"
  assert_contains "$out" "Home Sandbox Unattended Install (WIPES TARGET DISKS)" "... names the entry that installs"
  [ ! -e "$T_TMP/wipe.calls" ] && t_ok "default boot entry ($c): wipe never called (P1-3)" || t_fail "wipe called without hsbx.autoinstall=1"
  [ ! -e "$T_TMP/arun/config" ] && t_ok "default boot entry ($c): no config read" || t_fail "config read without the opt-in"
done
out=$(auto); assert_rc $? 0 "unattended entry, config with disks + serials: installs"
calls=$(cat "$T_TMP/wipe.calls")
assert_contains "$calls" "--i-understand-this-wipes-target-disks --confirm-serials A1,B2 --poweroff" "wipe gets the config's serials and powers off"
assert_not_contains "$calls" "--reboot" "... never reboots into the ISO again"
assert_contains "$out" "Remove the installer medium and the HSBXCFG medium" "says to remove the media"
assert_eq "$(mode_of "$T_TMP/arun/config")" 700 "config copied to a 0700 directory"

echo "-- build-iso.sh"
out=$(bash "$B/build-iso.sh" --version v0.1.0 --out "$T_TMP/iso" --dry-run 2>&1); assert_rc $? 0 "build-iso --dry-run"
assert_contains "$out" "home-sandbox-baremetal-v0.1.0-amd64.iso" "ISO name"
assert_contains "$out" "-boot_image any replay" "UEFI + BIOS boot replayed from the pinned ISO"
out=$(bash "$B/build-iso.sh" --out "$T_TMP/iso" --dry-run 2>&1); assert_rc $? 1 "build-iso needs --version"
assert_contains "$(bash "$B/build-iso.sh" --version v0.1.0 --out "$T_TMP/iso" --dry-run 2>&1)" "is unstamped (no release repository)" "build-iso warns about the tree's unstamped install.sh"
out=$(bash "$B/build-iso.sh" --version v0.1.0 --out "$T_TMP/iso" --install-sh "$T_TMP/install-stamped.sh" --dry-run 2>&1); assert_rc $? 0 "build-iso --install-sh"
assert_contains "$out" "release repository example-org/home-sandbox (stamped)" "... carries the stamped install.sh"
out=$(bash "$B/build-iso.sh" --version v0.1.0 --out "$T_TMP/iso" --install-sh "$T_TMP/none.sh" --dry-run 2>&1); assert_rc $? 1 "build-iso --install-sh refuses a missing file"
out=$(bash "$B/build-iso.sh" --version v0.1.0 --out "$T_TMP/iso" --install-sh "$T_TMP/keys/ak" --dry-run 2>&1); assert_rc $? 1 "build-iso --install-sh refuses a file that is not install.sh"
cat >"$T_TMP/grub.cfg" <<'G'
set timeout=30
menuentry "Try or Install Ubuntu Server" {
	set gfxpayload=keep
	linux	/casper/vmlinuz  ---
	initrd	/casper/initrd
}
menuentry "Ubuntu Server with the HWE kernel" {
	set gfxpayload=keep
	linux	/casper/hwe-vmlinuz  ---
	initrd	/casper/hwe-initrd
}
G
out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_patch "$2" "$3"' _ "$B/build-iso.sh" "$T_TMP/grub.cfg" "$T_TMP/grub.out" 2>&1); assert_rc $? 0 "grub_patch"
g=$(cat "$T_TMP/grub.out")
assert_contains "$g" 'linux	/casper/vmlinuz ds=nocloud\;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0  ---' "default entry seeded"
assert_contains "$g" 'linux	/casper/hwe-vmlinuz ds=nocloud\;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0  ---' "HWE entry seeded"
assert_contains "$g" "set timeout=5" "timeout shortened"
assert_eq "$(head -n 1 "$T_TMP/grub.out")" "set default=0" "default = the first (live) entry"
first=$(awk '/^menuentry/{n++} n==1' "$T_TMP/grub.out")
assert_contains "$first" 'menuentry "Try or Install Ubuntu Server"' "the stock first entry stays first"
assert_not_contains "$first" "hsbx.autoinstall" "the default entry never opts in to the unattended wipe (P1-3)"
second=$(awk '/^menuentry/{n++} n==2' "$T_TMP/grub.out")
assert_contains "$second" 'menuentry "Home Sandbox Unattended Install (WIPES TARGET DISKS)"' "unattended entry added second"
assert_contains "$second" 'linux	/casper/vmlinuz ds=nocloud\;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0  hsbx.autoinstall=1 ---' "... opting in on its kernel line"
assert_eq "$(grep -c 'hsbx.autoinstall=1' "$T_TMP/grub.out")" 1 "exactly one entry opts in"
HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_check "$2"' _ "$B/build-iso.sh" "$T_TMP/grub.out"; assert_rc $? 0 "grub_check accepts the patched menu"
sed 's/^\(\tlinux\t\/casper\/vmlinuz ds=nocloud.*tty0\)  ---/\1 hsbx.autoinstall=1  ---/' "$T_TMP/grub.out" >"$T_TMP/grub.optin-default"
HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_check "$2"' _ "$B/build-iso.sh" "$T_TMP/grub.optin-default"; assert_rc $? 1 "grub_check refuses an opted-in default entry"
sed 's/^set default=0/set default=1/' "$T_TMP/grub.out" >"$T_TMP/grub.default1"
HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_check "$2"' _ "$B/build-iso.sh" "$T_TMP/grub.default1"; assert_rc $? 1 "grub_check refuses the unattended entry as default"
printf 'set default=2\n' | cat - "$T_TMP/grub.cfg" >"$T_TMP/grub.withdefault"
out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_patch "$2" "$3"' _ "$B/build-iso.sh" "$T_TMP/grub.withdefault" "$T_TMP/grub.out3" 2>&1); assert_rc $? 0 "grub_patch with a stock set default"
assert_eq "$(grep -c '^set default=' "$T_TMP/grub.out3")" 1 "... replaced by one set default=0"
printf 'menuentry x {\n linux /boot/other\n}\n' >"$T_TMP/grub.bad"
out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; grub_patch "$2" "$3"' _ "$B/build-iso.sh" "$T_TMP/grub.bad" "$T_TMP/grub.out2" 2>&1); assert_rc $? 1 "grub_patch refuses an unknown layout"
ud=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; user_data' _ "$B/build-iso.sh")
assert_contains "$ud" "#cloud-config" "nocloud user-data"
assert_contains "$ud" "--unit=home-sandbox-autoinstall" "starts the hook as home-sandbox-autoinstall"
assert_not_contains "$ud" "autoinstall:" "no subiquity autoinstall section (the hook decides)"

echo "-- ESP sync touches only this host's installed ESPs (P2-6)"
ES=$T_TMP/esp
mkdir -p "$ES/bin" "$ES/src/EFI/ubuntu"
U0=0a0a0a0a-0000-4000-8000-000000000000 U1=1b1b1b1b-0000-4000-8000-000000000001 UF=f0f0f0f0-0000-4000-8000-00000000000f
cat >"$ES/bin/lsblk" <<L
#!/bin/sh
cat <<'X'
NAME="/dev/vda" TYPE="disk" PKNAME="" PARTLABEL="" PARTUUID=""
NAME="/dev/vda1" TYPE="part" PKNAME="/dev/vda" PARTLABEL="hs-esp" PARTUUID="$U0"
NAME="/dev/vdb1" TYPE="part" PKNAME="/dev/vdb" PARTLABEL="hs-esp" PARTUUID="${U1^^}"
NAME="/dev/sdc1" TYPE="part" PKNAME="/dev/sdc" PARTLABEL="hs-esp" PARTUUID="$UF"
NAME="/dev/sdc2" TYPE="part" PKNAME="/dev/sdc" PARTLABEL="hs-root" PARTUUID="$U0"
X
L
chmod +x "$ES/bin/lsblk"
printf '%s\n%s\n' "$U0" "$U1" >"$ES/esp-partuuids"
esp() { PATH="$ES/bin:$PATH" HS_ESP_PARTUUIDS=${EALLOW:-$ES/esp-partuuids} HS_SOURCE_ONLY=1 bash -c '. "$1"; shift; "$@"' _ "$B/files/home-sandbox-esp-sync" "$@"; }
out=$(esp esp_parts 2>"$ES/err"); err=$(cat "$ES/err")
assert_eq "$out" "$(printf '/dev/vda1 /dev/vda\n/dev/vdb1 /dev/vdb')" "only the two recorded ESPs (PARTUUIDs case-insensitive)"
assert_contains "$err" "ignoring /dev/sdc1 (/dev/sdc): labelled hs-esp but not one of this host's installed ESPs" "a foreign hs-esp is reported and skipped"
out=$(EALLOW=$ES/missing esp esp_parts 2>"$ES/err"); err=$(cat "$ES/err")
assert_eq "$out" "" "no PARTUUID list: no ESP at all (fail closed)"
assert_contains "$err" "touching no ESP" "... says so"
printf 'not-a-uuid\n' >"$ES/garbage"
out=$(EALLOW=$ES/garbage esp esp_parts 2>/dev/null); assert_eq "$out" "" "a list without PARTUUIDs: no ESP"
out=$(EALLOW=$ES/missing esp check 2>/dev/null); assert_rc $? 1 "check fails without the list"
assert_contains "$out" "FAIL esp: no installed ESP PARTUUIDs" "... and says why"

echo "-- hygiene of the tree"
if out=$(python3 -I "$REPO/scripts/lib/oss_hygiene.py" --site-check "$B" 2>&1); then t_ok "no site or personal identifiers under installer/baremetal"; else t_fail "site identifiers under installer/baremetal: $out"; fi
if grep -rniE --exclude-dir=__pycache__ 'pill|eno1' "$B" >/dev/null; then t_fail "product or fixed NIC names under installer/baremetal"; else t_ok "no product or fixed NIC names under installer/baremetal"; fi
if grep -rnE '[0-9a-f]{64}' "$B" >/dev/null; then t_fail "a sha256 literal under installer/baremetal (pins live in versions.env)"; else t_ok "no sha256 literal under installer/baremetal"; fi
if grep -rnE '/srv/sandbox/(bases|oci-cache|vms|tmp|snapshots-cold)([/" ]|$)' "$B" >/dev/null; then t_fail "plain pool paths"; else t_ok "pool paths are @ subvolumes only"; fi
t_done
