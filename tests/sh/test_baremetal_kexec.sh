#!/bin/bash
# installer/baremetal/launch-kexec-live.sh: pins from a versions env only, NIC auto-detection, wireless refusal,
# target-disk checks, the dry-run preflight / prepare, and the initramfs scripts (busybox-sh safe).
# shellcheck disable=SC2030,SC2031  # subshells source the script on purpose
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
L=$REPO/installer/baremetal/launch-kexec-live.sh
BIN=$T_TMP/bin
SYS=$T_TMP/sys
mkdir -p "$BIN" "$SYS/firmware/efi" "$SYS/class/net/enp3s0" "$SYS/class/net/wlan0/wireless" "$SYS/class/net/enp9s0"
echo 1 >"$SYS/class/net/enp3s0/carrier"; echo 1 >"$SYS/class/net/wlan0/carrier"; echo 0 >"$SYS/class/net/enp9s0/carrier"
if command -v sha256sum >/dev/null 2>&1; then FAKE_SHA=$(printf 'fixture-iso' | sha256sum | cut -d' ' -f1); else FAKE_SHA=$(printf 'fixture-iso' | shasum -a 256 | cut -d' ' -f1); fi
cat >"$T_TMP/versions.env" <<EOF
ISO_NAME=fixture-live-server-amd64.iso
ISO_URL=http://mirror.example.com/fixture-live-server-amd64.iso
ISO_SHA256=$FAKE_SHA
ISO_BYTES=123456
EOF
printf 'MemTotal: 33554432 kB\nMemAvailable: 30000000 kB\n' >"$T_TMP/meminfo"
printf 'MemTotal: 8388608 kB\nMemAvailable: 6000000 kB\n' >"$T_TMP/meminfo.small"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEYONLY op@example.com" >"$T_TMP/ak"
for b in kexec unmkinitramfs cpio curl sha256sum; do printf '#!/bin/sh\nexit 0\n' >"$BIN/$b"; done
printf '#!/bin/sh\necho x86_64\n' >"$BIN/uname"
printf '#!/bin/sh\necho 0\n' >"$BIN/systemctl"
printf '#!/bin/sh\ncat "$IP_OUT" 2>/dev/null\n' >"$BIN/ip"
printf '#!/bin/sh\nfor a; do d=$a; done\ngrep "^NAME=\\"${d#/dev/}\\"" "$LSBLK_OUT" || true\n' >"$BIN/lsblk"
chmod +x "$BIN"/*
echo "default via 192.0.2.1 dev enp3s0 proto dhcp src 192.0.2.10 metric 100" >"$T_TMP/ip.wired"
echo "default via 192.0.2.1 dev wlan0 proto dhcp metric 600" >"$T_TMP/ip.wifi"
: >"$T_TMP/ip.none"
disk() { printf 'NAME="%s" TYPE="%s" TRAN="%s" RM="%s" HOTPLUG="0" SIZE="%s" SERIAL="%s"\n' "$@"; }
{ disk nvme0n1 disk nvme 0 1000204886016 SA; disk nvme1n1 disk nvme 0 1000204886016 SB; disk sdb disk usb 0 1000204886016 SU; } >"$T_TMP/lsblk.out"

lk() {
  PATH="$BIN:$PATH" IP_OUT=${IPO:-$T_TMP/ip.wired} LSBLK_OUT=$T_TMP/lsblk.out HS_SYSFS=$SYS HS_MEMINFO=${MEM:-$T_TMP/meminfo} \
    bash "$L" --versions-env "$T_TMP/versions.env" --authorized-keys "$T_TMP/ak" --no-tailscale "$@" 2>&1
}

echo "-- pins come from the versions env only"
if grep -qE '[0-9a-f]{64}' "$L"; then t_fail "a sha256 literal in launch-kexec-live.sh"; else t_ok "no sha256 literal in the script"; fi
if grep -qE '^ISO_(URL|SHA256|BYTES|NAME)=[^"]' "$L"; then t_fail "a pinned ISO value in the script"; else t_ok "no pinned ISO value in the script"; fi
cl=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; VERSIONS_ENV=$2; load_versions; render_cmdline' _ "$L" "$T_TMP/versions.env")
assert_contains "$cl" "boot=casper url=http://mirror.example.com/fixture-live-server-amd64.iso ip=dhcp" "casper netboot from the versions env's URL"
assert_contains "$cl" "console=ttyS0,115200 console=tty0" "serial + VGA console"
assert_no_match "$cl" "quiet|splash|autoinstall" "no quiet/splash/autoinstall"
out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; load_versions; echo "$ISO_SHA256"' _ "$L" 2>&1)
assert_eq "$out" "$(sed -n 's/^ISO_SHA256=//p' "$REPO/provision/versions.env")" "default pins: the tree's provision/versions.env"
printf 'ISO_NAME=x\nISO_URL=http://x/y\nISO_SHA256=nothex\nISO_BYTES=1\n' >"$T_TMP/bad.env"
out=$(lk check --dry-run --versions-env "$T_TMP/bad.env"); assert_rc $? 1 "a malformed versions env is refused"
out=$(lk check --dry-run --versions-env "$T_TMP/missing.env"); assert_rc $? 1 "a missing versions env is refused"

echo "-- uplink detection"
out=$(lk check --dry-run); rc=$?
assert_rc "$rc" 0 "check (dry run) passes with a wired default route"
[ "$rc" = 0 ] || tail -n 8 <<<"$out" | sed 's/^/    | /'
assert_contains "$out" "uplink (default route): enp3s0" "default-route interface auto-detected"
assert_contains "$out" "no Tailscale in the live system" "--no-tailscale: LAN only"
out=$(IPO=$T_TMP/ip.wifi lk check --dry-run); assert_rc $? 1 "a wireless default route is refused"
assert_contains "$out" "wlan0 is wireless" "... says why"
out=$(lk check --dry-run --wired-if wlan0); assert_rc $? 1 "--wired-if on a wireless interface is refused"
out=$(IPO=$T_TMP/ip.none lk check --dry-run); assert_rc $? 1 "no default route is refused"
assert_contains "$out" "no IPv4 default route" "... says why"
out=$(IPO=$T_TMP/ip.wifi lk check --dry-run --wired-if enp3s0); assert_rc $? 0 "--wired-if overrides a wireless default route"
out=$(lk check --dry-run --wired-if enp9s0); assert_rc $? 1 "no carrier is refused"
assert_contains "$out" "no carrier" "... says why"
out=$(lk check --dry-run --wired-if 'en;x'); assert_rc $? 1 "a malformed interface name is refused"

echo "-- target disks (checked before leaving the system)"
out=$(lk check --dry-run --disks /dev/nvme0n1,/dev/nvme1n1 --expect-serials SB,SA); assert_rc $? 0 "two internal disks with the expected serials"
assert_contains "$out" "targets ok: /dev/nvme0n1,/dev/nvme1n1" "... reported"
out=$(lk check --dry-run --disks /dev/nvme0n1 --expect-serials SB); assert_rc $? 1 "a wrong serial is refused"
out=$(lk check --dry-run --disks /dev/sdb --expect-serials SU); assert_rc $? 1 "a USB disk is refused"
assert_contains "$out" "USB" "... says why"
out=$(lk check --dry-run --disks /dev/nvme9n1 --expect-serials SZ); assert_rc $? 1 "a missing disk is refused"
out=$(lk check --dry-run --disks /dev/nvme0n1); assert_rc $? 1 "--disks without --expect-serials is refused"

echo "-- other preflight refusals"
out=$(MEM=$T_TMP/meminfo.small lk check --dry-run); assert_rc $? 1 "too little RAM is refused"
out=$(MEM=$T_TMP/meminfo.small lk check --dry-run --min-mem-gib 4); assert_rc $? 0 "--min-mem-gib lowers the floor"
out=$(PATH="$BIN:$PATH" IP_OUT=$T_TMP/ip.wired HS_SYSFS=$SYS HS_MEMINFO=$T_TMP/meminfo bash "$L" --versions-env "$T_TMP/versions.env" --authorized-keys "$T_TMP/empty" --no-tailscale check --dry-run 2>&1)
assert_rc $? 1 "no authorized_keys is refused"
mv "$SYS/firmware/efi" "$SYS/firmware/noefi"
out=$(lk check --dry-run); assert_rc $? 1 "a BIOS boot is refused"
mv "$SYS/firmware/noefi" "$SYS/firmware/efi"
out=$(PATH="$BIN:$PATH" IP_OUT=$T_TMP/ip.wired HS_SYSFS=$SYS HS_MEMINFO=$T_TMP/meminfo bash "$L" --versions-env "$T_TMP/versions.env" --authorized-keys "$T_TMP/ak" --tailscale-state "$T_TMP/no-state" check --dry-run 2>&1)
assert_rc $? 1 "--tailscale-state that does not exist is refused"
out=$(lk exec --dry-run); assert_rc $? 1 "exec without the ack is refused"
assert_contains "$out" "missing --i-understand-this-reboots-into-ram" "... says why"
out=$(lk exec --dry-run --i-understand-this-reboots-into-ram); assert_rc $? 0 "exec (dry run)"
assert_contains "$out" "DRY-RUN: systemctl kexec" "exec kexecs through systemd"

echo "-- prepare (dry run)"
out=$(lk prepare --dry-run); assert_rc $? 0 "prepare (dry run)"
assert_contains "$out" "DRY-RUN: kexec -s -l" "kexec -s -l (signed kernel, load only)"
assert_contains "$out" "url=http://mirror.example.com/fixture-live-server-amd64.iso" "the live command line carries the pinned URL"
assert_contains "$out" "would verify sha256 ${FAKE_SHA:0:12}" "verifies the versions env's sha256"

echo "-- initramfs scripts"
for fn in hook_script verifier_script; do
  HS_SOURCE_ONLY=1 bash -c '. "$1"; '"$fn" _ "$L" >"$T_TMP/$fn.sh"
  sh -n "$T_TMP/$fn.sh" && t_ok "$fn: sh -n" || t_fail "$fn: sh -n"
  if command -v dash >/dev/null 2>&1; then dash -n "$T_TMP/$fn.sh" && t_ok "$fn: dash -n" || t_fail "$fn: dash -n"; fi
  if command -v busybox >/dev/null 2>&1; then busybox sh -n "$T_TMP/$fn.sh" && t_ok "$fn: busybox sh -n" || t_fail "$fn: busybox sh -n"; fi
done
assert_contains "$(cat "$T_TMP/hook_script.sh")" 'fail "the ISO was not verified before mount' "hook refuses without verify-iso's marker"
assert_contains "$(cat "$T_TMP/hook_script.sh")" 'chmod 600 "$r/var/lib/tailscale/tailscaled.state"' "tailscaled.state 0600"
assert_contains "$(cat "$T_TMP/verifier_script.sh")" 'fail "ISO checksum MISMATCH"' "verifier fails closed on a mismatch"
FIX=$REPO/tests/fixtures/casper-do_urlmount.sh
if [ -f "$FIX" ]; then
  out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; patch_casper "$2" "$3"' _ "$L" "$FIX" "$T_TMP/casper.out" 2>&1); assert_rc $? 0 "patch_casper on the stock do_urlmount"
  assert_eq "$(grep -c 'verify-iso "${target}"' "$T_TMP/casper.out")" 1 "verify-iso chained exactly once"
  printf 'nothing here\n' >"$T_TMP/casper.bad"
  out=$(HS_SOURCE_ONLY=1 bash -c '. "$1"; patch_casper "$2" "$3"' _ "$L" "$T_TMP/casper.bad" "$T_TMP/casper.out2" 2>&1); assert_rc $? 1 "patch_casper refuses an unknown casper"
fi
printf '/scripts/casper-bottom/01integrity_check "$@"\n[ -e /conf/param.conf ] && . /conf/param.conf\n' >"$T_TMP/ORDER"
HS_SOURCE_ONLY=1 bash -c '. "$1"; patch_order "$2" "$3"; patch_order "$3" "$4"' _ "$L" "$T_TMP/ORDER" "$T_TMP/ORDER.1" "$T_TMP/ORDER.2"
assert_eq "$(grep -c 99home_sandbox_live "$T_TMP/ORDER.2")" 1 "hook appended once (idempotent)"

echo "-- hygiene"
if grep -niE 'pill|eno1|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.' "$L" >/dev/null || ! python3 -I "$REPO/scripts/lib/oss_hygiene.py" --site-check "$L" >/dev/null 2>&1; then t_fail "site names or tailnet addresses in the script"; else t_ok "no site names, NIC names or tailnet addresses"; fi
t_done
