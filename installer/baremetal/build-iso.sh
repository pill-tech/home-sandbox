#!/bin/bash
# build-iso.sh: the Home Sandbox bare-metal installer ISO (UEFI + BIOS hybrid, written to a USB stick, a virtual CD
# or a VM's CD-ROM): the pinned Ubuntu 24.04.5 live-server ISO, unchanged except for
#   /home-sandbox/   installer/baremetal, installer/host, host/netns/{sandbox-egress.sh,sbx_render.py,dns-resolver.sh},
#                    versions.env (the pins), VERSION, MANIFEST.sha256, optional config/ and release/
#   /nocloud/        cloud-init seed of the live system: it starts home-sandbox-autoinstall (a transient unit)
#   /boot/grub/grub.cfg   the stock entries plus `ds=nocloud;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0`,
#                    `set default=0`, and ONE added, non-default entry "Home Sandbox Unattended Install (WIPES TARGET
#                    DISKS)": a copy of the first entry with `hsbx.autoinstall=1`.
# The default entry (what the 5 s timeout boots) is the live system and NEVER wipes: home-sandbox-autoinstall does
# nothing without hsbx.autoinstall=1 on the kernel command line. Only the unattended entry looks for an install
# config (a partition labelled HSBXCFG, else the embedded config/) and runs wipe-and-install.sh, ONLY when host.yaml
# names the disks and their confirm_serials, refusing disks that already hold an install unless `reinstall: true`,
# and powers off afterwards (remove the installer and HSBXCFG media before powering on).
#
# Usage (heavy: downloads ~4 GB; run on a build host, never on a sandbox host):
#   installer/baremetal/build-iso.sh --version v0.1.0 --out DIR [--iso FILE] [--config-dir DIR]
#       [--embed-offline-dir DIR] [--install-sh FILE] [--versions-env FILE] [--workdir DIR] [--dry-run]
# Writes DIR/home-sandbox-baremetal-<version>-amd64.iso and DIR/home-sandbox-baremetal-<version>-amd64.iso.sha256.
# --install-sh FILE: the installer/host/install.sh to carry (scripts/build-release.sh passes its stamped
# $OUT/install.sh, which names the release repository first boot downloads from). Without it the tree's copy is
# carried; unstamped, wipe-and-install.sh then needs release_base_url or offline_dir (it refuses before any wipe).
# The pinned ISO's size and sha256 are checked BEFORE anything is read from it. An embedded config/ is readable by
# anyone holding the ISO: prefer an HSBXCFG partition for secrets (wg.conf, tailscale-authkey, password hash).
# Needs: xorriso, curl (without --iso), sha256sum, python3.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

VERSION=""
OUT=""
ISO_IN=""
CONFIG_DIR=""
OFFLINE_DIR=""
INSTALL_SH=""
VERSIONS_ENV=""
WORK=""
DRY=0
ISO_NAME="" ISO_URL="" ISO_SHA256="" ISO_BYTES=""

log() { printf '[%s] build-iso: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; }

parse_args() {
  while [ $# -gt 0 ]; do
    case $1 in
      --version) VERSION=${2:?}; shift ;;
      --out) OUT=${2:?}; shift ;;
      --iso) ISO_IN=${2:?}; shift ;;
      --config-dir) CONFIG_DIR=${2:?}; shift ;;
      --embed-offline-dir) OFFLINE_DIR=${2:?}; shift ;;
      --install-sh) INSTALL_SH=${2:?}; shift ;;
      --versions-env) VERSIONS_ENV=${2:?}; shift ;;
      --workdir) WORK=${2:?}; shift ;;
      --dry-run) DRY=1 ;;
      -h | --help) usage; exit 0 ;;
      *) die "unknown argument: $1 (see --help)" ;;
    esac
    shift
  done
  [[ $VERSION =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "--version vX.Y.Z is required"
  [ -n "$OUT" ] || die "--out DIR is required"
  if [ -n "$INSTALL_SH" ]; then
    [ -f "$INSTALL_SH" ] && [ ! -L "$INSTALL_SH" ] || die "--install-sh $INSTALL_SH: not a regular file"
    grep -q '^DEFAULT_RELEASE_REPO=' "$INSTALL_SH" || die "--install-sh $INSTALL_SH: not an installer/host/install.sh (no DEFAULT_RELEASE_REPO line)"
    sh -n "$INSTALL_SH" || die "--install-sh $INSTALL_SH: syntax error"
  fi
}

# install_sh_note FILE: how first boot will find its release with this install.sh.
install_sh_note() {
  local repo
  repo=$(sed -n "s/^DEFAULT_RELEASE_REPO='\([^']\{1,\}\)'.*/\1/p" "$1" | head -n 1)
  if [ -n "$repo" ]; then
    log "install.sh: release repository $repo (stamped)"
  else
    log "WARN: $1 is unstamped (no release repository): unattended installs need release_base_url or offline_dir in host.yaml (release ISOs come from scripts/build-release.sh, which passes --install-sh)"
  fi
}

load_versions() {
  local f="" c
  if [ -n "$VERSIONS_ENV" ]; then
    f=$VERSIONS_ENV
  else
    for c in "${HS_VERSIONS_ENV:-}" "$ROOT/provision/versions.env" "$ROOT/versions.env"; do
      if [ -n "$c" ] && [ -f "$c" ]; then f=$c; break; fi
    done
  fi
  [ -n "$f" ] && [ -f "$f" ] || die "no versions env (pass --versions-env FILE)"
  VERSIONS_ENV=$f
  # shellcheck source=/dev/null
  . "$f"
  [[ $ISO_SHA256 =~ ^[0-9a-f]{64}$ ]] && [[ $ISO_BYTES =~ ^[0-9]+$ ]] && [ -n "$ISO_URL" ] && [ -n "$ISO_NAME" ] ||
    die "$f: ISO_NAME / ISO_URL / ISO_SHA256 / ISO_BYTES missing or malformed"
}

UNATTENDED_ENTRY="Home Sandbox Unattended Install (WIPES TARGET DISKS)"
OPT_IN=hsbx.autoinstall=1

# grub_patch IN OUT: every casper kernel line gets the nocloud seed and a serial + VGA console; the timeout is
# shortened; `set default=0` (the stock first entry: the live system, which never wipes); right after the first
# entry, a copy of it titled "$UNATTENDED_ENTRY" whose kernel line adds hsbx.autoinstall=1, the only way the
# unattended hook ever wipes (P1-3). Refuses when no kernel line was found (an ISO layout this script was not
# reviewed against) or the result does not have exactly that shape.
grub_patch() {
  local in=$1 out=$2 n
  sed -e 's#^\([[:space:]]*linux[[:space:]]\{1,\}/casper/[a-z-]*vmlinuz\)\(.*\)---#\1 ds=nocloud\\;s=/cdrom/nocloud/ console=ttyS0,115200 console=tty0\2---#' \
    -e 's#^set timeout=.*#set timeout=5#' -e '/^set default=/d' "$in" >"$out.seeded"
  n=$(grep -c 'ds=nocloud\\;s=/cdrom/nocloud/' "$out.seeded" || true)
  [ "$n" -ge 1 ] || { rm -f "$out.seeded"; die "grub.cfg: no /casper/*vmlinuz ... --- line to patch (unreviewed ISO layout)"; }
  # Copy the first menuentry block (to its closing brace at column 0), retitled, with the opt-in on its kernel line.
  awk -v title="$UNATTENDED_ENTRY" -v optin="$OPT_IN" '
    BEGIN { print "set default=0" }
    { print }
    !done && /^menuentry[[:space:]]/ { inb = 1; n = 0 }
    inb { buf[++n] = $0 }
    inb && /^}/ {
      inb = 0; done = 1
      for (i = 1; i <= n; i++) {
        l = buf[i]
        if (i == 1) sub(/^menuentry[[:space:]]+("[^"]*"|\047[^\047]*\047)/, "menuentry \"" title "\"", l)
        else if (l ~ /^[[:space:]]*linux[[:space:]]/ && l ~ /---/) sub(/---/, optin " ---", l)
        print l
      }
    }' "$out.seeded" >"$out"
  rm -f "$out.seeded"
  grub_check "$out" || die "grub.cfg: the patched menu does not have the expected shape (unreviewed ISO layout)"
  log "grub.cfg: $n boot entries seeded; default = the first (live, never wipes); added '$UNATTENDED_ENTRY'"
}

# grub_check CFG: `set default=0`; the first menuentry's kernel line lacks hsbx.autoinstall=1; exactly one entry,
# "$UNATTENDED_ENTRY" (not the first), carries it, on a nocloud-seeded casper kernel line. Also used by the gate.
grub_check() {
  awk -v title="$UNATTENDED_ENTRY" -v optin="$OPT_IN" '
    /^set default=/ { def = $0 }
    /^menuentry[[:space:]]/ { e++; cur = $0; if (index($0, "\"" title "\"")) { ue = e; uen++ } }
    /^[[:space:]]*linux[[:space:]]/ && index($0, optin) { oc++; if (e != ue) bad = 1; if (!index($0, "ds=nocloud")) bad = 1 }
    /^[[:space:]]*linux[[:space:]]/ && e == 1 && index($0, optin) { bad = 1 }
    END { exit !(def == "set default=0" && e >= 2 && uen == 1 && ue >= 2 && oc == 1 && !bad) }' "$1"
}

user_data() {
  cat <<'EOF'
#cloud-config
# Home Sandbox installer ISO: start the unattended hook as its own unit (it never wipes unless booted from the
# "Home Sandbox Unattended Install (WIPES TARGET DISKS)" entry, with a config naming the disks and their serials).
runcmd:
  - [systemd-run, --unit=home-sandbox-autoinstall, --description=Home Sandbox unattended install, --property=StandardOutput=journal+console, --property=StandardError=journal+console, /cdrom/home-sandbox/installer/baremetal/files/home-sandbox-autoinstall]
EOF
}

stage_tree() {
  local s=$1 h=$1/home-sandbox f
  install -d -m 0755 "$h/installer" "$h/host/netns" "$s/nocloud" "$s/boot/grub"
  cp -a "$ROOT/installer/baremetal" "$h/installer/"
  if [ -d "$ROOT/installer/host" ]; then cp -a "$ROOT/installer/host" "$h/installer/"; else log "WARN: installer/host is missing from this tree"; fi
  if [ -n "$INSTALL_SH" ]; then install -D -m 0755 "$INSTALL_SH" "$h/installer/host/install.sh"; fi
  [ -f "$h/installer/host/install.sh" ] && install_sh_note "$h/installer/host/install.sh"
  for f in sandbox-egress.sh sbx_render.py dns-resolver.sh; do
    [ -f "$ROOT/host/netns/$f" ] || die "host/netns/$f is missing"
    install -m 0755 "$ROOT/host/netns/$f" "$h/host/netns/$f"
  done
  install -m 0644 "$VERSIONS_ENV" "$h/versions.env"
  printf '%s\n' "$VERSION" >"$h/VERSION"
  if [ -n "$CONFIG_DIR" ]; then
    python3 -I "$ROOT/installer/baremetal/lib/config_parse.py" --config-dir "$CONFIG_DIR" --check >&2 || die "--config-dir is not valid"
    install -d -m 0700 "$h/config"
    for f in host.yaml authorized_keys; do [ -f "$CONFIG_DIR/$f" ] && install -m 0644 "$CONFIG_DIR/$f" "$h/config/$f"; done
    for f in root-password.hash wg.conf tailscale-authkey netplan.yaml; do [ -f "$CONFIG_DIR/$f" ] && install -m 0600 "$CONFIG_DIR/$f" "$h/config/$f"; done
    log "embedded config/ (readable by anyone holding the ISO)"
  fi
  if [ -n "$OFFLINE_DIR" ]; then
    [ -f "$OFFLINE_DIR/SHA256SUMS" ] || die "--embed-offline-dir has no SHA256SUMS"
    (cd "$OFFLINE_DIR" && sha256sum -c --quiet SHA256SUMS) || die "--embed-offline-dir does not match its SHA256SUMS"
    cp -a "$OFFLINE_DIR" "$h/release"
    log "embedded release/ ($(wc -l <"$OFFLINE_DIR/SHA256SUMS") checksummed files)"
  fi
  user_data >"$s/nocloud/user-data"
  printf 'instance-id: home-sandbox-installer\n' >"$s/nocloud/meta-data"
  # Written outside the tree first: a file being written inside it would be listed (and hashed half-written).
  (cd "$s" && find home-sandbox nocloud -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum) >"$WORK/MANIFEST.sha256"
  install -m 0644 "$WORK/MANIFEST.sha256" "$h/MANIFEST.sha256"
}

main() {
  local iso out name s t
  parse_args "$@"
  load_versions
  name=home-sandbox-baremetal-v${VERSION#v}-amd64.iso
  if [ "$DRY" = 1 ]; then
    log "dry-run: pinned $ISO_NAME ($ISO_BYTES bytes, sha256 ${ISO_SHA256:0:12}...) from ${ISO_IN:-$ISO_URL}"
    log "dry-run: would stage /home-sandbox (installer/baremetal, installer/host, host/netns, versions.env${CONFIG_DIR:+, config/}${OFFLINE_DIR:+, release/}), /nocloud, patched /boot/grub/grub.cfg"
    install_sh_note "${INSTALL_SH:-$ROOT/installer/host/install.sh}"
    log "dry-run: would write $OUT/$name and $OUT/$name.sha256 (xorriso -boot_image any replay)"
    return 0
  fi
  for t in xorriso sha256sum python3; do command -v "$t" >/dev/null 2>&1 || die "missing $t"; done
  [ -n "$ISO_IN" ] || command -v curl >/dev/null 2>&1 || die "missing curl (or pass --iso FILE)"
  WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/hs-iso.XXXXXX")}
  mkdir -p "$WORK" "$OUT"
  iso=${ISO_IN:-$WORK/$ISO_NAME}
  if [ -z "$ISO_IN" ] && [ ! -s "$iso" ]; then
    log "downloading $ISO_URL"
    curl -fL --retry 3 -o "$iso.part" "$ISO_URL"
    mv -f "$iso.part" "$iso"
  fi
  [ "$(stat -c %s "$iso")" = "$ISO_BYTES" ] || die "$iso is not $ISO_BYTES bytes"
  [ "$(sha256sum "$iso" | awk '{print $1}')" = "$ISO_SHA256" ] || die "$iso does not match the pinned sha256"
  log "pinned ISO verified ($ISO_NAME)"
  s=$WORK/stage
  rm -rf "$s"
  mkdir -p "$s"
  xorriso -osirrox on -indev "$iso" -extract /boot/grub/grub.cfg "$WORK/grub.cfg.orig" >/dev/null 2>&1 || die "cannot extract /boot/grub/grub.cfg"
  chmod u+w "$WORK/grub.cfg.orig"
  stage_tree "$s"
  grub_patch "$WORK/grub.cfg.orig" "$s/boot/grub/grub.cfg"
  out=$OUT/$name
  rm -f "$out" "$out.sha256"
  xorriso -indev "$iso" -outdev "$out" \
    -map "$s/home-sandbox" /home-sandbox \
    -map "$s/nocloud" /nocloud \
    -map "$s/boot/grub/grub.cfg" /boot/grub/grub.cfg \
    -boot_image any replay -padding included >/dev/null 2>"$WORK/xorriso.log" || { tail -n 20 "$WORK/xorriso.log" >&2; die "xorriso failed"; }
  (cd "$OUT" && sha256sum "$name" >"$name.sha256")
  log "wrote $out ($(stat -c %s "$out") bytes) and $name.sha256"
  rm -rf "$s"
}

if [ -z "${HS_SOURCE_ONLY:-}" ]; then main "$@"; fi
