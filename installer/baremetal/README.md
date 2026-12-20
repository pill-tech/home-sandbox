# Home Sandbox bare-metal installer

Turns a whole machine (one or two disks) into a Home Sandbox host: Ubuntu 24.04 LTS (HWE kernel) on the disks, a
Btrfs pool for sandboxes at `/srv/sandbox`, and a first boot that runs the existing-host installer
(`installer/host/install.sh`) on that pool. Everything runs from the Ubuntu 24.04.5 live system in RAM, so the disks
can be erased.

Already have a Linux host you want to keep? Use `installer/host/install.sh` instead: it never touches a disk.

## What gets written

| | One disk | Two disks (identical GPT on both) |
|---|---|---|
| p1 | 1 GiB ESP (FAT32) `/boot/efi` | 1 GiB ESP0 / ESP1, kept equal by `home-sandbox-esp-sync` |
| p2 | 2 GiB ext4 `/boot` | 2 GiB `/dev/md/hs-boot` RAID-1 (metadata 1.0) ext4 `/boot` |
| p3 | root ext4 `/` | root `/dev/md/hs-root` RAID-1 (metadata 1.2) ext4 `/` |
| p4 | rest: Btrfs `sandbox-pool` | rest: Btrfs `sandbox-pool`, `-d raid0 -m raid1` |

- root = 20 % of the (smallest) disk, at least 32 GiB, at most 128 GiB.
- The pool is mounted at `/srv/sandbox` with `compress=zstd:3,discard=async,noatime,space_cache=v2` and holds the
  subvolumes `@bases`, `@oci-cache`, `@vms`, `@snapshots-cold`, `@tmp`.
- Two disks may differ in size by at most 10 %.

## Safety

`wipe-and-install.sh` refuses (exit 1, nothing touched) unless **all** of these hold, in `--dry-run` too:

- it runs in the live RAM system (`/` is overlay/tmpfs and `boot=casper` or casper's marker is present);
- every named target is a whole disk (`TYPE=disk`), not USB, not removable, not the live medium, not the running
  root, with nothing mounted, no active swap and no device-mapper holder (LVM, dm-crypt, multipath: deactivate
  them first), at least 64 GiB, with a serial number;
- no target already holds a Home Sandbox install (GPT partition labels `hs-esp`, `hs-root` or `hs-pool`), unless
  you ask for a reinstall (`--reinstall`, or `reinstall: true` in `host.yaml`);
- `/dev/md/hs-boot` and `/dev/md/hs-root` are free (or built on the targets, which are stopped first);
- `offline_dir`, when given, exists in the live system and matches its `SHA256SUMS`;
- the wipe is acknowledged (`--i-understand-this-wipes-target-disks`, alias `--yes-wipe-disk`) **and** the disks'
  serials are typed back (`--confirm-serials S1[,S2]`, any order). On a terminal you may type the serials at a
  prompt instead;
- the live medium's checksum matches the pinned ISO (or the installer ISO's manifest);
- the package mirror (and Tailscale's pinned keyring, when used) answer, before the first destructive command.

Every command that writes to a `/dev` path is checked against the approved disks, their partitions and the two
arrays the installer builds (`/dev/md/hs-boot`, `/dev/md/hs-root`); anything else is refused.

Find serials with `lsblk -dno NAME,SIZE,TRAN,SERIAL,MODEL`.

## Install config

Either pass flags, or a config directory (`--config-dir DIR`, also what the ISO reads):

```
DIR/
  host.yaml            required
  authorized_keys      required  root's SSH public keys
  root-password.hash   optional  crypt(3) hash for a console login            (0600)
  wg.conf              optional  wg-quick config for wireguard-killswitch     (0600)
  tailscale-authkey    optional  joins Tailscale on first boot, then deleted  (0600)
  netplan.yaml         optional  replaces "DHCP on every wired port"          (0600)
```

The directory must be `0700` when it holds any of the optional secret files.

```yaml
# host.yaml
hostname: sandbox1
disks: [/dev/nvme0n1, /dev/nvme1n1]     # 1 or 2 whole disks
confirm_serials: [SERIAL0, SERIAL1]     # without disks + serials, nothing is ever wiped
profile: balanced                       # balanced | thread-tier | workstation
egress_profile: direct-nat              # direct-nat | wireguard-killswitch | none
bases: [base, dev]                      # any of base, dev, docker
tailscale_bind: false                   # API on the Tailscale address (needs tailscale-authkey)
oci_cache: false                        # true is refused for now
dnssec: false                           # true only with wireguard-killswitch
subnet: 10.200.0.0/16                   # /16 to /24, as installer/host/install.sh accepts
admin_cidr: 192.0.2.0/24                # optional: SSH (22) + API (7420) only from here
reinstall: false                        # true: allow disks that already hold a Home Sandbox install
# release_tag: latest | v0.1.0   release_base_url: https://...   offline_dir: /path/in/the/live/system
```

Unknown keys, values with whitespace or shell metacharacters, and malformed secrets are refused, and so is every
value the first boot's `installer/host/install.sh` would refuse (a subnet outside /16../24 or overlapping
0.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 192.168.0.0/16, 224.0.0.0/3 or 10.201.0.0/30; a
`release_tag` other than `latest` / `vX.Y.Z`; a non-`https://` `release_base_url`; `tailscale_bind: true` with an
`admin_cidr` that does not overlap 100.64.0.0/10): all before any disk is touched. Check a directory with
`python3 lib/config_parse.py --config-dir DIR --check`.

`admin_cidr` (`--admin-cidr`) loads a small nftables table before the network comes up
(`home-sandbox-admin-acl.service`): TCP 22 and 7420 answer only from that IPv4 network and loopback; IPv6 to them is
dropped. Include your Tailscale range (100.64.0.0/10) if you manage the host over Tailscale.

## Path 1: the installer ISO

```sh
installer/baremetal/build-iso.sh --version v0.1.0 --out dist/   # on a build machine: ~4 GB download
```

Writes `home-sandbox-baremetal-v0.1.0-amd64.iso` and its `.sha256` (check it before writing the ISO to a USB stick
or attaching it as a virtual CD). It is the pinned Ubuntu 24.04.5 live-server ISO plus `/home-sandbox` (this
installer), a cloud-init seed and a serial console; it boots on UEFI and legacy BIOS.

The ISO attached to a release is built by `scripts/build-release.sh`, which passes `--install-sh` its release-stamped
`install.sh` (it names the release repository first boot downloads from). It is larger than GitHub's 2 GiB per-asset
limit, so the release ships it as `home-sandbox-baremetal-<ver>-amd64.iso.part-aa`, `-ab`, ... (1800 MiB each,
`scripts/build-release.sh --max-asset-mib`) plus `home-sandbox-baremetal-<ver>-amd64.iso.sha256`, all listed in the
signed `SHA256SUMS`. In a directory holding them and `SHA256SUMS`:

```sh
sha256sum -c --ignore-missing SHA256SUMS
cat home-sandbox-baremetal-<ver>-amd64.iso.part-* > home-sandbox-baremetal-<ver>-amd64.iso
sha256sum -c home-sandbox-baremetal-<ver>-amd64.iso.sha256
```
 An ISO built from a source tree carries
the tree's unstamped `install.sh`: its config then needs `release_base_url` or `offline_dir`, and
`wipe-and-install.sh` refuses, before any wipe, a config with neither.

The boot menu has two kinds of entry:

- the stock entries, first one the default (what the 5 s timeout boots): the live system. It **never wipes a
  disk**, with or without a config attached, and prints the manual commands on the console and the first serial
  port;
- **Home Sandbox Unattended Install (WIPES TARGET DISKS)**, never the default: pick it by hand (or with your BMC /
  serial console) to install unattended. Only this entry adds `hsbx.autoinstall=1` to the kernel command line, and
  the unattended hook does nothing without it.

From the unattended entry the live system looks for a config:

1. a partition labelled `HSBXCFG` (FAT32 or ext4, e.g. a second USB stick: `mkfs.vfat -n HSBXCFG /dev/sdX1`)
   holding `host.yaml`, `authorized_keys` and the optional files;
2. else a config embedded with `build-iso.sh --config-dir DIR` (anyone holding that ISO can read it: keep secrets on
   an `HSBXCFG` stick instead).

With a valid config that names `disks` and `confirm_serials`, it runs `wipe-and-install.sh` unattended and then
**powers off**. Before powering on again, **remove (or detach) the installer medium and the `HSBXCFG` medium**,
then boot the installed host. A target that already holds a Home Sandbox install is refused unless `host.yaml`
says `reinstall: true` (so an ISO left attached, or booted again after a firmware boot-order reset, cannot erase
the host it installed). Without a config, it **wipes nothing** and prints the manual commands.
`--embed-offline-dir DIR` adds a checksummed release directory for air-gapped installs (then use
`offline_dir: /cdrom/home-sandbox/release`).

## Path 2: kexec from a running Linux host (no USB, no console)

```sh
installer/baremetal/launch-kexec-live.sh check --disks /dev/nvme0n1 --expect-serials SERIAL0
installer/baremetal/launch-kexec-live.sh prepare
installer/baremetal/launch-kexec-live.sh exec --i-understand-this-reboots-into-ram
```

The host reboots (kexec) into the pinned live system in RAM, which downloads the ISO itself and verifies its size and
SHA-256 **before mounting it** (an unverified medium reboots back into the installed system). Root SSH works with
`/root/.ssh/authorized_keys` (`--authorized-keys FILE`), and, if this host runs Tailscale, with its own Tailscale
identity (`--no-tailscale` to skip). The uplink must be wired (the live initramfs has no WiFi): by default the
interface of the IPv4 default route, `--wired-if IF` to choose. Pins come from `provision/versions.env`
(`--versions-env FILE` elsewhere). `unload` cancels a prepared kexec.

Then, in the live system:

```sh
installer/baremetal/wipe-and-install.sh --disks /dev/nvme0n1 --authorized-keys /root/.ssh/authorized_keys --dry-run
installer/baremetal/wipe-and-install.sh --disks /dev/nvme0n1 --authorized-keys /root/.ssh/authorized_keys \
  --i-understand-this-wipes-target-disks --confirm-serials SERIAL0 --reboot
```

(kexec leaves no installer medium behind, so `--reboot` is fine here; from the ISO prefer `--poweroff` and remove
the medium.)

## wipe-and-install.sh flags

| Flag | Meaning |
|---|---|
| `--config-dir DIR` | settings from a config directory (not combined with the flags below) |
| `--disks A[,B]`, `--target-disk A` (repeatable) | the disks to erase |
| `--authorized-keys FILE`, `--ssh-pubkey-file FILE` | root's SSH keys (required) |
| `--hostname`, `--profile`, `--bases`, `--subnet` | as in `host.yaml` |
| `--egress MODE`, `--wg-conf FILE` | egress profile; a WireGuard config implies `wireguard-killswitch` |
| `--admin-cidr CIDR` | SSH + API only from this network |
| `--tailscale-authkey-file FILE`, `--tailscale-bind` | join Tailscale on first boot; bind the API there |
| `--with-dnssec` | the DNSSEC resolver (`wireguard-killswitch` only). `--with-oci-cache` / `oci_cache: true` is refused for now (no OCI cache in the release yet) |
| `--root-password-hash FILE`, `--netplan FILE` | console password; custom network |
| `--offline-dir DIR`, `--release-tag TAG`, `--release-base-url URL` | where first boot takes the release from (with neither `--offline-dir` nor `--release-base-url`, the carried `install.sh` must be release-stamped, else refused before any wipe) |
| `--i-understand-this-wipes-target-disks`, `--yes-wipe-disk` | acknowledge the wipe |
| `--confirm-serials S1[,S2]` | the disks' serials |
| `--reinstall` | allow disks that already hold a Home Sandbox install (`reinstall: true` in `host.yaml`) |
| `--dry-run` | run every guard, print the plan, change nothing |
| `--reboot` | reboot when done |
| `--poweroff` | power off when done (what the ISO's unattended entry uses); remove the installer and `HSBXCFG` media before powering on |
| `--versions-env FILE`, `--mirror URL`, `--offline-debootstrap`, `--skip-iso-verify` | pins, package mirror, checks |

## First boot

`home-sandbox-firstboot.service` (once, after `/srv/sandbox` is mounted) joins Tailscale when a key was staged,
then runs

```sh
sh /opt/home-sandbox/installer/host/install.sh --yes --btrfs-subvols --pool /srv/sandbox \
  --profile P --egress E --bases B --subnet S [--wg-conf ...] [--bind tailscale] [--with-dnssec] ...
```

and writes `/var/lib/home-sandbox/firstboot.done`. On failure it runs again on the next boot; see
`journalctl -u home-sandbox-firstboot`.
