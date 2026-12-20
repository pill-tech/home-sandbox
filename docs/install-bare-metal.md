# Installing on bare metal

For a machine dedicated to Home Sandbox: its disks are erased and it gets Ubuntu 24.04 LTS (HWE kernel), a Btrfs
pool for sandboxes at `/srv/sandbox` (subvolumes `@bases @oci-cache @vms @snapshots-cold @tmp`) and, on first boot,
the same installer an existing host uses (`installer/host/install.sh --btrfs-subvols --pool /srv/sandbox`).
To keep a running system instead, see [install-existing-host.md](install-existing-host.md).

The full reference (every flag, the config files, the safety rules) is
[installer/baremetal/README.md](../installer/baremetal/README.md).

## Layouts

| | One disk | Two disks |
|---|---|---|
| EFI | 1 GiB ESP | two ESPs kept in sync, both registered with the firmware |
| `/boot` | 2 GiB ext4 | 2 GiB RAID-1 (`/dev/md/hs-boot`) |
| `/` | 20 % of the disk (32 to 128 GiB) | RAID-1 (`/dev/md/hs-root`), same size rule |
| pool | the rest, Btrfs | the rest of both, Btrfs data `raid0`, metadata `raid1` |

Each target disk needs at least 64 GiB; two disks may differ in size by at most 10 %.

## 1. Write a config

```yaml
# host.yaml
hostname: sandbox1
disks: [/dev/nvme0n1]            # one or two whole disks
confirm_serials: [SERIAL0]        # `lsblk -dno NAME,SIZE,TRAN,SERIAL,MODEL`
profile: balanced
egress_profile: direct-nat
bases: [base, dev]
```

Next to it: `authorized_keys` (root's SSH keys, required) and, optionally, `wg.conf`, `tailscale-authkey`,
`root-password.hash`, `netplan.yaml` (each 0600; the directory 0700). Check it:

```sh
python3 installer/baremetal/lib/config_parse.py --config-dir ./config --check
```

## 2a. Boot the installer ISO

The ISO is larger than GitHub's 2 GiB per-file limit, so a release ships it in parts: download `SHA256SUMS`, every
`home-sandbox-baremetal-<ver>-amd64.iso.part-*` (`-aa`, `-ab`, ...) and `home-sandbox-baremetal-<ver>-amd64.iso.sha256`
into one directory, then verify the parts, join them in order and check the whole ISO:

```sh
sha256sum -c --ignore-missing SHA256SUMS
cat home-sandbox-baremetal-<ver>-amd64.iso.part-* > home-sandbox-baremetal-<ver>-amd64.iso
sha256sum -c home-sandbox-baremetal-<ver>-amd64.iso.sha256
```

(Check `SHA256SUMS` itself first with cosign: [SECURITY.md](../SECURITY.md).) Or build the ISO yourself with
`installer/baremetal/build-iso.sh --version vX.Y.Z --out dist/`. Boot it from USB or a virtual CD with the config on a
second stick labelled `HSBXCFG`.

- The **default** boot entry (what the menu timeout boots) is the live system: it erases nothing, even with a
  config attached, and prints the manual steps.
- To install unattended, pick **Home Sandbox Unattended Install (WIPES TARGET DISKS)** in the boot menu. With a
  valid config naming `disks` and `confirm_serials` it installs and **powers off**.
- Then **remove the installer medium and the `HSBXCFG` stick** (or detach the virtual media) before powering on
  into the installed host.

Disks that already hold a Home Sandbox install are refused unless `host.yaml` says `reinstall: true`.

Use the ISO from a release: `scripts/build-release.sh` builds it with the release's stamped `install.sh`, which
knows where first boot downloads the release from. An ISO built from a source tree needs `release_base_url` or
`offline_dir` in `host.yaml` (the installer refuses, before erasing anything, a config with neither).

## 2b. Or kexec from a running Linux host

No USB and no console needed; the machine reboots into the live system in RAM, which checks the pinned ISO's
SHA-256 before it mounts it:

```sh
installer/baremetal/launch-kexec-live.sh check --disks /dev/nvme0n1 --expect-serials SERIAL0
installer/baremetal/launch-kexec-live.sh prepare
installer/baremetal/launch-kexec-live.sh exec --i-understand-this-reboots-into-ram
# then, over SSH in the live system:
installer/baremetal/wipe-and-install.sh --config-dir ./config --dry-run
installer/baremetal/wipe-and-install.sh --config-dir ./config --i-understand-this-wipes-target-disks \
  --confirm-serials SERIAL0 --reboot
```

Add `--reinstall` (or `reinstall: true` in `host.yaml`) to replace an existing Home Sandbox install.

## Safety

Nothing is erased unless every guard passes (in `--dry-run` too): the installer runs in the live RAM system, each
target is a whole, non-USB, non-removable disk that is not the boot medium, has nothing mounted or swapped on and no
LVM / device-mapper holder, is large enough, holds no Home Sandbox install yet (unless you asked for a reinstall),
and its serial number was typed back; the config passes every check the first boot's host installer makes, and an
`offline_dir` release matches its `SHA256SUMS`. Every command that writes to a `/dev` path is checked against the
approved disks and the arrays the installer builds. On two disks, `home-sandbox-esp-sync` keeps only the two ESPs
it installed (their PARTUUIDs are in `/etc/home-sandbox/esp-partuuids`) in sync; another disk's ESP is never
touched.

## After the first boot

`home-sandbox-firstboot.service` runs the host installer once, which ends with the live smoke test. Then use the host
as in the [quickstart](quickstart.md). Logs: `journalctl -u home-sandbox-firstboot`.
