# Installing on an existing host

`installer/host/install.sh` (also published as the release's `install.sh`) turns a running Ubuntu 24.04 or Debian
12/13 x86_64 machine with `/dev/kvm` into a Home Sandbox host. It wipes nothing and is safe to re-run.

```sh
curl -fsSL https://github.com/pill-tech/home-sandbox/releases/latest/download/install.sh | sudo sh -s -- [options]
```

A released `install.sh` downloads from the repository its release build stamped into it. The copy in the source tree
names none: run it with `--release-base-url`, `--offline-dir` or `--from-tarball` (or `HSBX_RELEASE_REPO=OWNER/REPO`).

It is POSIX `sh` (runs under `dash`), so it needs no `bash` and no checkout.

## What it does

| Step | Result |
|---|---|
| Preflight | Linux x86_64, kernel 6.1+ with Landlock active, `/dev/kvm` read-write, systemd, RAM, 20 GiB free at the pool, the sandbox subnet overlaps no route |
| Packages | `apt-get update` once, then only what is missing: nftables, iproute2, e2fsprogs, erofs-utils, zstd, curl, uidmap, python3 (+ wireguard-tools, unbound) |
| Release | `SHA256SUMS`, the tarball, Firecracker, the guest kernel and the chosen bases; every file checked before use |
| Binaries | `/usr/local/bin` (`home-sandboxd`, `hsbx`, `firecracker`, ...), `/usr/local/sbin/home-sandbox-egress` |
| Pool | `<pool>/{bases,vms,snapshots-cold,tmp,oci-cache}` (or Btrfs `@` subvolumes); bases stored once in `bases/.store/<sha256>.erofs` |
| Config | `hsbx init`: `/etc/home-sandbox/daemon.env` + a 48-character `api-token` (both 0600, the token never printed); `egress.env` |
| Services | `home-sandbox-egress.service`, `home-sandboxd.service`; the egress guard timer starts after the smoke test |
| Smoke | `hsbx doctor --smoke` and a check that the isolation table's drop counters moved |
| Summary | anything `home-sandbox-egress check` still warns about (for example Docker's `FORWARD DROP`) |

A pool on a loop device must use direct I/O (`losetup --direct-io=on`); see
[VMM confinement](architecture.md#vmm-confinement).

## Options

| Option | Default | Meaning |
|---|---|---|
| `--profile` | `balanced` | `balanced`, `thread-tier` (many small sandboxes) or `workstation` (fewer, bigger) |
| `--pool DIR` | `/var/lib/home-sandbox/pool` | where sandboxes and bases live |
| `--btrfs-subvols` | off | the pool's `@bases @oci-cache @vms @snapshots-cold @tmp` are Btrfs subvolumes (pool default `/srv/sandbox`) |
| `--bind` / `--listen` | `loopback` | `loopback` (127.0.0.1:7420), `tailscale` (this host's Tailscale IPv4 :7420) or `ADDR:PORT` |
| `--egress` | `direct-nat` | `direct-nat`, `wireguard-killswitch` (alias `wireguard-vpn`) or `none` |
| `--wg-conf FILE` | | a wg-quick config; implies `wireguard-killswitch`; installed as `/etc/home-sandbox/wg.conf` (0600) |
| `--wan-if IF` | default route | `direct-nat` uplink |
| `--dns IP` | `1.1.1.1` | the sandboxes' resolver (with `--wg-conf`: its `DNS=`) |
| `--subnet CIDR` | `10.200.0.0/16` | sandbox subnet (/16 to /24); refused if it overlaps a host route |
| `--bases` / `--base` | `base,dev` | any of `base`, `dev`, `docker`; `--with-docker` adds `docker` |
| `--with-dnssec` | off | DNSSEC-validating resolver inside the WireGuard netns (`wireguard-killswitch` only) |
| `--without-dnssec` | | on a re-run: drop that resolver (its unit is disabled and removed) |
| `--with-http-bridge A.B.C.D:PORT` | off | sandboxes may reach one HTTP upstream through an allow-list proxy on the bridge address, port 8318 |
| `--without-http-bridge` | | on a re-run: drop that bridge (its socket and service are disabled and removed, its port closed in the host table) |
| `--release-tag` / `--version` | `latest` | which release (`latest` or `vX.Y.Z`) |
| `--release-base-url URL` | the stamped repository's releases | where the release files are (`https://` only) |
| `--offline-dir` / `--from-dir DIR` | | install from a local release directory (air-gapped) |
| `--from-tarball FILE` | | install from a tar of a release directory |
| `--reinit` | off | regenerate `daemon.env` and the API token (otherwise kept on re-runs) |
| `--allow-small-pool` | off | 6 GiB free is enough (test VMs) |
| `--no-smoke` | off | skip the live smoke test |
| `--dry-run` | off | check and print, change nothing |
| `--yes` | off | no questions |

## Offline install

Copy a release directory (or the whole release as a tar) to the host:

```sh
sudo sh install.sh --offline-dir /media/home-sandbox-v0.1.0
```

## Re-running and upgrading

Upgrade with the same one-liner and no options. Every option you leave out keeps what the host uses now, read from
`/etc/home-sandbox/egress.env`, `/etc/home-sandbox/daemon.env` and `/var/lib/home-sandbox/install.state` (written by
each install):

| Kept | From |
|---|---|
| egress profile (a pre-Phase-3 `egress.env` without the key is `wireguard-killswitch`), tunnel name, OCI / router bridge ports and every other `SBX_*` setting | `egress.env` |
| subnet, HTTP bridge port | `egress.env` |
| DNS, `--wan-if`, `--with-dnssec` | `egress.env` / `install.state`, while the egress profile stays the same |
| pool, `--btrfs-subvols`, `--bind` | `daemon.env` |
| `--profile`, `--with-http-bridge` upstream | `install.state` (else the installed bridge unit's upstream) |

Rules:

- A different egress profile needs an explicit `--egress` (a re-run never turns a WireGuard kill switch into
  `direct-nat`); `--wg-conf` alone does not switch a `direct-nat` or `none` host. With a new profile, DNS, the uplink
  and DNSSEC start from that profile's defaults.
- A new `--wg-conf` without `--dns` takes that config's `DNS=` (else `1.1.1.1`), as a first install does; a bare
  re-run keeps the current resolver.
- `--without-dnssec` drops the DNSSEC resolver; leaving `wireguard-killswitch` drops it too.
- `--without-http-bridge` drops the HTTP bridge; a bare re-run keeps an existing one exactly as it is.
- A different `--pool` or `--btrfs-subvols` needs `--reinit` (new `daemon.env` and API token).
- `--bind` on a re-run updates `daemon.env`.

Re-running keeps `daemon.env` and the API token, rewrites `egress.env` (the previous one is kept as
`egress.env.bak`), reloads the egress service and installs new binaries. It never restarts `home-sandboxd` itself
(a restart ends running sandboxes); it tells you when one is due.

## Boot and the network

`home-sandbox-egress.service` waits for `network-online.target` where the host provides one, but never fails for want
of a route: in `direct-nat` without an IPv4 default route yet (DHCP still running) it brings up the bridge, its
isolation table and bridge forwarding, logs a warning, and `home-sandboxd` starts. The guard timer (20 s after boot,
then every 2 minutes) adds the uplink as soon as the route exists. A WireGuard `Endpoint` given as a host name is
resolved on the host when the tunnel comes up; while it does not resolve, sandbox egress stays closed (kill switch)
and the guard retries.

When `direct-nat` had to turn on forwarding for the uplink (it was off) on a host that does not route, packets
entering on the uplink may only be forwarded to the sandbox bridge (`sandbox-wan-no-transit`), so the host does not
start routing between its networks; `--egress none` and `systemctl stop home-sandbox-egress` turn the uplink's
forwarding back off. A host that routes by its own choice (`net.ipv4.conf.all.forwarding=1`: Docker, libvirt, LXD,
Podman, a WireGuard server, sysctl.d) gets no lock, and nothing turns its forwarding off: when such a forwarder starts
after the egress service, the next `ensure` (guard timer, at most 2 minutes) drops the lock, and `down` never leaves
one behind. The guard does not undo a `systemctl stop` (it repairs a running or failed egress service only).

## Docker on the same host

Docker sets the iptables `FORWARD` policy to `DROP`, which also drops sandbox traffic in `direct-nat`.
`home-sandbox-egress check` warns about it; allow the sandbox bridge in Docker's user chain:

```sh
sudo iptables -I DOCKER-USER -i br-sbx -j ACCEPT
sudo iptables -I DOCKER-USER -o br-sbx -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

## Uninstall

```sh
sudo /usr/local/lib/home-sandbox/uninstall.sh            # keeps /etc/home-sandbox and the pool
sudo /usr/local/lib/home-sandbox/uninstall.sh --purge    # also settings, token, state and every sandbox (asks)
```
