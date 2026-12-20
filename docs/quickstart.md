# Home Sandbox quickstart

Home Sandbox runs disposable or persistent Firecracker microVMs ("sandboxes") on a Linux host you own, behind a small
HTTP API and the `hsbx` CLI. Every sandbox gets its own kernel, an EROFS base image, a private writable disk and a
firewalled network path out; it can never reach the host's LAN, tailnet, loopback or link-local addresses.

## What you need

| Need | Minimum |
|---|---|
| CPU | x86_64 with VT-x / AMD-V (`/dev/kvm`; on a cloud VM: nested virtualization) |
| OS | Ubuntu 24.04 LTS, Debian 12 or 13 (systemd, nftables), kernel 6.1+ |
| RAM | 8 GiB (4 GiB works for a test VM) |
| Disk | 20 GiB free for the pool (ext4, XFS or Btrfs; nothing is wiped) |

## 1. Install on an existing host (about 3 minutes)

```sh
curl -fsSL https://github.com/pill-tech/home-sandbox/releases/latest/download/install.sh | sudo sh
```

The installer checks the host, downloads the release, verifies every file against the release's `SHA256SUMS`,
installs the binaries, sizes the daemon for this machine (`hsbx init`), starts `home-sandbox-egress` and
`home-sandboxd`, and proves the result with a live smoke test (a throwaway sandbox boots, runs a command, fails to
reach private addresses, and is destroyed). Options and an offline install: [install-existing-host.md](install-existing-host.md).

## 2. Or install a dedicated machine (bare metal)

Boot the Home Sandbox ISO (or kexec into it from a running Ubuntu host) with a `host.yaml` that names the target
disks and their serial numbers. One or two disks: two give RAID-1 for the OS and a striped Btrfs pool. See
[install-bare-metal.md](install-bare-metal.md). Booting the ISO without a configuration never touches a disk.

## 3. Use it

The API token is in `/etc/home-sandbox/api-token` (0600, root). Either run `hsbx` with `sudo`, or copy the token
into your own config:

```sh
sudo hsbx --token-file /etc/home-sandbox/api-token doctor --smoke     # end-to-end check
sudo hsbx --token-file /etc/home-sandbox/api-token run --base dev -- uname -a
```

| Task | Command |
|---|---|
| One-off command in a throwaway sandbox | `hsbx run --base dev -- make test` |
| A persistent sandbox (survives restarts) | `hsbx up work --base dev` |
| Shell into it | `hsbx shell work` |
| Run a command in it | `hsbx exec work -- git status` |
| Keep / stop keeping it | `hsbx persist work on` / `hsbx persist work off` |
| Stop / resume | `hsbx stop work` / `hsbx resume work --wait` |
| Move it to another base | `hsbx rebase work --to docker` |
| Copy files out / in | `hsbx cp work:/workspace/out ./` / `hsbx cp ./src work:/workspace` |
| Export its workspace | `hsbx export work -o work.tar.zst` |
| List | `hsbx ls` |
| Health | `hsbx status`, `hsbx doctor --smoke` |

Bases shipped with a release:

| Base | Contents |
|---|---|
| `base` | Ubuntu 24.04, git, curl, jq, ripgrep, fd, rsync, ssh client (no Docker) |
| `dev` | `base` + build tools, Node.js 24 + pnpm, Bun, Python 3 + uv, Go, Rust |
| `docker` | `dev` + Docker Engine (starts at boot), Compose and Buildx |

## Egress profiles

Set at install time (`--egress`), stored in `/etc/home-sandbox/egress.env` (`SBX_EGRESS_PROFILE`):

| Profile | Sandboxes reach | How |
|---|---|---|
| `direct-nat` (default) | the internet, through the host's uplink | host NAT; LAN, tailnet, loopback, link-local and other private ranges dropped (counted) |
| `wireguard-killswitch` | the internet, only through a WireGuard tunnel | a dedicated network namespace; if the tunnel is down nothing leaves |
| `none` | nothing | every forwarded packet dropped |

`home-sandbox-egress check` prints PASS/FAIL lines for the active profile.

## Security model in short

- Each sandbox is a Firecracker microVM run by its own unprivileged uid; the daemon keeps only the capabilities it uses.
- The sandbox bridge's ports are isolated from each other; spoofed source addresses and ARP are dropped per port.
- The host firewall (`table inet home_sandbox`) is installed before the bridge comes up and stays when egress is
  stopped, so a sandbox never faces an unfirewalled host.
- The API listens on loopback by default (or on one address you choose, e.g. your Tailscale IP); it refuses 0.0.0.0
  and the sandbox bridge. Every request needs the bearer token.
- `install.sh` checks every release file it downloads against the release's `SHA256SUMS` before anything is
  installed. It does not check the cosign signature: `SHA256SUMS.sig` and `SHA256SUMS.pem` (keyless) are for
  verifying `SHA256SUMS` yourself, out of band, e.g. `cosign verify-blob --signature SHA256SUMS.sig
  --certificate SHA256SUMS.pem --certificate-identity-regexp '^https://github.com/pill-tech/home-sandbox/'
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS`.
