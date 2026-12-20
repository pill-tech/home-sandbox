# Home Sandbox

Disposable and persistent Firecracker microVMs on a Linux host you own, behind a small HTTP API and the `hsbx` CLI.

Each sandbox gets its own kernel, a read-only EROFS base, a private writable disk and a firewalled path out. It can
never reach the host's LAN, tailnet, loopback or link-local addresses.

| | |
|---|---|
| Isolation | KVM + Firecracker, one jailed VMM per sandbox under its own UID |
| Bases | `base`, `dev`, `docker` (Ubuntu 24.04 EROFS images, zstd) and saved warm bases |
| Lifetimes | ephemeral (destroyed on stop) or persistent (survives stops and restarts) |
| Egress | `direct-nat`, `wireguard-killswitch` or `none` |
| API | HTTP + SSE + WebSocket, OpenAPI 3.1 ([`api/openapi.yaml`](api/openapi.yaml)) |
| Hosts | Ubuntu 24.04, Debian 12/13 on x86_64 with `/dev/kvm` |
| License | `Apache-2.0 OR MIT` |

## Install

On an existing host (nothing is wiped; the installer verifies every file against the release's `SHA256SUMS`):

```sh
curl -fsSL https://github.com/pill-tech/home-sandbox/releases/latest/download/install.sh | sudo sh
```

On a dedicated machine: boot the release's bare-metal ISO (or kexec into it) with a `host.yaml` naming the target
disks. The release ships the ISO in parts (`home-sandbox-baremetal-<ver>-amd64.iso.part-*`, GitHub's 2 GiB file limit);
`cat` them together and check the result against `home-sandbox-baremetal-<ver>-amd64.iso.sha256`. See
[docs/install-bare-metal.md](docs/install-bare-metal.md).

| Guide | |
|---|---|
| [docs/quickstart.md](docs/quickstart.md) | first install, first sandbox, egress profiles |
| [docs/install-existing-host.md](docs/install-existing-host.md) | every installer option, re-runs, upgrades, offline installs |
| [docs/install-bare-metal.md](docs/install-bare-metal.md) | ISO / kexec install, one or two disks |
| [docs/architecture.md](docs/architecture.md) | how it works |
| [docs/pill-integration.md](docs/pill-integration.md) | optional: Home Sandbox as a Pill sandbox provider |

## Use

The API token is `/etc/home-sandbox/api-token` (0600, root).

| Task | Command |
|---|---|
| One-off command in a throwaway sandbox | `hsbx run --base dev -- make test` |
| Persistent sandbox | `hsbx up work --base dev` |
| Shell / command in it | `hsbx shell work` · `hsbx exec work -- git status` |
| Keep it or not | `hsbx persist work on` · `hsbx persist work off` |
| Stop / resume | `hsbx stop work` · `hsbx resume work --wait` |
| Docker inside the VM | `hsbx up builder --base docker` |
| Move to another base | `hsbx rebase work --to docker` |
| Files | `hsbx cp work:/workspace/out ./` · `hsbx export work -o work.tar.zst` |
| State | `hsbx ls` · `hsbx status` · `hsbx doctor --smoke` |

Every command is a call to the daemon's API; anything `hsbx` does can be scripted against
[`api/openapi.yaml`](api/openapi.yaml) directly.

## Security model

- A sandbox is a KVM guest. Its Firecracker VMM runs jailed, with its own UID and only its own files.
- The host firewall (`table inet home_sandbox`) is in place before the sandbox bridge comes up and stays when egress
  is stopped. Bridge ports are isolated from each other; spoofed sources and ARP are dropped.
- Sandboxes never reach `blocked4`: the host's LAN, tailnet (100.64.0.0/10), loopback, link-local and the other
  private ranges. Drops are counted.
- The API listens on loopback by default and refuses `0.0.0.0` and the sandbox bridge. Every request needs the
  bearer token.
- Release files are checked against `SHA256SUMS`; `SHA256SUMS` is signed keyless with cosign.

Details and reporting: [SECURITY.md](SECURITY.md).

## Build from source

```sh
cd orchestrator && cargo build --release --locked      # home-sandboxd, hsbx, the guest agent, the bridges, the plugin
scripts/static-check.sh                                 # lint, hygiene, secret scan, unit lint, cargo fmt + clippy
tests/run.sh                                            # shell + Python unit and dry-run tests
scripts/build-release.sh --version v0.0.0-dev --out /tmp/dist --release-repo OWNER/REPO   # full release (Docker)
```

The full release builds the binaries in a glibc 2.34 container, the guest kernel, the three bases and the
bare-metal ISO from pinned, checksummed inputs. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Layout

| Path | |
|---|---|
| `orchestrator/` | Rust workspace: `home-sandboxd`, `hsbx`, `sbx-guest-agent`, `sbx-proto`, `sbx-snapstore`, `sbx-http-bridge`, `pill-sandbox-home` |
| `host/netns/` | egress and DNS helpers, the nftables / WireGuard renderer |
| `guest/` | base recipes, the guest init (`sbx-init`), pins, the optional Pill pack |
| `kernel/` | guest kernel build and config check |
| `installer/` | existing-host installer, bare-metal ISO installer |
| `api/` | OpenAPI 3.1 |

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
