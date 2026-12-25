# Home Sandbox quickstart

Home Sandbox runs disposable or persistent Firecracker microVMs ("sandboxes") on a Linux host you own, behind a small
HTTP API and the `hsbx` CLI. Every sandbox gets its own kernel, an EROFS base image, a private writable disk and a
firewalled network path out; it can never reach the host's LAN, tailnet, loopback or link-local addresses.

## First sandbox in 60 seconds

On a host that has Home Sandbox ([installed below](#1-install-on-an-existing-host-about-3-minutes) in about 3 minutes):

```sh
export HSBX_TOKEN=$(sudo cat /etc/home-sandbox/api-token)
hsbx run --base dev -- uname -a        # boots a microVM, runs the command, destroys it
```

From **Python** 3.10+ ([`sdk/python`](../sdk/python/README.md), no dependencies):

```sh
pip install "home-sandbox @ git+https://github.com/pill-tech/home-sandbox#subdirectory=sdk/python"
```

```python
from home_sandbox import HomeSandboxClient

with HomeSandboxClient().sandbox("dev") as sb:
    print(sb.exec(["uname", "-a"]).stdout_text)
```

From **TypeScript** ([`sdk/typescript`](../sdk/typescript/README.md), no dependencies; Node.js 22.18+ runs it from a clone,
without a build):

```ts
import { HomeSandboxClient } from "./home-sandbox/sdk/typescript/src/index.ts";

const out = await new HomeSandboxClient().withSandbox({ base: "dev" }, (sb) => sb.exec(["uname", "-a"]));
console.log(out.stdoutText);
```

From an agent, over **MCP** (stdio; the configuration most clients take):

```json
{
  "mcpServers": {
    "home-sandbox": {
      "command": "hsbx",
      "args": ["mcp"],
      "env": { "HSBX_TOKEN_FILE": "/home/me/.config/hsbx/token" }
    }
  }
}
```

| `hsbx mcp` | |
|---|---|
| `--sandbox work` | keeps the agent to one sandbox: it can neither create nor list others |
| `--read-only` | only the 12 tools that change nothing |
| `--allow-tools A,B`, `--deny-tools A,B` | a policy of your own; a name it does not know stops it from starting |
| `--max-output-bytes N` | the most output of one `sandbox_exec`, `files_read` or `process_output`, 65536 by default; the list tools are not capped |

The policy is checked on every call. Minting tokens, building bases and bulk-kill are never tools. The agent acts with the
token it is given: prefer a scoped one to the root token.

**Agent skill:** [`skills/home-sandbox`](../skills/home-sandbox/SKILL.md) tells an agent when and how to use all this, in
the open [agentskills.io](https://agentskills.io) format. Copy the folder to where your agent looks for skills.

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
| Read / write one file | `hsbx fs read work notes.txt` / `hsbx fs write work notes.txt -i notes.txt` |
| List / watch files | `hsbx fs ls work src --recursive` / `hsbx fs watch work src --recursive` |
| Start a process that outlives the client | `hsbx proc start work -- npm run dev` |
| List | `hsbx ls` |
| Destroy all with a label | `hsbx bulk-kill --label run=42` (first with `--dry-run` to see which) |
| Health | `hsbx status`, `hsbx doctor --smoke` |

### Files and detached processes

`hsbx fs` works on single files under `/workspace`: `stat`, `ls`, `read`, `write`, `mkdir`, `mv`, `rm`, `watch`. Paths
are relative to `/workspace` or absolute below it. One read or write carries at most 16 MiB; use `hsbx cp` for more.

`hsbx fs watch` prints one line per change (`seq`, `kind`, `path`). A line that starts with `OVERFLOW` means that
changes are missing there: list the directory again.

`hsbx proc` runs processes that go on when the client is gone:

```sh
hsbx proc start work -- npm run dev      # prints its id
hsbx proc attach work PROC_ID            # output so far, then live; Ctrl-C leaves it running
hsbx proc attach work PROC_ID --cursor N # go on from byte N of its output
hsbx proc ls work
hsbx proc rm work PROC_ID --force        # kill it and forget it
```

| Limit | Value |
|---|---|
| Output kept per process | the newest 1 MiB (`--buffer`, 4 KiB to 4 MiB); `attach` says when older output is gone |
| An exited process is kept for | 5 minutes (`--retain`, up to 1 hour), or until a new one needs the room |
| Processes per sandbox | 32, of which 16 running; 16 MiB of output buffers together |

They need a sandbox whose base has this release's guest agent; on an older one they answer `501 unsupported`.

### Give a client less than the root token

The root token may do everything. For CI, scripts or another person, mint a token with only the scopes it needs. It is
printed once.

```sh
sudo hsbx --token-file /etc/home-sandbox/api-token token create --name ci --scope read,exec --sandbox work --ttl 7d
```

| Scope | Allows |
|---|---|
| `read` | health and metrics; listing and showing sandboxes, bases and warm bases |
| `exec` | running commands and shells; `hsbx proc` |
| `files` | `hsbx export`, downloads with `hsbx cp`, `hsbx fs` |
| `ports` | opening and revoking endpoints |
| `lifecycle` | creating, changing, stopping, resuming and destroying sandboxes; saving and deleting warm bases (not with `--sandbox` or `--label`) |
| `bases` | `hsbx bases build` and `hsbx bases gc` (not with `--sandbox` or `--label`) |

| Option | Effect |
|---|---|
| `--sandbox ID\|NAME` | only this sandbox; it cannot create others |
| `--label K=V` (repeatable) | only sandboxes with all of these labels, and new ones must carry them |
| `--ttl 30m\|24h\|7d` | lifetime, 1 minute to 1 year (default 24 hours) |
| `--never-expires` | no expiry |

`exec` runs any command in a sandbox, so it can read and write that sandbox's files too. List tokens with
`hsbx token ls [--all]` and revoke one with `hsbx token revoke TOKEN_ID`. A revoked or expired token is refused from its
next request on; a command or shell already running goes on to its end, and an endpoint it opened stays until it
is revoked or the sandbox stops. `hsbx fs watch` and `hsbx proc attach` end within 5 seconds; the process itself goes on.
Replacing the root token does not revoke the tokens it minted.

`--sandbox` and `--label` hide other sandboxes; they do not split the host. All tokens share its VM, memory and disk
limits, and creating or resuming a sandbox may evict other stopped ephemeral ones. Warm bases are shared too: a token
that can create sandboxes can start one from any warm base and read its contents, so keep secrets out of them. Clients
that must not affect each other need separate hosts (see [SECURITY.md](../SECURITY.md)).

### Destroy sandboxes by label

`hsbx bulk-kill` destroys every sandbox that has all the given labels, disks included. At least one `--label` is
required.

```sh
hsbx bulk-kill --label env=ci --label run=42 --dry-run     # what would go
hsbx bulk-kill --label env=ci --label run=42
```

| Option | Effect |
|---|---|
| `--state S` (repeatable) | only sandboxes in this state (`starting`, `running`, `stopping`, `stopped`, `failed`) |
| `--dry-run` | change nothing |
| `--force` | persistent sandboxes too (skipped without it) |

It exits 1 when a sandbox could not be destroyed, for example because an export or a resume kept it busy. Run it again
to retry.

### Metrics

`GET /metrics` serves OpenMetrics text. Give the scraper a token of its own, with the scope `read` and neither
`--sandbox` nor `--label`:

```sh
sudo hsbx --token-file /etc/home-sandbox/api-token token create --name prometheus --scope read --never-expires
```

```yaml
scrape_configs:
  - job_name: home-sandbox
    authorization:
      credentials_file: /etc/prometheus/home-sandbox-token
    static_configs:
      - targets: ["127.0.0.1:7420"]
```

Bases shipped with a release:

| Base | Contents |
|---|---|
| `base` | Ubuntu 24.04, git, curl, jq, ripgrep, fd, rsync, ssh client (no Docker) |
| `dev` | `base` + build tools, Node.js 24 + pnpm, Bun, Python 3 + uv, Go, Rust |
| `docker` | `dev` + Docker Engine (starts at boot), Compose and Buildx |

## A base from an OCI image

```sh
sudo hsbx bases build --from-image python:3.13          # installs the base python-3.13
sudo hsbx run --base python-3.13 -- python3 --version
```

Any `linux/amd64` image works, one without a shell included; neither the host nor the client needs Docker. The build runs
in a throwaway sandbox on `base` (or `--builder-base`). Commands get the image's environment, working directory and user;
its entrypoint is not run. `hsbx bases` shows which image a base came from; `--replace` builds it anew.

| For | Option |
|---|---|
| a name of your own | `hsbx bases build my-python --from-image ...` |
| a private registry | `--registry-user U --registry-pass-stdin < password-file`, or `--registry-token-stdin` |
| a big image | `--disk 32 --mem 4096 --timeout 600`, and on the host `SBX_BASE_BUILD_MAX_UNPACKED_BYTES`, `SBX_BASE_BUILD_MAX_BYTES`, `SBX_BASE_BUILD_TIMEOUT_S` in `/etc/home-sandbox/daemon.env` |

An `isolated: true` create (API) from a warm base on such a base removes the credential files under the image's own home
too, and those its environment puts elsewhere (`CARGO_HOME`, `DOCKER_CONFIG`, `KUBECONFIG` and the like). They are still
removed after `hsbx rebase` moved the sandbox to another base. When the image gives such a place as a relative path, with
`..` or through a broken symlink, or has a symlink where the file would be, the create is refused; so it is on a base built
by a release that knew fewer such places, until that base is built again. It needs a `/bin/sh` in the image: on one without a shell
(distroless, `scratch`) the create fails.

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
