# Using Home Sandbox with Pill

Home Sandbox runs on its own: `home-sandboxd`, the `hsbx` CLI and the generic `base` / `dev` / `docker` images need
nothing from Pill. This page is for operators who also run a [Pill](https://pill.dev) hub and want its sandboxed
threads to run in their Home Sandbox host. Everything here is optional and lives outside the open-source core:

| Piece | Where | What it adds |
|---|---|---|
| `pill-sandbox-home` | `orchestrator/crates/pill-sandbox-home` | Pill Sandbox Plugin API v1 (+ v1.1 `endpoint`, `resume`, warm bases, v1.2 sizing, v1.4 `endpoint-revoke`) over the daemon's HTTP API |
| Pill pack bases | `guest/packs/pill/` | `pill-agent` (on `dev`) and `pill-rust` (on `docker`): Pill's sandbox runtime, managed CLI harnesses, adapters |
| HTTP bridge | `home-sandbox-http-bridge-proxy` (`orchestrator/crates/sbx-http-bridge`) | an allow-list proxy so sandboxes can reach one inference endpoint and nothing else |

## 1. Attach `pill-sandbox-home` to a hub

The release tarball installs `/usr/local/bin/pill-sandbox-home` next to `hsbx`. It reads no file and keeps no state:
every call is one command, one JSON object on stdout.

```sh
pill-sandbox-home describe
```

`describe` needs no network and no key. It names the one secret the hub must provide, `HOME_SANDBOX_TOKEN`, and the
v1.1 capabilities (`endpoint`, `resume`, `closed_inbound: home-only`), the v1.4 capability `endpoint_revoke` and the
v1.2 `resources`: the sizes below, with `max_vcpu` 16, `max_ram_gb` 32 and the 2 vCPU / 2 GB default.

### The credential

The hub passes the secret as `PILL_SANDBOX_CREDENTIAL` (else `HOME_SANDBOX_TOKEN` is read). It is either the bare API
token or, for a daemon that is not on the hub's own machine, the URL and token packed into one JSON value:

```json
{"url": "http://192.0.2.10:7420", "token": "<contents of /etc/home-sandbox/api-token>"}
```

- The token is the daemon's `/etc/home-sandbox/api-token` (`0600 root:root`, written by `hsbx init` / the installer).
  Copy it into the hub's secret store; never into a file the plugin reads, a command line or a log.
- Without a packed `url`, the plugin uses `HOME_SANDBOX_URL`, else `http://127.0.0.1:7420`.
- A daemon bound to a tailnet address (`install.sh --bind tailscale`) is reached as `http://100.64.0.10:7420` style
  URLs; keep the bind off public interfaces.
- An optional `"default_image"` names the base that `--image default` (or a size alone) boots instead of `generic`:
  `{"url": "...", "token": "...", "default_image": "heavy-ci"}`. It is a base name without a size
  (`[a-z0-9][a-z0-9._-]*`); any other value is refused as `bad_credential`. Naming one also leaves the size of a job
  that asks for none to that daemon's own defaults (below). Prefer the variable below: a hub may treat every value in
  the credential as secret, and then refuses a `list` that names the image (`the plugin printed its secret back`).
- `PILL_SANDBOX_HOME_DEFAULT_IMAGE` in the plugin's environment (below) does the same for a credential that names no
  `default_image` (a bare token included). The credential's own wins; an invalid name is `bad_credential` here too.
- `PILL_SANDBOX_HOME_CONNECT_MS` in the plugin's environment is the TCP connect timeout: 350 ms when it is unset, `0` or
  not a number, 5000 at most. Leave it unset for a host on your LAN, so an offline one is refused within half a second;
  raise it (`3000`, say) for one across a WAN. A request never waits longer to connect than it may take in all.
- The plugin scrubs the credential, the token and any `_token=` URL key from everything it prints, panics included.

### The plugin's environment

The hub clears the environment before it runs a plugin, so a `PILL_SANDBOX_HOME_*` variable set on the hub's own service
does nothing. Register a small wrapper as the plugin instead, one for each provider that needs its own settings:

```sh
#!/bin/sh
export PILL_SANDBOX_HOME_DEFAULT_IMAGE=heavy-ci
export PILL_SANDBOX_HOME_CONNECT_MS=3000
export PILL_SANDBOX_HOME_HEAVY_ONLY=1
exec /usr/local/bin/pill-sandbox-home "$@"
```

`PILL_SANDBOX_HOME_HEAVY_ONLY` (`1` or `true`) is for a host that only runs heavy jobs: `describe` then says
`endpoint: false`, `endpoint_revoke: false` and `warm_bases: false`, and the plugin refuses `endpoint`,
`endpoint-revoke` and `warm` as `unsupported` (exit 3).

### Endpoints (v1.1, v1.4)

```sh
pill-sandbox-home endpoint -- <id> --port 8931 [--public]
# {"url": "https://...", "port": 8931, "public": false, "lifetime": "until_stopped"}
pill-sandbox-home endpoint-revoke -- <id> --port 8931 [--public]
# {"port": 8931, "public": false, "revoked": true, "was_open": true}
```

- `lifetime` is `until_stopped`: the URL works until the sandbox stops, sleeps or is destroyed, or until it is revoked.
  `expires_at` (Unix seconds) is passed on when the daemon gives one; it gives none today.
- `endpoint-revoke` closes one endpoint: a private one's URL and session cookie are refused, a public one's port is
  closed, and its open requests and WebSockets are cut. The sandbox's other ports stay open, and so does the other visibility of the same port: `--public` revokes
  the public endpoint, no flag the private one. Doing it again is fine (`was_open: false`); a sandbox that does not
  exist is `not_found`. It waits for any lifecycle operation in progress on the sandbox (a start, a stop, a warm save, a
  change to persistent), at most 5 s (`timeout`; ask again).
- Private: `endpoint` after a revoke gives a new URL, and the old one never works again.
- Public: the URL has no key, only a port from the host's range (`SBX_ENDPOINT_PUBLIC_PORT_START` to
  `SBX_ENDPOINT_PUBLIC_PORT_END`). A revoked port may be reused by the next public endpoint, of this sandbox or another
  one, and the old URL then reaches that endpoint. Do not treat a revoked public URL as dead for good.
- `endpoint-revoke` needs a daemon with `DELETE /v1/sandboxes/{id}/endpoints/{port}`: upgrade the daemon before the
  plugin. An older one answers `not_found` (`no such route`), and the endpoint stays open.

### Sizes (v1.2)

| Size | vCPU | RAM | Disk (sparse) |
|---|---|---|---|
| `micro` | 1 | 1 GB | 8 GB |
| `small`, `default` (alias `thread`) | 2 | 2 GB | 16 GB |
| `medium` | 4 | 8 GB | 32 GB |
| `large` | 8 | 16 GB | 112 GB |
| `xlarge` | 16 | 32 GB | 128 GB |

The disk is a sparse file: it takes host space only as the sandbox writes. home-sandboxd takes 4 to 256 GB (`disk_gib`).
**Upgrade the daemon before the plugin**, to v1.1.0 or later on every host the plugin serves: a daemon up to v1.0.2 stops at
64 GB and refuses this `large` and `xlarge` as `invalid_input` (exit 2), not as a capacity error. To roll a daemon back,
put the older plugin back first.

`create` takes a size as `--size <name>`, or as before in the image (`--image <base>:<size>`, `--image <size>`):

- `--vcpu <1-16>` and `--ram-gb <1-32>` override the size's CPU and RAM; its disk stays.
- `--image default --size xlarge` is an `xlarge`. Any other image size that differs from `--size` is refused
  (`invalid_input`, exit 2), as are unknown sizes and numbers out of range.
- A base named without a size (`--image <base>`) gets the daemon's own defaults (`SBX_DEFAULT_VCPU`,
  `SBX_DEFAULT_MEM_MIB`, `SBX_DEFAULT_DISK_GIB`) for whatever is not given.
- `--image default` alone is what the hub sends for a job that asks for no size. What it means depends on
  whether the credential or the environment names a default image:

| Arguments | No default image (a thread host) | With a default image (a heavy-job host) |
|---|---|---|
| `--image default` | the `default` size: 2 vCPU / 2 GB / 16 GB | the daemon's `SBX_DEFAULT_*`, all three |
| `--image default --vcpu N` | N vCPU / 2 GB / 16 GB | N vCPU, the rest `SBX_DEFAULT_*` |
| `--image default --ram-gb N` | 2 vCPU, N GB; disk 128 GB from 32 GB of RAM, 112 GB from 16 GB, 32 GB from 8 GB, else 16 GB | N GB; disk 128 GB from 32 GB of RAM, 112 GB from 16 GB; the rest `SBX_DEFAULT_*` |
| `--image default --size S` | size S | size S |

- The same disk rule holds for `--image <base> --ram-gb N`: 128 GB from 32 GB of RAM, 112 GB from 16 GB; from 8 GB, 32 GB
  without a `default_image` and the daemon's default with one, so asking for more RAM never shrinks the disk (as long as
  `SBX_DEFAULT_DISK_GIB` is at most 112).
- `--from <warm base>` keeps the warm base's disk; `--size` (other than `default`), `--vcpu` and `--ram-gb` set CPU and
  RAM only.

### Register and test

Register the binary as a sandbox plugin in your hub (Pill's own plugin documentation has the exact steps for your hub
version), give it the credential, then run the hub's conformance test against the live daemon (with the wrapper's path if
you registered one: the test clears the environment too):

```sh
HOME_SANDBOX_TOKEN="$CRED" PILL_SANDBOX_CREDENTIAL="$CRED" \
  pill-hub plugin test /usr/local/bin/pill-sandbox-home --live
```

`--live` creates a real sandbox (`create --image default` -> `status` -> `exec` -> `sync` -> `destroy`) and checks
that no secret ever appears in the output. Without `--live` only `describe` and the offline checks run.

Failover belongs to the hub: an unreachable, paused or full daemon is refused fast (`unavailable` within the
connect timeout, 350 ms unless raised, `provider_paused`, `capacity_exhausted`) and never retried elsewhere by the plugin.

## 2. Build the Pill pack bases

Pill's sandboxed threads expect `pill-node`, `pill-shim`, the managed CLI harnesses in `/opt/pill-harnesses/managed`
and the reserved sandbox-server port `41932`. The generic bases carry none of these; the pack layers them on top:

| Pack base | Built on | Adds | Docker at boot |
|---|---|---|---|
| `pill-agent` | `dev` | `pill-node`, `pill-shim`, six managed harnesses, IS_SANDBOX=1 `claude` wrapper, Antigravity adapters, port 41932 reserved | no |
| `pill-rust` | `docker` | the same runtime + musl Rust target, `musl-tools`, `clang`, `lld` | yes |

On a disposable Linux build box with Docker (never on the sandbox host itself):

```sh
# The generic images first (static musl sbx-guest-agent from `cargo build --release -p sbx-guest-agent
# --target x86_64-unknown-linux-musl`):
guest/build-oss-bases.sh --agent target/x86_64-unknown-linux-musl/release/sbx-guest-agent --out out/oss-bases
# Then the pack, on the images just built:
guest/packs/pill/build-pill-pack.sh --out out/pill-pack
# Re-check a packed image later:
guest/packs/pill/build-pill-pack.sh --verify out/pill-pack/pill-agent.erofs
```

Pins come from `guest/packs/pill/versions-pill.env` (`PILL_VERSION`, `PILL_URL`, `PILL_SHA256`, the harness
versions, the Antigravity adapters' URL + SHA-512), `guest/versions-oss-toolchains.env` (the musl Rust std) and
`host/pill-harness-pins.json` (Pill's pins file, verbatim). Every download is refused on a digest mismatch, and each image's own `pill-node install-harness` must take the bake offline on a
read-only root before it is packed. Bump `PILL_VERSION` together with the pins file whenever the hub moves to a new
release, or the hub's warm-base staging will refuse the bake.

Install the result on the daemon host like any base (`<pool>/bases/.store/<sha256>.erofs` with a
`<pool>/bases/<name>.erofs` link) and point the hub's default image at `pill-agent`.

## 3. A dedicated heavy-job host

Builds, test suites and Docker jobs need full cores and real RAM, so give them their own bare-metal host instead of the
one that runs many small thread sandboxes. The hub then sees two Home Sandbox providers.

**Base.** Jobs that name no image boot the credential's `default_image`. Use a base that starts Docker at boot (one
without `/etc/home-sandbox/no-docker-autostart`), such as the pack's `pill-rust`, or a `heavy-ci` base layered on it with
what your CI needs: the shared libraries of headless Chromium / Playwright, `ccache`, `cmake`, `ninja-build`, `mold`,
`protobuf-compiler` with `libprotobuf-dev`, `libclang-dev`, and for Windows cross-checks `rustup` with the MSVC target,
`clang-19`, `lld-19`, `llvm-19`, `nasm` and `cargo-xwin` (built against glibc: the
project's static musl binary stalls in KVM guests); `uv`, `sudo` and `ruby` if your scripts call them. Pack and install it like any base, as
`<pool>/bases/heavy-ci.erofs`. Install `generic`, `pill-rust` and any other base your jobs name beside it: a job that names
one the host does not have (`image: "pill-rust"`, say) fails with `not_found`.

**Daemon.** Do not overcommit. For 128 GiB of RAM and 64 hardware threads, in `/etc/home-sandbox/daemon.env`:

| Key | Value | Why |
|---|---|---|
| `MAX_VMS` | `16` | an upper bound; at the 8 GiB default RAM binds first (below) |
| `SBX_VCPU_BUDGET` | `64` | 1:1 over the hardware threads |
| `MAX_ALLOCATABLE_RAM_MIB` | `114688` | 112 GiB nominal, below physical RAM |
| `HOST_RESERVE_MIB` | `16384` | page cache, Btrfs and the kernel under heavy IO |
| `SBX_DEFAULT_VCPU` / `_MEM_MIB` / `_DISK_GIB` | `4` / `8192` / `64` | a job without a size (needs `default_image`, below) |
| `SBX_VMM_OVERHEAD_MIB` | `128` | page tables of 16-32 GiB guests |
| `SBX_OCI_CACHE_RESERVE_GIB` | `150` | Docker layer cache; equal to `OCI_CACHE_MAX_GB` in `oci-cache.env` |
| `SBX_STOPPED_TTL_S` | `86400` | stopped jobs kept 24 h |
| `SBX_RESUME_RESERVE_VMS` / `_VCPU` / `_RAM_MIB` | `0` | no sleeping threads to wake |
| `SBX_MAX_CONCURRENT_SYNCS` | `8` | many jobs copying results back |

`home-sandboxd --check-config` validates the file before a restart.

*Capacity.* A create needs `MemAvailable - HOST_RESERVE_MIB` to cover its RAM plus `SBX_VMM_OVERHEAD_MIB`, and the same for
every VM still starting. On 128 GiB that binds before the 112 GiB budget: with about 124 GiB available when idle, and
guests that use all their RAM, one size at a time fits 3 `xlarge` (one `medium` beside them, no `large`), 6 `large` or 13
`medium` / default jobs. The next create gets a fast `capacity_exhausted`.

*Disk.* A running sandbox counts at its whole disk size, not at what it has written: 112 GB for a `large`, 128 GB for an
`xlarge`. All of them, the bases and `SBX_OCI_CACHE_RESERVE_GIB` must fit `SBX_ACTIVE_BUDGET_PCT` of the pool, and what
they may still write must fit above `DISK_FLOOR_PCT`, so sparse disks never fill the host. On a small pool this can bind
before CPU or RAM: 1.75 TiB at 85 % with a 200 GiB cache reserve holds 11 `large` or 10 `xlarge`.

*Raising the reserve.* `SBX_BALLOON_RECLAIM_LOW_MIB` (24576 unless set) must stay above `HOST_RESERVE_MIB`, and
`SBX_BALLOON_RECLAIM_HIGH_MIB` at or above it: `HOST_RESERVE_MIB=24576`, for a 256 GiB host, also needs
`SBX_BALLOON_RECLAIM_LOW_MIB=40960` and `SBX_BALLOON_RECLAIM_HIGH_MIB=57344`.

*Never on a thread host.* These values drop the resume reserve and cut `SBX_STOPPED_TTL_S`: on a host with a longer one (14
days, say) the daemon destroys every thread that slept for more than 24 h after its restart.

**Provider.** Register `pill-sandbox-home` in the hub's Places a second time, as its own provider:

1. Credential: `{"url": "http://<host>:7420", "token": "<its api-token>"}`, with a wrapper (section 1) that exports
   `PILL_SANDBOX_HOME_DEFAULT_IMAGE=heavy-ci`. Without a default image, a job that names no image and no size gets 2
   vCPU / 2 GB / 16 GB of `generic`.
2. Turn heavy jobs on for this provider (`use_for_heavy_jobs: true`) and leave them off for the thread host.
3. Set its largest job size to `xlarge` (16 vCPU / 32 GB) and its `max_jobs` to no more than `MAX_VMS`.
4. Export `PILL_SANDBOX_HOME_HEAVY_ONLY=1` in the wrapper if the host serves no endpoints.
5. Run the hub's conformance test (above) on the wrapper, with this credential, before sending it work.

**Caches.** The local image cache serves Docker layers to every job. Pill's sandboxes are ephemeral, so Cargo, pnpm, Go and
Playwright browser caches last only as long as their sandbox. To keep them across jobs, save a warm base with the caches
filled and create with `--from`, or run the job in a persistent sandbox made through the daemon's API
(`"persistent": true`) and reuse it. The plugin itself never makes persistent sandboxes.

## 4. Inference through the HTTP bridge

Sandboxes can never reach the host's LAN, tailnet or loopback (the `blocked4` set of the host firewall). When an
agent inside a sandbox needs one inference router or gateway that lives on such an address, run the HTTP bridge:
`home-sandbox-http-bridge-proxy` listens on the sandbox bridge address and forwards an allow-list of requests to one
pinned numeric IPv4 upstream.

```sh
home-sandbox-http-bridge-proxy --listen 10.200.0.1:8318 --upstream 192.0.2.20:8317 \
  --profile inference --max-conns 512 --max-conns-per-ip 32
```

- `--profile inference` (the default) allows the OpenAI, Anthropic and Gemini API routes only; `--routes FILE` takes a
  validated JSON route table instead. Every other method or path, any `Upgrade` / WebSocket / h2c request and any
  path trick (`..`, `//`, encoded `/`) is answered `403` and never reaches the upstream.
- `Host` is rewritten to the upstream, `Cookie` / `Origin` / `Forwarded` / `X-Forwarded-*` are dropped,
  `Authorization` and the providers' API-key headers pass unchanged.
- Open the port to sandboxes in the host table with `SBX_HTTP_BRIDGE_PORT=8318` in `/etc/home-sandbox/egress.env`
  (the installer's `--with-http-bridge` does this and installs the socket-activated unit); each sandbox source is
  capped at 64 connections there before the proxy's own per-source cap.
- Inside a sandbox, point the agent's API base URL at `http://10.200.0.1:8318`.

## Security notes

- The Pill pack and this page are not part of the open-source core: the core's hygiene gate
  (`scripts/lib/oss_hygiene.py --core-pill-check`) keeps Pill names out of the daemon, CLI, API, installers and
  generic bases; `guest/packs/pill/` and this page are checked for site and personal identifiers only.
- The plugin never reads the token from disk; the daemon's token file stays `0600 root:root` on the host.
- For `--isolated` creates, add `SBX_ISOLATE_SCRUB_EXTRA=.pill` and `SBX_ISOLATE_PRESERVE=.pill/bin` to
  `/etc/home-sandbox/daemon.env`: the daemon then scrubs `~/.pill` (all but the staged `~/.pill/bin`) on top of its own
  credential stores, so a warm base never hands one thread's Pill state to the next.
