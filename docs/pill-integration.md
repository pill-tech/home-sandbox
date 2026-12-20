# Using Home Sandbox with Pill

Home Sandbox runs on its own: `home-sandboxd`, the `hsbx` CLI and the generic `base` / `dev` / `docker` images need
nothing from Pill. This page is for operators who also run a [Pill](https://pill.dev) hub and want its sandboxed
threads to run in their Home Sandbox host. Everything here is optional and lives outside the open-source core:

| Piece | Where | What it adds |
|---|---|---|
| `pill-sandbox-home` | `orchestrator/crates/pill-sandbox-home` | Pill Sandbox Plugin API v1 (+ v1.1 `endpoint`, `resume`, warm bases) over the daemon's HTTP API |
| Pill pack bases | `guest/packs/pill/` | `pill-agent` (on `dev`) and `pill-rust` (on `docker`): Pill's sandbox runtime, managed CLI harnesses, adapters |
| HTTP bridge | `home-sandbox-http-bridge-proxy` (`orchestrator/crates/sbx-http-bridge`) | an allow-list proxy so sandboxes can reach one inference endpoint and nothing else |

## 1. Attach `pill-sandbox-home` to a hub

The release tarball installs `/usr/local/bin/pill-sandbox-home` next to `hsbx`. It reads no file and keeps no state:
every call is one command, one JSON object on stdout.

```sh
pill-sandbox-home describe
```

`describe` needs no network and no key. It names the one secret the hub must provide, `HOME_SANDBOX_TOKEN`, and the
v1.1 capabilities (`endpoint`, `resume`, `closed_inbound: home-only`).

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
- The plugin scrubs the credential, the token and any `_token=` URL key from everything it prints, panics included.

### Register and test

Register the binary as a sandbox plugin in your hub (Pill's own plugin documentation has the exact steps for your hub
version), give it the credential, then run the hub's conformance test against the live daemon:

```sh
HOME_SANDBOX_TOKEN="$CRED" PILL_SANDBOX_CREDENTIAL="$CRED" \
  pill-hub plugin test /usr/local/bin/pill-sandbox-home --live
```

`--live` creates a real sandbox (`create --image default` -> `status` -> `exec` -> `sync` -> `destroy`) and checks
that no secret ever appears in the output. Without `--live` only `describe` and the offline checks run.

Failover belongs to the hub: an unreachable, paused or full daemon is refused fast (`unavailable` within the 350 ms
connect timeout, `provider_paused`, `capacity_exhausted`) and never retried elsewhere by the plugin.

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

## 3. Inference through the HTTP bridge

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
