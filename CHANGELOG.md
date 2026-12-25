# Changelog

## [1.1.0] - 2026-12-24

Scoped tokens, files and detached processes over the API, bases from OCI images, Python and TypeScript SDKs, an MCP
server, and VMMs confined with Landlock and cgroup v2.

### Upgrading
- Upgrade the daemon before `pill-sandbox-home` and the SDKs. Its new requests are `404` or refused on v1.0.2.
- Rebuild the bases: files, detached processes, builds from OCI images and `binfmt_misc` need this release's guest
  agent in them (`501 unsupported`, or a failed build, on older ones).
- **The daemon does not start on a kernel without Landlock** (Linux 5.13 or later has it) unless `SBX_VMM_LANDLOCK` is
  `best-effort` or `off`.
- Before a rollback, delete the new keys from `daemon.env`: older binaries refuse them.

### SDKs, MCP and an agent skill
- Python SDK (`sdk/python`, 3.10+, blocking and asyncio) and TypeScript SDK (`sdk/typescript`, Node.js 20+), neither with
  a dependency: sandboxes, streamed commands, files and watches, detached processes, endpoints, bases, warm bases, scoped
  tokens, bulk-kill and metrics. `with client.sandbox("dev") as sb:` creates a sandbox and destroys it after the block.
- `hsbx mcp`: 29 tools for an agent over the Model Context Protocol, on stdin and stdout. `--read-only`, `--allow-tools`,
  `--deny-tools` and `--sandbox` are checked on every call; output is capped by `--max-output-bytes`. Tokens, base builds
  and bulk-kill are not among the tools.
- `skills/home-sandbox`: a portable agent skill (agentskills.io).
- `scripts/generate-sdks.py` makes the SDKs' types from `api/openapi.yaml`; the static gate fails when they differ.
- `sdk/conformance`: one set of cases that both Python clients, the TypeScript one and `hsbx` pass alike.
- `hsbx`: when the daemon refuses a large request body before reading it all, its answer is the error shown, not the
  broken connection.

### Bases from OCI images
- `hsbx bases build [NAME] --from-image python:3.13` (`POST /v1/bases/build`) makes a base from any `linux/amd64` OCI
  image: Debian, Alpine, distroless, even `scratch`. No Docker is needed on the host or the client. The image is pulled,
  checked against its digests, unpacked and packed inside a throwaway sandbox; the daemon only takes back one EROFS file,
  which it checks and installs atomically. `--replace` replaces a base; sandboxes already on it keep their image,
  stopped ones included. Device nodes in an image are left out.
- Commands and detached processes in a sandbox on such a base run with the image's `Env`, `WorkingDir` and `User`. Its
  `Entrypoint` and `Cmd` are not used. Nothing written inside the sandbox changes that `User`, and new files the API
  writes to `/workspace` belong to it.
- `isolated` creates also remove the credential files in the image's own home, wherever it is, and those its environment
  puts elsewhere (`CARGO_HOME`, `DOCKER_CONFIG`, `KUBECONFIG` and the like), also after a rebase onto another base. They
  need a `/bin/sh` in the image.
- Private registries: `--registry-user` with `--registry-pass-stdin`, or `--registry-token-stdin`
  (`HSBX_REGISTRY_PASSWORD` / `HSBX_REGISTRY_TOKEN`). Credentials are never an argument, stored or logged.
- `GET /v1/bases` and `hsbx bases` say which image, by digest, such a base came from; `DELETE /v1/bases/gc` removes that
  record with the base.
- New errors: `base_exists` (409), `base_too_large` (413), `base_build_failed` (422), `base_build_timeout` (504).
- New settings, all optional: `SBX_BASE_BUILDER_IMAGE`, `SBX_MAX_CONCURRENT_BASE_BUILDS` (1), `SBX_BASE_BUILD_TIMEOUT_S`
  (600), `SBX_BASE_BUILD_MAX_BYTES` (4 GiB), `SBX_BASE_BUILD_MAX_UNPACKED_BYTES` (8 GiB) and
  `SBX_BASE_BUILD_ALLOW_INSECURE_HTTP` (off; a registry on a loopback or private address only).
- An `isolated` create is `409` when a sign-in's place is itself a symlink in the image, or when the base, or one its warm
  base was on before a rebase, was built by a release that knew fewer such places.

### Files and detached processes
- Files: `GET` / `PUT /v1/sandboxes/{id}/files/content` (up to 16 MiB), `files/stat`, `files/list`, `files/mkdir`,
  `files/move` and `DELETE .../files`, all confined to `/workspace`. A write replaces the file in one step.
- `GET .../files/watch`: changes to files as Server-Sent Events. Missed changes are always reported (`overflow`).
- Detached processes: `POST` / `GET /v1/sandboxes/{id}/processes`, and `GET`, `DELETE`, `output`, `stdin` and `signal` of
  one. A process outlives the request that started it. Its output is kept in a ring buffer and read by cursor, so a
  client can reconnect without losing or repeating a byte.
- File watches, process output streams and file reads end within 5 seconds once their token is revoked or expired, or
  their sandbox is relabelled out of its reach.
- File contents: at most 16 reads and 4 writes run at once on a sandbox (128 and 16 on a host). More wait up to 30
  seconds, then `429 too_many_requests`.
- `hsbx fs stat|ls|read|write|mkdir|mv|rm|watch` and `hsbx proc start|ls|status|attach|stdin|signal|rm`.
- At most 128 requests at once are served in a sandbox; signals, kills, shutdown, snapshots and endpoint connections
  always get through.

### Scoped API tokens
- Scoped, expiring API tokens (`hsbx_tok_...`), so a client no longer needs the root token. The root token mints, lists
  and revokes them (`POST` / `GET /v1/tokens`, `DELETE /v1/tokens/{id}`); it works as before everywhere.
  - Scopes: `read`, `exec`, `files`, `ports`, `lifecycle`, `bases`. A route outside a token's scopes is
    `403 forbidden`. `ports` opens and revokes endpoints; `bases` builds and garbage-collects bases.
  - A token may be bound to one sandbox or to labels. Every other sandbox is then `404 not_found`, exactly as if it did
    not exist, and is left out of lists and counts. Building bases, and saving, replacing and deleting warm bases, is
    `403` for it. No scoped token gets into the sandbox a base is being built in.
  - Label keys starting with `home-sandbox/` are now the daemon's own: a create or a `PATCH` that sends one is
    `400 invalid_input`.
  - A token expires after 24 hours unless its creator says otherwise. Revoking it holds from the next request on, and
    for one whose body has not arrived yet (at most 30 seconds, then `408 request_timeout`).
  - The token is shown once; the daemon keeps only a digest.
- `hsbx token create`, `hsbx token ls` and `hsbx token revoke`.
- Every `401` now has the message `unauthorized` (was `missing or wrong bearer token`); its code is unchanged.
  A request with more than one `Authorization` header is `401`.
- A scoped token's request body that is too long is now a JSON `413 payload_too_large` (was plain text).

### Bulk-kill and metrics
- `POST /v1/sandboxes/bulk-kill` destroys every sandbox with the given labels, optionally only in some `states`.
  - `labels` is required. Persistent sandboxes are skipped unless `force` is true. `dry_run` only reports.
  - The answer lists each match as killed, skipped or failed. A sandbox that stays busy for 5 seconds fails on its own
    and does not hold up the others.
  - It needs the scope `lifecycle`; a token bound to a sandbox or to labels reaches only its own sandboxes.
- `hsbx bulk-kill --label K=V [--state S] [--dry-run] [--force]`. It exits 1 when a sandbox could not be destroyed.
- `bulk-kill` is now a reserved sandbox name, like `count`. An existing sandbox of that name is reachable by its id.
- `GET /metrics` serves OpenMetrics 1.0 text for Prometheus: sandboxes, admission and boot times, HTTP requests, CPU,
  memory, disk and VMM confinement. It needs the root token or an unbound one with the scope `read`. It never contains
  tokens, sandbox ids, names or labels.

### Security
- Every Firecracker VMM is confined with Landlock to its own files: its disk, its run directory, its base and the guest
  kernel (read-only), and the devices it needs. On by default (`SBX_VMM_LANDLOCK`).
- Every VMM runs in its own cgroup v2 with CPU, memory, swap and process limits, and optional I/O limits
  (`SBX_CGROUP_*`), inside the subtree systemd delegates to `home-sandboxd.service` (`Delegate=cpu memory io pids`,
  systemd 251 or later). The unit's capabilities are unchanged. `SBX_VMM_CGROUP=enforce` makes this a requirement.
- A VMM over its memory limit is slowed down (`memory.high`: RAM + 1/64 + 256 MiB) and killed only 1 GiB above that
  (`memory.max`). Each VMM's process starts inside its cgroup (`clone3`), which keeps launches fast.
- `install.sh` checks that Landlock is active before it installs anything.
- `isolated` creates also remove `~/.config/git/credentials`, `~/.config/op`, `~/.bundle/config`, RubyGems' key in
  `~/.local/share/gem/credentials` and Composer's `auth.json` (`~/.composer`, `~/.config/composer`), on every base.

### Networking & Previews
- `DELETE /v1/sandboxes/{id}/endpoints/{port}[?public=true]` revokes one endpoint while its sandbox keeps running: its URL
  key and session cookie are refused (`403`), or its public port is closed, and its open requests, streaming responses
  and WebSockets are cut. The sandbox's other endpoints are not touched. Opening a private one again makes a new URL, and
  the old one stays refused. A public URL has no key: its port may be reused by a later public endpoint, of this sandbox
  or another one.
- `POST /v1/sandboxes/{id}/endpoints` answers `lifetime` (`until_stopped`).
- A revocation or a stop now closes the client connection of a response still being sent, so a client that stopped
  reading no longer holds its tunnel and connection slots.
- `pill-sandbox-home`: `endpoint-revoke`, the `endpoint_revoke` capability, and `lifetime` in `endpoint`'s answer.

### Sizing
- A sandbox's sparse disk may be up to 256 GiB (`disk_gib`, `hsbx --disk`, `SBX_DEFAULT_DISK_GIB`; it was 64). Admission
  is unchanged: a running sandbox counts at its whole disk size against the disk budget and the free-space floor.
- `pill-sandbox-home`: `large` has a 112 GiB disk and `xlarge` a 128 GiB one (both were 64), and so do `--ram-gb 16` and
  `--ram-gb 32` without a size. Upgrade the daemon first: v1.0.2 and older refuse more than 64 GiB. A small pool holds
  fewer of them at once (`docs/pill-integration.md`, section 3).

### Exec
- A WebSocket exec whose command exits while the client still sends stdin no longer ends in `connection reset by peer`
  with its output and exit code lost: after the exit the server reads and discards what the client sends until the
  client closes, for at most 2 s and 16 MiB.

### Guest
- `docker run --privileged --rm tonistiigi/binfmt --install arm64` now makes `docker run --platform linux/arm64` work:
  the guest mounts `binfmt_misc` at `/proc/sys/fs/binfmt_misc` on boot, so the handlers outlive the container that
  registers them. They live in memory: run `--install` again after a stop and resume. On a graceful stop
  `sbx-guest-agent` removes them before it remounts the disk read-only; they would otherwise leave ext4 errors on a disk
  formatted with `orphan_file`. Needs rebuilt bases.

### Lifecycle
- `DELETE` answers `500` when the sandbox could not be recorded as destroyed (it answered `200`); asking again finishes
  it. The daemon keeps the sandbox's lock until then, so a VM booted meanwhile is still watched.
- A sandbox that `failed` keeps its original `error` across a daemon restart, instead of `destroyed by startup
  reconcile`.
- When a sandbox's final state cannot be written, the journal says which state and error were lost.
- A `DELETE` that races another request on the same sandbox no longer leaves a lock entry in the daemon's memory.
- During a shutdown the daemon no longer waits for the lock of a sandbox whose VM just exited.
- A create or resume no longer fails now and then with `Connection refused` on Firecracker's API socket: the daemon waits
  until the socket accepts connections, not just until its file exists.

### CLI
- `hsbx bench`: create, ready, first-command, stop, resume and destroy times, burst creates and memory density of real
  sandboxes on a live daemon, with p50 / p95 / p99 and a JSON report ([docs/benchmarks.md](docs/benchmarks.md)).
- `hsbx run` and `hsbx shell` keep ignoring SIGHUP when started that way (`nohup`), instead of ending on a hangup.

### API
- `GET /v1/health` adds `ws_drain_peer_total`, `ws_drain_timeout_total` and `ws_drain_cap_total`: how those reads after
  an exec's exit ended (the client closed, 2 s ran out, 16 MiB were read).
- `GET /v1/health` adds `confinement` (`landlock`, `landlock_abi`, `cgroup_v2`).
- New error codes: `file_not_found`, `process_not_found`, `already_exists`, `is_a_directory`, `not_a_directory`,
  `not_empty`, `payload_too_large`, `too_many_requests`.

### Documentation
- `SECURITY.md`, `README.md` and `docs/architecture.md` no longer call the VMMs "jailed": Firecracker's `jailer` is not
  used and there is no chroot. They now list what confines a VMM.

## v1.0.2

Stopped sandboxes keep an intact disk.

### Lifecycle
- Clean guest shutdown: a graceful stop now ends every guest process (`SIGTERM`, then `SIGKILL`) and remounts the
  writable disk read-only before the VM powers off. Writes in flight are no longer cut, which could corrupt the disk of
  a sandbox that was stopped and resumed (SQLite `Error code 14` after a wake). Needs bases built with this release's
  `sbx-guest-agent`.
- Every new sandbox disk has an ext4 journal (16 MiB), ephemeral ones included.
- `resume` checks the disk first when it needs it: after a stop that was not clean, when the guest kernel recorded ext4
  errors, or when a disk without a journal was not cleanly unmounted (disks from earlier releases). An unprivileged
  `e2fsck` repairs it. When it cannot, a persistent sandbox stays `stopped` with its disk kept (`409 upper_corrupt`); an
  ephemeral one ends `failed` (`409 snapshot_expired`). When `e2fsck` could not do its job (killed for memory, not
  started, first timeout), the answer is `503` and the next `resume` tries again. At most `SBX_MAX_CONCURRENT_FSCK` (4)
  of these checks run at once.
- A `resume` that is still checking its disk when the daemon is paused or shut down is refused (`503`, the sandbox stays
  `stopped`) instead of booting a VM that the restart would destroy.
- A client that disconnects during `resume` no longer interrupts it.

### API
- `GET /v1/health` adds `fsck_runs_total`, `fsck_repairs_total` and `fsck_failures_total`.

## v1.0.1

Private endpoint TLS proxy session cookie and browser-preview hardening.

### Networking & Previews
- Private endpoint TLS proxy (`:7443`): authenticating with `?_token=<key>` now sets a scoped session cookie
  (`__Host-hsbx_ep=<key>; Path=/; Secure; HttpOnly; SameSite=Lax`) on the direct response, allowing multi-asset
  browser previews, WebSockets, and `curl -c/-b` cookie jars to load subresources without repeating `?_token=` on
  every request.
- Proxy-cookie isolation: `__Host-hsbx_ep` is stripped from forwarded `Cookie` headers, guest `Set-Cookie` headers
  targeting `__Host-hsbx_ep` are stripped, and guest `Clear-Site-Data` headers are stripped (including on `101`
  WebSocket upgrades).
- Same-origin CSRF & cross-site WebSocket hijacking (CSWSH) protection: cookie-authenticated requests enforce strict
  `Origin` and `Sec-Fetch-*` checks (allowing `Origin: null` only with `Sec-Fetch-Site: same-origin` for same-origin
  requests under `Referrer-Policy: no-referrer`; non-browser clients without browser fetch headers continue to pass).
- Hardening: `_token` is scrubbed from forwarded `Referer` headers, `Service-Worker: script` requests on `:7443` are
  rejected with `403`, and non-origin-form request targets (`CONNECT`, absolute-form, `OPTIONS *`) are rejected with
  `400`.
- **Upgrade note:** The new `Service-Worker: script` block prevents future guests from registering Service Workers on
  the `:7443` preview origin, but does not retroactively remove one registered under `v1.0.0`. If you previously
  previewed untrusted guests on `:7443`, clear browser site data for that origin once.

## v1.0.0

First open-source release.

### Runtime
- `home-sandboxd`: Firecracker microVM orchestrator with a SQLite state store, one VMM per sandbox under its
  own UID, an isolated bridge with per-port L2 filtering, and crash-safe start, stop, resume and destroy.
- Admission control: CPU, memory and disk budgets checked before anything starts (`503 capacity_exhausted`), a live
  host-memory guard with a reserve, and a resume reserve so stopped sandboxes can still wake on a busy host.
- Memory: virtio-balloon free page reporting, and host-side page-cache reclaim pulses under memory pressure.
- Sizing profiles (`balanced`, `thread-tier`, `workstation`) derived from the host (`hsbx init`, `--autosize`).

### Persistence
- Ephemeral and persistent sandboxes; `persist on|off`, stop / resume with the writable disk kept and verified.
- Warm bases: save a sandbox as a new base, stored content-addressed (FastCDC chunks, SHA-256, zstd) with
  reference-counted garbage collection.
- Disk tiering: stopped (sleeping) ephemeral sandboxes count at what their disk uses and are evicted least recently
  used first when space is needed or the tier passes its high-water mark; persistent sandboxes are never evicted and
  have their own quota; evicted disks are removed by one background trash worker.
- `rebase` to another base, workspace `export` (tar.zst), `cp` in and out.

### API and CLI
- HTTP API with SSE and WebSocket (exec, interactive PTY), described by OpenAPI 3.1 (`api/openapi.yaml`).
- `hsbx` (static binary): `run`, `up`, `shell`, `exec`, `cp`, `export`, `ls`, `stop`, `resume`, `persist`, `rebase`,
  `status`, `doctor --smoke`, `init`.

### Networking
- Egress profiles: `direct-nat` (host NAT, `blocked4` dropped and counted), `wireguard-killswitch` (dedicated network
  namespace, nothing leaves without the tunnel), `none`.
- Optional DNSSEC-validating resolver for the WireGuard profile, and an optional HTTP allow-list bridge from
  sandboxes to one upstream (`--with-http-bridge`, removable with `--without-http-bridge`).

### Bases and kernel
- Generic EROFS bases `base`, `dev` (Node.js 24, pnpm, Bun, Python + uv, Go, Rust) and `docker` (Docker Engine,
  Compose, Buildx), built from pinned, checksummed inputs and verified offline.
- Guest kernel 6.18 for Firecracker 1.18 with the Docker-in-VM configuration checked.

### Installers and release
- Existing-host installer (`install.sh`, POSIX sh): checksum-gated, idempotent, upgrade-safe re-runs, `--root` and
  `--dry-run`, uninstall and purge.
- Bare-metal installer: ISO or kexec, one or two disks (RAID-1 OS, Btrfs pool), first-boot provisioning through the
  same installer.
- Release pipeline: glibc 2.34 binaries and a static `hsbx`, deterministic tarball, `SHA256SUMS` signed keyless with
  cosign; the bare-metal ISO ships as `.iso.part-*` plus `.iso.sha256` (every asset under GitHub's 2 GiB limit).

### Integrations
- `pill-sandbox-home`: optional plugin that makes Home Sandbox a sandbox provider for a Pill hub, and an optional
  Pill base pack (`guest/packs/pill`).
