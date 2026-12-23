# Changelog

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
- `home-sandboxd`: Firecracker microVM orchestrator with a SQLite state store, one jailed VMM per sandbox, an
  isolated bridge with per-port L2 filtering, and crash-safe start, stop, resume and destroy.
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
