# Architecture

Home Sandbox turns one Linux host into a pool of Firecracker microVMs ("sandboxes") managed by one daemon,
`home-sandboxd`, through an HTTP API. This page is the map; the code's module docs are the detail.

```text
 hsbx / API clients ── HTTP, SSE, WebSocket (bearer token) ──> home-sandboxd ── SQLite (state)
                                                                   │
              ┌────────────────────────────────────────────────────┼─────────────────────────┐
              │ per sandbox                                         │ host                    │
              │ jailed Firecracker (own UID, kvm group)              │ br-sbx bridge + nftables │
              │  ├ vmlinux (guest kernel)                           │ egress profile           │
              │  ├ vda: base.erofs (read-only, shared)              │ pool: bases, uppers,      │
              │  ├ vdb: upper.ext4 (sparse, private)                │   warm-base store, trash  │
              │  ├ virtio-net: TAP on br-sbx                        │                          │
              │  └ vsock: sbx-guest-agent (exec, files, PTY)        │                          │
              └─────────────────────────────────────────────────────┴─────────────────────────┘
```

## Components

| Component | Role |
|---|---|
| `home-sandboxd` | the daemon: API, admission, lifecycle, networking, storage, reclaim, reconcile on restart |
| `sbx-guest-agent` | static binary inside every guest, on vsock: exec (streamed or PTY), file transfer, health |
| `sbx-init` | the guest's PID 1 (POSIX sh): mounts, overlay of the base and the upper, `/dev` links, limits, then the agent (and `dockerd` on bases that want it) |
| `sbx-proto` | the daemon ↔ agent wire protocol |
| `sbx-snapstore` | content-addressed store behind warm bases |
| `hsbx` | the CLI (static musl binary), a thin client of the API |
| `sbx-http-bridge` | optional allow-list HTTP proxy from sandboxes to one upstream |
| `home-sandbox-egress` | brings up the bridge, its firewall and the egress profile (`host/netns/sandbox-egress.sh` + `sbx_render.py`) |
| `home-sandbox-dns` | optional DNSSEC-validating resolver inside the WireGuard namespace |
| `pill-sandbox-home` | optional plugin: a Pill hub's sandbox provider backed by this daemon |

## Lifecycle

`create` → `starting` → `running` → `stopping` → `stopped` → (`resume` → `starting` …) or `destroy`.

- **Ephemeral** sandboxes have a TTL and are destroyed on stop unless kept; a stopped one sleeps with its upper on
  disk and may be evicted for space.
- Every upper is a journaled ext4. On a graceful stop the guest agent ends all processes and remounts the upper read-only
  before it powers off, so the disk is clean. After any other stop the sandbox has `needs_fsck`, and the next resume runs
  an unprivileged `e2fsck` first, as it does when the upper's superblock shows damage. A disk that cannot be repaired is
  kept: a persistent sandbox answers `409 upper_corrupt`, an ephemeral one ends `failed` (`409 snapshot_expired`). A
  check the host could not complete says nothing about the disk: `503`, and the next resume tries again.
- **Persistent** sandboxes (`persistent: true`) get no default TTL, and their base pinned by
  SHA-256 (`bases/.store/<sha256>.erofs`), so they always boot on exactly the base they were created on. They are never
  reaped, evicted or expired; a crash leaves them `stopped` with `needs_fsck`, and the next resume repairs the upper
  first. `DELETE` needs `?force=true`.
- On `SIGTERM` the daemon shuts persistent guests down cleanly and kills ephemeral VMMs at once. On start it
  reconciles SQLite with what is on disk and running.

## Admission

Every `create` and `resume` is admitted (or refused with `503 capacity_exhausted`) before anything heavy starts:

| Budget | Rule |
|---|---|
| VMs, vCPUs, nominal RAM | per-profile ceilings (`MAX_VMS`, `SBX_VCPU_BUDGET`, `MAX_ALLOCATABLE_RAM_MIB`); nominal RAM may exceed physical RAM (guests are demand-paged) |
| Live memory | the new VM's RAM + VMM overhead, plus every VM still `starting`, must fit in `MemAvailable` minus a host reserve: no discount for demand paging |
| Disk | a floor of free space, and the commitments of every live upper that may still grow to its cap |
| Resume burst reserve | a resume may go past the create ceilings by a reserve, so a host full of new sandboxes can still wake sleeping ones |

Admission reads only SQLite, `/proc/meminfo` and one `statvfs`: it answers in well under a millisecond and fails
closed when a probe cannot be read. Guests that later grow are contained by `OOMPolicy=continue` and the VMMs'
`oom_score_adj`: the kernel kills one VMM, never the daemon.

## Memory reclaim

| Mechanism | What it returns |
|---|---|
| Free page reporting (virtio-balloon) | pages a guest has freed |
| Reclaim pulses (`SBX_BALLOON_RECLAIM`) | under host memory pressure (hysteresis on `MemAvailable`), the guests with the most clean page cache get a short balloon inflate, then always deflate: the cache is evicted and handed back to the host, the guest keeps its RAM |

A pulse never holds the database lock across socket I/O, skips sandboxes being stopped or saved, and stops at once
on a guest OOM kill; a balloon whose deflate failed is retried every tick until it deflates.

## Storage

The pool is a directory (or Btrfs subvolumes `@bases @oci-cache @vms @snapshots-cold @tmp`):

| Path | Content |
|---|---|
| `bases/<name>.erofs` → `bases/.store/<sha256>.erofs` | read-only zstd EROFS bases, addressed by digest |
| `vms/<id>/upper.ext4` | each sandbox's sparse writable disk |
| `snapshots-cold/` | warm-base store: `chunks/` (zstd, by SHA-256), `manifests/`, `index.db` |
| `vms/.trash/` | uppers waiting for the trash worker |

**Disk tiers.** Live uppers count at their cap; dormant ones (stopped, or failed with the upper kept) at what they
allocate. When a create or resume does not fit, the least recently used stopped ephemeral sandboxes are evicted; the
watchdog also evicts proactively above a high-water mark down to a low one. Persistent disk has its own quota inside
the tier (`507 persistent_quota_exceeded`). Evicted uppers are unlinked by one serialized background worker, never in
the request path.

**Warm bases.** Saving a sandbox freezes its filesystem, reads its upper extent by extent (holes and zero blocks stay
holes), cuts the rest with a deterministic FastCDC (16/64/256 KiB), and stores each chunk once, by SHA-256, zstd
compressed. Manifests are the truth; chunk reference counts change in the same SQLite transaction as the manifest
rows, so deletes and evictions collect only the chunks they released.

## Networking

```text
 sandbox ── TAP ── br-sbx (10.200.0.1/16) ── table inet home_sandbox ── egress profile ── uplink / tunnel
```

- **L2.** One TAP per sandbox; ports are isolated from each other; spoofed IPv4 sources and ARP are dropped per port;
  neighbours are pinned.
- **`blocked4`.** The host table drops (and counts) every packet from the bridge to the host's LAN, tailnet
  (100.64.0.0/10), loopback, link-local, the other private ranges and multicast, before any egress rule. Inbound
  connections to sandboxes are dropped. The table exists before the bridge comes up and stays when egress stops.
- **Host services.** Unreachable from the bridge except the ports you open (OCI cache, HTTP bridge), each with a
  per-source connection cap.

| Egress profile | Path out |
|---|---|
| `direct-nat` | host masquerade out of the uplink (`SBX_WAN_IF` or the default route's device); the forward chain keeps the host's own policy, so Docker, libvirt and other bridges are untouched; if the host did not route before, an IPv4 transit lock keeps it from becoming a router between its interfaces |
| `wireguard-killswitch` | a dedicated network namespace holding the WireGuard interface; sandboxes are routed into it and nothing leaves except through the tunnel; DNS goes to the tunnel's resolver (or the optional DNSSEC resolver in the namespace) |
| `none` | every forwarded packet dropped |

`home-sandbox-egress check` prints PASS / FAIL lines for the active profile; a guard timer re-applies the table and
the uplink if anything removed them.

## Control plane

- HTTP API (`api/openapi.yaml`, OpenAPI 3.1): sandboxes, exec (one-shot, SSE stream, WebSocket PTY), files, warm
  bases, health and capacity (`/v1/health`).
- Loopback by default, or one address you choose; `0.0.0.0` and the bridge are refused. One bearer token
  (`/etc/home-sandbox/api-token`, 0600).
- Optional HTTPS endpoints for a running sandbox's loopback service, revoked when the sandbox stops.

## Build and release

| Artifact | From |
|---|---|
| `home-sandbox-<ver>-linux-x86_64.tar.gz` | the workspace's binaries (glibc ≤ 2.34; `hsbx` static), the egress helpers, the installer and its units, the API |
| `firecracker-<ver>-x86_64` | the pinned upstream release, checksum-verified |
| `vmlinux-<ver>` | `kernel/build-vmlinux.sh`: Firecracker's guest config plus `kernel/docker-sandbox.fragment.config`, checked by `kernel/check-kconfig.py` |
| `base.erofs`, `dev.erofs`, `docker.erofs` | `guest/build-oss-bases.sh`: the base image and toolchains pinned by digest, Ubuntu packages from Ubuntu's signed apt repositories (by name, not by digest); verified by full extraction and offline tool runs |
| `home-sandbox-baremetal-<ver>-amd64.iso` (released as `.iso.part-*` of ≤ 1800 MiB plus `.iso.sha256`: GitHub's per-asset limit is 2 GiB, and every release file stays under 2,000,000,000 bytes) | `installer/baremetal/build-iso.sh`, split by `scripts/build-release.sh --max-asset-mib` |
| `install.sh`, `SHA256SUMS` (+ cosign `.sig`, `.pem`) | `scripts/build-release.sh`, `.github/workflows/release.yml` |
