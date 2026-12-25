# Architecture

Home Sandbox turns one Linux host into a pool of Firecracker microVMs ("sandboxes") managed by one daemon,
`home-sandboxd`, through an HTTP API. This page is the map; the code's module docs are the detail.

```text
 hsbx / API clients ── HTTP, SSE, WebSocket (bearer token) ──> home-sandboxd ── SQLite (state)
                                                                   │
              ┌────────────────────────────────────────────────────┼─────────────────────────┐
              │ per sandbox                                         │ host                    │
              │ Firecracker (own UID, seccomp, Landlock, cgroup)     │ br-sbx bridge + nftables │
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
| `sbx-guest-agent` | static binary inside every guest, on vsock: exec (streamed or PTY), files and file watches, detached processes, health |
| `sbx-init` | the guest's PID 1: mounts, overlay of the base and the upper, `/dev` links, limits, then the agent (and `dockerd` on bases that want it). POSIX sh in the stock bases; in a base built from an OCI image it is the agent's static binary itself, which needs no shell or tool there |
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

## VMM confinement

A guest that broke out of KVM would land in its Firecracker process. Each layer below holds without the others:

| Layer | What it takes away |
|---|---|
| UID | every VMM has its own (`SBX_VM_UID_BASE` + CID) with the `kvm` group and no capability; it owns only its run directory and its upper |
| seccomp | Firecracker's default filter, per thread |
| Landlock (`SBX_VMM_LANDLOCK`) | opening, executing, listing, creating, removing or renaming any file but the allow-list: the Firecracker binary and the guest kernel, the sandbox's own base file (read-only), its `upper.ext4`, its run directory (no execute, symlinks or subdirectories), `/dev/kvm`, `/dev/net/tun`, and `/dev/null`, `/dev/zero`, `/dev/urandom` (read-only); for a dynamically linked Firecracker (the pinned one is static) also the system library directories and `/etc/ld.so.cache` |
| cgroup v2 (`SBX_VMM_CGROUP`) | CPU beyond its vCPUs plus an allowance for Firecracker's own threads, memory beyond its RAM plus an overhead, swap, more than 128 processes and threads; I/O if set |
| OOM bias | VMMs at `oom_score_adj` 500, the daemon at 0 |

Landlock's file rules do not cover `connect` to UNIX sockets (by path or abstract) or `stat`, `chmod` and the like on other
paths: there the UID and the files' permissions hold.

The daemon builds a VMM's Landlock ruleset and cgroup first. The VMM's process is then born inside that cgroup (`clone3` with
`CLONE_INTO_CGROUP`), drops root, applies the ruleset and only then executes Firecracker. If any step fails the sandbox does
not start. Where the kernel or a system call filter has no such `clone3`, the process joins the cgroup right after a fork
instead: the same limits, but each launch waits about 8 ms for a system-wide kernel lock. The daemon needs no extra
capability for this: Landlock is unprivileged, and systemd hands the unit its own cgroup subtree (`Delegate=`):

```text
home-sandboxd.service/
  daemon/               home-sandboxd and its helpers, no limit
  vms/<sandbox id>/     one VMM; removed when it exits, or at the next start after a crash
```

| `daemon.env` | Default | Meaning |
|---|---|---|
| `SBX_VMM_LANDLOCK` | `enforce` | `enforce`: the daemon does not start without Landlock (Linux 5.13 or later). `best-effort`: runs without it only where the kernel has none. `off` |
| `SBX_VMM_CGROUP` | `best-effort` | `enforce`: the daemon does not start without a delegated cgroup v2 subtree. `best-effort`: warns, leaves the cgroup alone and runs without limits there. `off` |
| `SBX_CGROUP_CPU_QUOTA_PCT`, `SBX_CGROUP_CPU_PERIOD_US` | `100`, `100000` | `cpu.max`: percent of the sandbox's vCPUs (`0`: no quota) per period |
| `SBX_CGROUP_CPU_OVERHEAD_PCT` | `100` | added to that quota, in percent of one CPU (`0` to `400`): for Firecracker's own I/O threads, so a guest with every vCPU busy is not throttled for its disk and network. 2 vCPUs: 3 CPUs. `0`: a hard cap at the vCPUs |
| `SBX_CGROUP_MEM_OVERHEAD_MIB` | `256` | `memory.high` is the sandbox's RAM, plus 1/64 of it, plus this (`256` to `16384`). 2 GiB: +288 MiB, 16 GiB: +512 MiB, 32 GiB: +768 MiB. `memory.max` is 1 GiB above |
| `SBX_CGROUP_PIDS_MAX` | `128` | `pids.max` |
| `SBX_CGROUP_IO_MAX` | unset | `io.max` on the pool's disks, e.g. `"rbps=524288000 wiops=50000"` |

`GET /v1/health` reports the result as `confinement`.

Delegated means that systemd says so: on a host it runs (`/run/systemd/system` exists), the unit's cgroup must carry the
extended attribute `user.delegate` = `1`, which systemd 251 and later set for `Delegate=`. The daemon checks it before it
creates, moves or enables anything. That the files are writable is no evidence: to root they always are. Without systemd,
the daemon needs a cgroup of its own that is not the root cgroup, holds no other process and has the controllers.

The two memory limits do different work. The host's page cache of a sandbox's disk writes counts against its VMM, and can fill
RAM the guest has not touched yet. At `memory.high` the kernel drops that cache and slows the VMM down, so a guest that then
wants its RAM gets it. With a hard limit alone it was OOM-killed instead, although it had done nothing wrong. `memory.max` is
the backstop for a VMM that keeps growing: only then does the kernel kill it, and it alone.

A pool on a loop device needs direct I/O (`losetup --direct-io=on`). A buffered loop device caches its image file a second
time and charges that cache to the VMMs that write, which slows healthy ones down or gets them OOM-killed: buffered loop
pools are not supported with `SBX_VMM_CGROUP` on.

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

**Bases from OCI images.** `POST /v1/bases/build` starts a throwaway sandbox on an installed base and has its agent pull
the image, check every digest, unpack the layers and pack an EROFS file. The daemon never unpacks or mounts an image: it
takes back that one file and a small description over the agent's sync stream, caps both, checks the EROFS magic and the
SHA-256, destroys the sandbox and installs the file in `.store` with what it was built from (`<sha256>.meta.json`). The
image's environment, working directory and user are kept in the base (`/etc/home-sandbox/oci-runtime.json`) and applied by
the agent to every command; the agent itself stays root. PID 1 reads that file from the read-only base before the
writable layer is mounted, and a VM whose file is unusable does not boot, so a sandbox cannot rewrite who it runs as.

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

- HTTP API (`api/openapi.yaml`, OpenAPI 3.1): sandboxes, exec (one-shot, SSE stream, WebSocket PTY), files, detached
  processes, bases, warm bases, health and capacity (`/v1/health`).
- `POST /v1/sandboxes/bulk-kill` destroys sandboxes by label, at most 16 at a time. Each one is checked again once its
  lock is held: still in the token's reach, still matching, not persistent (unless `force`), the token still valid.
- `GET /metrics` is OpenMetrics 1.0 text. Counters and histograms live in memory and start at zero with the daemon; the
  gauges are read as `/v1/health` reads them. Label values are fixed at build time, so the number of series does not
  grow with sandboxes or tokens. It describes the whole host, so tokens bound to a sandbox or to labels are refused.
- Loopback by default, or one address you choose; `0.0.0.0` and the bridge are refused.
- Every request carries a bearer token: the root token (`/etc/home-sandbox/api-token`, 0600), or a scoped API token the
  root token minted. A scoped token has scopes, an expiry and optionally one sandbox or a label selector it is bound to;
  each route declares the scope it needs, and one that declares none is refused. SQLite holds a digest of the token, read
  on every request, so a revocation holds at once.
- Optional HTTPS endpoints for a running sandbox's loopback service, revoked when the sandbox stops or one at a time.

### Files

The guest agent does the file work, inside the VM. It opens `/workspace` and walks every path from there one component at
a time without following symlinks, so a path cannot leave the workspace even while the workload changes it. Reads follow
symlinks that stay inside. A write goes to a temporary file that replaces the target in one step.

A watch (inotify, sent on as Server-Sent Events) reports every change or says that some are missing: an `overflow` event
covers the kernel's queue, the limit on watched directories and a client that reads too slowly.

### Detached processes

They belong to the guest agent, not to a connection or the daemon, and end with the sandbox. Each has a ring buffer with
the newest bytes of its output. Every byte has a cursor, so a client that lost its connection goes on where it stopped,
and is told exactly which bytes are gone if the buffer has moved on. Buffers, processes, watches and streams are all
bounded, in the guest and in the daemon.

### Long-lived streams

A file watch and a process's output may stay open for days. The daemon checks every 5 seconds that the token still holds
and still sees the sandbox, and closes the stream, and its connection to the guest, when it does not. So it does for a
file being read, which also has to end in 5 minutes.

A file's content holds memory in the daemon or a connection to the guest for as long as the client and the guest take.
So only a few are read or written at once, counted per sandbox: one sandbox, or a token for it, cannot use up what the
others need.

## Build and release

| Artifact | From |
|---|---|
| `home-sandbox-<ver>-linux-x86_64.tar.gz` | the workspace's binaries (glibc ≤ 2.34; `hsbx` static), the egress helpers, the installer and its units, the API |
| `firecracker-<ver>-x86_64` | the pinned upstream release, checksum-verified |
| `vmlinux-<ver>` | `kernel/build-vmlinux.sh`: Firecracker's guest config plus `kernel/docker-sandbox.fragment.config`, checked by `kernel/check-kconfig.py` |
| `base.erofs`, `dev.erofs`, `docker.erofs` | `guest/build-oss-bases.sh`: the base image and toolchains pinned by digest, Ubuntu packages from Ubuntu's signed apt repositories (by name, not by digest); verified by full extraction and offline tool runs |
| `home-sandbox-baremetal-<ver>-amd64.iso` (released as `.iso.part-*` of ≤ 1800 MiB plus `.iso.sha256`: GitHub's per-asset limit is 2 GiB, and every release file stays under 2,000,000,000 bytes) | `installer/baremetal/build-iso.sh`, split by `scripts/build-release.sh --max-asset-mib` |
| `install.sh`, `SHA256SUMS` (+ cosign `.sig`, `.pem`) | `scripts/build-release.sh`, `.github/workflows/release.yml` |
