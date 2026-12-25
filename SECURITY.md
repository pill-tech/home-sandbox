# Security

## Reporting a vulnerability

Report privately through GitHub Security Advisories:
<https://github.com/pill-tech/home-sandbox/security/advisories/new>. Please do not open a public issue for a
vulnerability.

Include what you can: affected version (`hsbx --version`, `home-sandboxd --version`), host OS and kernel, egress
profile, steps to reproduce, and impact. You will get an acknowledgement and, once fixed, credit in the advisory if
you want it.

| Supported | |
|---|---|
| Latest release | security fixes |
| Older releases | upgrade to the latest |

## Threat model

Home Sandbox runs code you do not trust (build scripts, agents, dependencies) in sandboxes on a host you do trust.
The boundary is the one between a sandbox and everything else: the host, the other sandboxes, and the networks the
host can reach.

| Boundary | What holds it |
|---|---|
| Guest vs host kernel | KVM; one Firecracker VMM per sandbox (minimal device model: virtio-net, virtio-block, vsock, balloon) |
| VMM vs host | each VMM runs under its own UID (`SBX_VM_UID_BASE` + the VM's vsock CID) with the `kvm` group and no capability, behind Firecracker's default seccomp filter and a Landlock file allow-list: it can open, execute, create or remove files only in its own run directory, and open its own disk, the guest kernel and its base (read-only), `/dev/kvm`, `/dev/net/tun` and three harmless devices; no other file on the host or of another sandbox (limits below) |
| VMM vs host resources | each VMM starts in its own cgroup v2 with CPU, memory, swap and process limits (and I/O limits if you set them): over its memory limit it is slowed down first (`memory.high`) and killed only 1 GiB above that (`memory.max`), and at `oom_score_adj` 500: the kernel kills one VMM, not the daemon or its neighbours |
| Daemon | `home-sandboxd` runs as root with only the capabilities it uses (`NET_ADMIN`, `SETUID`/`SETGID`, `CHOWN`/`FOWNER`, `DAC_OVERRIDE`, `KILL`), `NoNewPrivileges`, `ProtectSystem=strict` |
| Sandbox vs sandbox | one TAP per sandbox on an isolated bridge: ports cannot reach each other; spoofed IPv4 sources and ARP are dropped |
| Sandbox vs host networks | the host table drops every packet to `blocked4` (LAN, tailnet 100.64.0.0/10, loopback, link-local, other private ranges, multicast) before any egress rule; the host's own services are unreachable from the bridge except the ports you open |
| Egress | `direct-nat` (host NAT), `wireguard-killswitch` (a separate network namespace: if the tunnel is down nothing leaves), `none` |
| API | loopback by default (or one address you choose); `0.0.0.0` and the sandbox bridge are refused; every request needs a bearer token: the root token, or a scoped, expiring API token that may do only what its scopes name, optionally on one sandbox or label set (every other sandbox is `404`) |
| Credentials | `/etc/home-sandbox/api-token` and `wg.conf` are 0600 root; the installer never prints or reads back the token; scoped tokens are shown once and stored only as a digest |
| Supply chain | every release file is listed in `SHA256SUMS`, which is signed keyless with cosign by the release workflow; the installer refuses any file that does not match; the build images and base Docker images, the toolchains, Firecracker and the kernel source are pinned by digest; the bases' Ubuntu packages come by name from Ubuntu's signed apt repositories (apt verifies the archive signatures; they are not pinned by digest) |

Scoped tokens limit what a client may do; they are not hard multi-tenancy. A token bound to a sandbox or to labels
cannot see or touch other sandboxes, but the host stays shared:

- Capacity: every token draws on the same VM, vCPU, RAM and disk limits. A create or resume may evict other stopped
  ephemeral sandboxes to make room, and one client can use up what others need.
- Warm bases and bases: any token with `read` lists them all, and any that may create sandboxes can start one from any
  warm base and, with `exec` or `files`, read what is on its disk. Keep secrets out of warm bases. Only a token
  without a binding can save, replace or delete one.
- Names: `409 name_conflict` tells a token with `lifecycle` that a name is taken.

Clients that must not affect each other at all need separate hosts.

Out of scope: a malicious host administrator, physical access, and denial of service by a sandbox against its own
resources (each sandbox has CPU, memory and disk limits; the host is protected by admission control and a memory
reserve, not by a guarantee of fairness).

`GET /v1/health` reports what is in force as `confinement`. Landlock is required by default (`SBX_VMM_LANDLOCK=enforce`:
the daemon does not start on a kernel without it). The cgroup limits need a cgroup subtree that systemd has delegated to
the unit (`Delegate=cpu memory io pids`, in the shipped unit). The daemon checks systemd's own mark for that, the
`user.delegate` attribute of the unit's cgroup (systemd 251 or later), before it touches anything there. Without it,
`SBX_VMM_CGROUP=enforce` stops the start, and `best-effort` (the default) leaves the cgroup alone, warns, runs VMMs without
limits and reports `cgroup_v2: "unavailable"`.

What Landlock does not cover: its rules are about opening, executing, listing, creating, removing and renaming files. A
VMM that was taken over could still `connect` to a UNIX socket on the host, by path or in the abstract namespace, and use
`stat` or `chmod` on paths outside its list; there its own UID and the files' permissions are the boundary. If you replace
the pinned static Firecracker with a dynamically linked one, the system library directories and `/etc/ld.so.cache` are
readable too. Firecracker's own `jailer` is not used: there is no chroot and no per-VMM namespace.

## Verifying a release

```sh
sha256sum -c SHA256SUMS
cosign verify-blob --signature SHA256SUMS.sig --certificate SHA256SUMS.pem \
  --certificate-identity-regexp '^https://github.com/pill-tech/home-sandbox/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```
