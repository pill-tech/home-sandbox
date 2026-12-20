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
| VMM vs host | each VMM runs jailed under its own UID with the `kvm` group, owning only its own run directory and disk |
| Daemon | `home-sandboxd` runs as root with only the capabilities it uses (`NET_ADMIN`, `SETUID`/`SETGID`, `CHOWN`/`FOWNER`, `DAC_OVERRIDE`, `KILL`), `NoNewPrivileges`, `ProtectSystem=strict` |
| Sandbox vs sandbox | one TAP per sandbox on an isolated bridge: ports cannot reach each other; spoofed IPv4 sources and ARP are dropped |
| Sandbox vs host networks | the host table drops every packet to `blocked4` (LAN, tailnet 100.64.0.0/10, loopback, link-local, other private ranges, multicast) before any egress rule; the host's own services are unreachable from the bridge except the ports you open |
| Egress | `direct-nat` (host NAT), `wireguard-killswitch` (a separate network namespace: if the tunnel is down nothing leaves), `none` |
| API | loopback by default (or one address you choose); `0.0.0.0` and the sandbox bridge are refused; every request needs the bearer token |
| Credentials | `/etc/home-sandbox/api-token` and `wg.conf` are 0600 root; the installer never prints or reads back the token |
| Supply chain | every release file is listed in `SHA256SUMS`, which is signed keyless with cosign by the release workflow; the installer refuses any file that does not match; the build images and base Docker images, the toolchains, Firecracker and the kernel source are pinned by digest; the bases' Ubuntu packages come by name from Ubuntu's signed apt repositories (apt verifies the archive signatures; they are not pinned by digest) |

Out of scope: a malicious host administrator, physical access, and denial of service by a sandbox against its own
resources (each sandbox has CPU, memory and disk limits; the host is protected by admission control and a memory
reserve, not by a guarantee of fairness).

## Verifying a release

```sh
sha256sum -c SHA256SUMS
cosign verify-blob --signature SHA256SUMS.sig --certificate SHA256SUMS.pem \
  --certificate-identity-regexp '^https://github.com/pill-tech/home-sandbox/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```
