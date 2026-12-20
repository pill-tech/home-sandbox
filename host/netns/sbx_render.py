#!/usr/bin/env python3
"""sbx_render.py: validated config rendering for the sandbox-egress network namespace (stdlib only).

Installed as /usr/local/lib/home-sandbox/sbx_render.py; used by home-sandbox-egress and
home-sandbox-exit-proxy. Every value that reaches nft, ip or sing-box passes through here first.

  sbx_render.py env [--env FILE]                    validated settings as KEY=VALUE lines
  sbx_render.py nft-host [--env FILE]               host table inet home_sandbox (bridge isolation; per
                                                    SBX_EGRESS_PROFILE: direct-nat NAT, the WireGuard kill
                                                    switch's transit, or none)
  sbx_render.py nft-ns [--env FILE]                 netns table inet sbx_killswitch (kill switch + NAT)
  sbx_render.py nft-exit [--env FILE]               netns table inet sbx_exit (redirect web traffic to sing-box)
  sbx_render.py nft-dns [--env FILE]                netns table inet sbx_dns (sandbox DNS to the netns resolver)
  sbx_render.py unbound [--env FILE]                unbound.conf of the netns resolver (home-sandbox-dns)
  sbx_render.py wg-setconf --conf F --out F         strip a wg-quick config for `wg setconf`; print addresses
  sbx_render.py wg-validate --conf F                check a Mullvad wg-quick config
  sbx_render.py singbox --domains F --out F [--bypass] [--env FILE]
                                                    sing-box config; proxy credentials from the environment
                                                    (EXIT_PROXY_HOST/PORT/USER/PASS), never from argv
  sbx_render.py mullvad-register --location de-fra --out F [--via-exit-proxy]
                                                    new WireGuard key + Mullvad device; account number on stdin.
                                                    HTTPS via curl (honours HTTPS_PROXY/ALL_PROXY); with
                                                    --via-exit-proxy through the optional SOCKS5 exit proxy
                                                    (EXIT_PROXY_HOST/PORT/USER/PASS from the environment).
                                                    Account and proxy credentials only ever go in a curl
                                                    config on stdin, never argv.
Secrets are never printed: wg-setconf/singbox/mullvad-register write 0600 files and print only addresses.
"""
import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import urllib.parse
import urllib.request

DEFAULTS = {
    "SBX_NETNS": "sandbox-egress",
    "SBX_BRIDGE": "br-sbx",
    "SBX_SUBNET": "10.200.0.0/16",
    "SBX_BRIDGE_ADDR": "10.200.0.1/16",
    "SBX_VETH_HOST": "veth-sbx-host",
    "SBX_VETH_NS": "veth-sbx-ns",
    "SBX_TRANSIT_HOST": "10.201.0.1/30",
    "SBX_TRANSIT_NS": "10.201.0.2/30",
    "SBX_WG_IF": "wg-mullvad",
    "SBX_WG_MTU": "1380",
    "SBX_DNS": "10.64.0.1",
    "SBX_OCI_PORTS": "5000",
    "SBX_TABLE": "2200",
    "SBX_RULE_PRIORITY": "1200",
    "SBX_PROXY_PORT": "12380",
    "SBX_DNS_PORT": "5353",
    # The legacy router bridge (a site's socket-activated allow-list proxy to an upstream on its tailnet): sandboxes
    # may reach SBX_BRIDGE_ADDR on this one TCP port. "" closes the port; the only other value is 8317, the port that
    # bridge's socket unit pins. New installs use SBX_HTTP_BRIDGE_PORT (below) instead.
    "SBX_ROUTER_BRIDGE_PORT": "8317",
    # How sandboxes leave the host (OSS Phase 3, docs/oss-phase3-spec.md 2.1):
    #   wireguard-killswitch (alias wireguard-vpn): the sandbox-egress netns + WireGuard tunnel + kill switch. The
    #     default, so an egress.env without this key (every host from before Phase 3) keeps exactly its rules.
    #   direct-nat: host masquerade out of the uplink (SBX_WAN_IF, or the default route's device), BLOCKED4 dropped.
    #   none: the bridge and its isolation only; every forwarded packet is dropped.
    "SBX_EGRESS_PROFILE": "wireguard-killswitch",
    # direct-nat only: the uplink sandboxes are NATed out of. "" = the IPv4 default route's device, found at `up`.
    "SBX_WAN_IF": "",
    # A generic L7 bridge on SBX_BRIDGE_ADDR (home-sandbox-http-bridge.socket): sandboxes may reach this one TCP port,
    # capped per source like the router bridge. "" (the default) keeps it closed.
    "SBX_HTTP_BRIDGE_PORT": "",
}
EGRESS_PROFILES = ("direct-nat", "wireguard-killswitch", "none")
EGRESS_ALIASES = {"wireguard-vpn": "wireguard-killswitch"}
# The legacy router bridge: the one port its socket unit listens on, and the most connections one sandbox
# source may hold to it in the host table (the proxy itself caps a source at 32, --max-conns-per-ip).
ROUTER_BRIDGE_PORT = "8317"
ROUTER_BRIDGE_PER_SRC = 64
# The generic HTTP bridge (SBX_HTTP_BRIDGE_PORT): the same per-source cap in the host table.
HTTP_BRIDGE_PER_SRC = 64
# home-sandbox-dns's RFC 5011 root trust anchor, as unbound sees it inside its unit (BindPaths= of its StateDirectory).
ROOT_ANCHOR_DIR = "/var/lib/unbound/home-sandbox-dns"
ROOT_ANCHOR = ROOT_ANCHOR_DIR + "/root.key"

# Destinations a sandbox may never reach through the egress path (host LAN, tailnet, loopback, link-local,
# other private ranges, multicast). The bridge IP itself is reachable only on the OCI cache ports and the
# bridge ports (SBX_ROUTER_BRIDGE_PORT, SBX_HTTP_BRIDGE_PORT).
BLOCKED4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
]
IFNAME = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
# The host's uplink (SBX_WAN_IF, --wan-if): any Linux interface name the routing table can show, VLAN and bond
# children included (eth0.100, bond0.20, br_lan); the names this script creates keep the stricter IFNAME.
WAN_IFNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$")
WGKEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}$")


class Bad(Exception):
    pass


def load_env(path):
    cfg = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path) as f:
            for n, raw in enumerate(f, 1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.*)$", line)
                if not m or m.group(1) not in DEFAULTS:
                    raise Bad(f"{path}:{n}: unknown or malformed setting")
                cfg[m.group(1)] = m.group(2).strip().strip('"')
    return validate(cfg)


def validate(cfg):
    for k in ("SBX_NETNS", "SBX_BRIDGE", "SBX_VETH_HOST", "SBX_VETH_NS", "SBX_WG_IF"):
        if not IFNAME.match(cfg[k]):
            raise Bad(f"{k}={cfg[k]!r} is not a valid interface/netns name (<=15 chars)")
    subnet = ipaddress.ip_network(cfg["SBX_SUBNET"], strict=True)
    br = ipaddress.ip_interface(cfg["SBX_BRIDGE_ADDR"])
    th = ipaddress.ip_interface(cfg["SBX_TRANSIT_HOST"])
    tn = ipaddress.ip_interface(cfg["SBX_TRANSIT_NS"])
    dns = ipaddress.ip_address(cfg["SBX_DNS"])
    if subnet.version != 4 or br.ip not in subnet or br.network != subnet:
        raise Bad("SBX_BRIDGE_ADDR must be an address of SBX_SUBNET with its prefix")
    if th.network != tn.network or th.ip == tn.ip:
        raise Bad("SBX_TRANSIT_HOST and SBX_TRANSIT_NS must be two addresses of one small network")
    if th.network.overlaps(subnet):
        raise Bad("transit network overlaps the sandbox subnet")
    for b in ("100.64.0.0/10", "192.168.0.0/16", "127.0.0.0/8"):
        if subnet.overlaps(ipaddress.ip_network(b)):
            raise Bad(f"sandbox subnet overlaps {b}")
    ports = [p for p in cfg["SBX_OCI_PORTS"].split(",") if p]
    for p in ports:
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise Bad(f"bad port {p!r} in SBX_OCI_PORTS")
    for k, lo, hi in (("SBX_WG_MTU", 1280, 1420), ("SBX_TABLE", 1, 2147483647), ("SBX_RULE_PRIORITY", 1, 5000),
                      ("SBX_PROXY_PORT", 1024, 65535), ("SBX_DNS_PORT", 1024, 65535)):
        v = cfg[k]
        if not v.isdigit() or not lo <= int(v) <= hi:
            raise Bad(f"{k}={v!r} must be {lo}..{hi}")
    if cfg["SBX_DNS_PORT"] == cfg["SBX_PROXY_PORT"]:
        raise Bad("SBX_DNS_PORT and SBX_PROXY_PORT must differ")
    rport = cfg["SBX_ROUTER_BRIDGE_PORT"]
    if rport != "":
        # Only the port the router bridge's socket listens on: any other value would open a host port to every
        # sandbox that nothing of the bridge serves (#601 M4).
        if rport != ROUTER_BRIDGE_PORT:
            raise Bad(f"SBX_ROUTER_BRIDGE_PORT={rport!r} must be empty (closed) or {ROUTER_BRIDGE_PORT}")
        if int(rport) in {int(p) for p in ports}:
            raise Bad(f"SBX_ROUTER_BRIDGE_PORT={rport} collides with SBX_OCI_PORTS")
    profile = EGRESS_ALIASES.get(cfg["SBX_EGRESS_PROFILE"], cfg["SBX_EGRESS_PROFILE"])
    if profile not in EGRESS_PROFILES:
        raise Bad(f"SBX_EGRESS_PROFILE={cfg['SBX_EGRESS_PROFILE']!r} must be direct-nat, wireguard-killswitch "
                  "(alias wireguard-vpn) or none")
    wan = cfg["SBX_WAN_IF"]
    if wan != "":
        if not WAN_IFNAME.match(wan):
            raise Bad(f"SBX_WAN_IF={wan!r} is not a valid interface name (<=15 chars)")
        if wan in (cfg["SBX_BRIDGE"], cfg["SBX_VETH_HOST"], cfg["SBX_WG_IF"]) or wan == "lo":
            raise Bad(f"SBX_WAN_IF={wan!r} must be the host's uplink, not the sandbox bridge/transit/tunnel or lo")
    hport = cfg["SBX_HTTP_BRIDGE_PORT"]
    if hport != "":
        if not hport.isdigit() or not 1024 <= int(hport) <= 65535:
            raise Bad(f"SBX_HTTP_BRIDGE_PORT={hport!r} must be empty (closed) or 1024..65535")
        taken = {int(p) for p in ports} | {int(cfg["SBX_PROXY_PORT"]), int(cfg["SBX_DNS_PORT"])}
        if rport != "":
            taken.add(int(rport))
        if int(hport) in taken:
            raise Bad(f"SBX_HTTP_BRIDGE_PORT={hport} collides with SBX_OCI_PORTS, SBX_ROUTER_BRIDGE_PORT, "
                      "SBX_PROXY_PORT or SBX_DNS_PORT")
    if profile == "direct-nat" and dns != br.ip and (dns.version != 4 or any(
            dns in ipaddress.ip_network(b) for b in BLOCKED4)):
        # Sandbox DNS leaves through the same NAT as everything else: a LAN / tailnet / private resolver would be
        # reached from the sandboxes (and is dropped by BLOCKED4 anyway). A public resolver, or a local one on the
        # bridge address.
        raise Bad(f"SBX_DNS={dns} must be a public resolver or SBX_BRIDGE_ADDR's address in direct-nat "
                  "(never a LAN, tailnet or private address)")
    if int(cfg["SBX_TABLE"]) in (52, 253, 254, 255):
        raise Bad("SBX_TABLE must not be a reserved table (main/local/default) or Tailscale's (52)")
    if int(cfg["SBX_RULE_PRIORITY"]) >= 5200:
        raise Bad("SBX_RULE_PRIORITY must sort before Tailscale's rules (5210+)")
    out = dict(cfg)
    out["SBX_OCI_PORTS"] = ",".join(ports)
    out["SBX_EGRESS_PROFILE"] = profile
    out["_subnet"], out["_br"], out["_th"], out["_tn"], out["_dns"] = subnet, br, th, tn, dns
    return out


def public_env(cfg):
    return "\n".join(f"{k}={cfg[k]}" for k in DEFAULTS) + "\n"


def nft_host(cfg, lock_wan=None):
    """The host table. lock_wan (direct-nat only): the uplink whose forwarding this script turned on (it was off), so
    the host must not start routing between that uplink and its other interfaces (#691 P2-1)."""
    br, vh = cfg["SBX_BRIDGE"], cfg["SBX_VETH_HOST"]
    subnet, brip, dns = cfg["_subnet"], cfg["_br"].ip, cfg["_dns"]
    profile = cfg["SBX_EGRESS_PROFILE"]
    ports = cfg["SBX_OCI_PORTS"].replace(",", ", ")
    blocked = ", ".join(BLOCKED4)
    oci = f'    iifname "{br}" ip daddr {brip} tcp dport {{ {ports} }} accept\n' if ports else ""
    rport = cfg["SBX_ROUTER_BRIDGE_PORT"]
    # Per-source cap (#601 P2-1): a new connection from a source that already has ROUTER_BRIDGE_PER_SRC open to the
    # bridge is reset, so one sandbox cannot take the proxy's 512 for everyone. The set is dynamic (filled by the rule)
    # and starts empty on every re-apply of this table; the proxy's own per-source cap is the tighter one.
    rset = "  set rb_per_src {\n    type ipv4_addr\n    size 65535\n    flags dynamic\n  }\n" if rport else ""
    router = (f'    iifname "{br}" ip daddr {brip} tcp dport {rport} ct state new add @rb_per_src '
              f'{{ ip saddr ct count over {ROUTER_BRIDGE_PER_SRC} }} counter reject with tcp reset '
              f'comment "pill-router-bridge-per-src"\n'
              f'    iifname "{br}" ip daddr {brip} tcp dport {rport} accept comment "pill-router-bridge"\n'
              if rport else "")
    # The generic HTTP bridge (OSS Phase 3): the same shape and cap as the router bridge, its own set.
    hport = cfg["SBX_HTTP_BRIDGE_PORT"]
    hset = "  set hb_per_src {\n    type ipv4_addr\n    size 65535\n    flags dynamic\n  }\n" if hport else ""
    http = (f'    iifname "{br}" ip daddr {brip} tcp dport {hport} ct state new add @hb_per_src '
            f'{{ ip saddr ct count over {HTTP_BRIDGE_PER_SRC} }} counter reject with tcp reset '
            f'comment "http-bridge-per-src"\n'
            f'    iifname "{br}" ip daddr {brip} tcp dport {hport} accept comment "http-bridge"\n'
            if hport else "")
    # A resolver on the bridge address itself (SBX_DNS == SBX_BRIDGE_ADDR's IP): sandboxes may query it, nothing else.
    local_dns = (f'    iifname "{br}" ip daddr {brip} udp dport 53 accept comment "sandbox-local-dns"\n'
                 f'    iifname "{br}" ip daddr {brip} tcp dport 53 accept comment "sandbox-local-dns"\n'
                 if dns == brip else "")
    # direct-nat / none: a TCP connect to a closed port on the bridge address is reset at once instead of timing out
    # (the docker base's registry mirror on :5000 is tried first on every pull; #691 P2-3). The WireGuard table keeps
    # its silent drop (byte-identical for the live hosts).
    tcp_reject = (f'    iifname "{br}" ip daddr {brip} ip protocol tcp reject with tcp reset '
                  f'comment "sandbox-host-tcp-reject"\n' if profile != "wireguard-killswitch" else "")
    head = f"""table inet home_sandbox
delete table inet home_sandbox
table inet home_sandbox {{
  set blocked4 {{
    type ipv4_addr
    flags interval
    elements = {{ {blocked} }}
  }}
{rset}{hset}  chain input {{
    type filter hook input priority filter - 10; policy accept;
    iifname "{br}" ip saddr != {subnet} drop
    iifname "{br}" ct state established,related accept
{oci}{router}{http}{local_dns}    iifname "{br}" ip daddr {brip} icmp type echo-request accept
{tcp_reject}    iifname "{br}" drop
"""
    if profile == "wireguard-killswitch":
        # Byte-identical to the pre-Phase-3 table for the same settings (the live hosts' rules do not move).
        return f"""# Generated by home-sandbox-egress (sbx_render.py nft-host). Host table: isolates the sandbox bridge.
# It only matches traffic on {br} / {vh}; everything else on the host (eno1, wlp8s0, tailscale0, ssh)
# is untouched. No VPN state lives here.
{head}    iifname "{vh}" ct state established,related accept
    iifname "{vh}" drop
  }}
  chain forward {{
    type filter hook forward priority filter - 10; policy accept;
    iifname "{br}" ip saddr != {subnet} drop
    iifname "{br}" oifname "{vh}" ip daddr {dns} udp dport 53 accept
    iifname "{br}" oifname "{vh}" ip daddr {dns} tcp dport 53 accept
    iifname "{br}" oifname "{vh}" ip daddr != @blocked4 accept
    iifname "{br}" counter drop comment "sandbox-fallthrough"
    iifname "{vh}" oifname "{br}" ip daddr {subnet} ct state established,related accept
    iifname "{vh}" drop
    oifname "{br}" drop
    oifname "{vh}" drop
  }}
}}
"""
    if profile == "none":
        return f"""# Generated by home-sandbox-egress (sbx_render.py nft-host, egress profile none). Host table: isolates the
# sandbox bridge and drops every packet forwarded from or to it (no egress at all). It only matches traffic on
# {br}; nothing else on the host is touched.
{head}  }}
  chain forward {{
    type filter hook forward priority filter - 10; policy accept;
    iifname "{br}" counter drop comment "sandbox-egress-none"
    oifname "{br}" counter drop comment "sandbox-inbound-drop"
  }}
}}
"""
    # direct-nat. The forward chain keeps policy accept: an existing host (Docker, libvirt, other bridges) keeps its
    # own forwarding; only packets entering or leaving the sandbox bridge are decided here.
    wan = cfg["SBX_WAN_IF"]
    if lock_wan is not None and (not WAN_IFNAME.match(lock_wan) or lock_wan in (br, vh, "lo")):
        raise Bad(f"--wan-if {lock_wan!r} is not a valid uplink name")
    # The uplink's forwarding was off before this script turned it on (for the replies): nothing that enters on the
    # uplink may be forwarded anywhere but to the sandbox bridge, so the host does not become a router between the
    # uplink's network and its other interfaces (a VPC / storage NIC, a tunnel). IPv4 only (#714 n1): only IPv4
    # forwarding is turned on here, so the host's own IPv6 forwarding (an IPv6-only router whose uplink carries IPv6
    # transit) is never cut by this rule.
    transit = (f'    iifname "{lock_wan}" oifname != "{br}" meta nfproto ipv4 counter drop comment "sandbox-wan-no-transit"\n'
               if lock_wan else "")
    out_if = f'oifname "{wan}"' if wan else f'oifname != "{br}"'
    nat = (f'    ip saddr {subnet} oifname "{wan}" masquerade\n' if wan else
           f'    ip saddr {subnet} oifname != "{br}" ip daddr != @blocked4 masquerade\n')
    return f"""# Generated by home-sandbox-egress (sbx_render.py nft-host, egress profile direct-nat). Host table: isolates
# the sandbox bridge and NATs sandbox traffic out of the host's uplink ({wan or "the default route's device"}).
# LAN, tailnet, loopback, link-local and other private ranges (blocked4) are dropped with a counter.
# It only matches traffic on {br}; nothing else on the host is touched.
{head}  }}
  chain forward {{
    type filter hook forward priority filter - 10; policy accept;
    iifname "{br}" ip saddr != {subnet} drop
    iifname "{br}" ip daddr @blocked4 counter drop comment "sandbox-blocked4-drop"
    iifname "{br}" {out_if} ip daddr != @blocked4 accept
    iifname "{br}" counter drop comment "sandbox-fallthrough"
    oifname "{br}" ip daddr {subnet} ct state established,related accept
    oifname "{br}" counter drop comment "sandbox-inbound-drop"
{transit}  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
{nat}  }}
}}
"""


def nft_ns(cfg):
    vn, wg, mtu = cfg["SBX_VETH_NS"], cfg["SBX_WG_IF"], cfg["SBX_WG_MTU"]
    subnet, dns, port, dport = cfg["_subnet"], cfg["_dns"], cfg["SBX_PROXY_PORT"], cfg["SBX_DNS_PORT"]
    tn = cfg["_tn"].ip
    blocked = ", ".join(BLOCKED4)
    return f"""# Generated by home-sandbox-egress (sbx_render.py nft-ns). Kill switch of the sandbox-egress netns:
# sandbox traffic leaves ONLY through {wg}; if the tunnel is down or gone, nothing leaves.
table inet sbx_killswitch
delete table inet sbx_killswitch
table inet sbx_killswitch {{
  set blocked4 {{
    type ipv4_addr
    flags interval
    elements = {{ {blocked} }}
  }}
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "{vn}" ip saddr {subnet} tcp dport {port} ct status dnat accept
    # The netns resolver (home-sandbox-dns): reachable only through table inet sbx_dns's DNAT of {dns}:53.
    iifname "{vn}" ip saddr {subnet} ip daddr {tn} udp dport {dport} ct status dnat accept
    iifname "{vn}" ip saddr {subnet} ip daddr {tn} tcp dport {dport} ct status dnat accept
    iifname "{vn}" ip saddr {subnet} icmp type echo-request accept
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    # MSS clamp: the tunnel MTU ({mtu}) is below the bridge/veth 1500, and some paths black-hole ICMP.
    oifname "{wg}" tcp flags syn tcp option maxseg size set rt mtu
    iifname "{wg}" tcp flags syn tcp option maxseg size set rt mtu
    iifname "{vn}" oifname "{wg}" ip saddr {subnet} ip daddr {dns} accept
    iifname "{vn}" oifname "{wg}" ip saddr {subnet} ip daddr != @blocked4 accept
    iifname "{wg}" oifname "{vn}" ip daddr {subnet} ct state established,related accept
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    oifname "{wg}" ip daddr {dns} accept
    oifname "{wg}" ip daddr != @blocked4 accept
    oifname "{vn}" ip daddr {subnet} ct state established,related accept
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "{wg}" ip saddr {subnet} masquerade
  }}
}}
"""


def nft_exit(cfg):
    vn, subnet, port = cfg["SBX_VETH_NS"], cfg["_subnet"], cfg["SBX_PROXY_PORT"]
    blocked = ", ".join(BLOCKED4)
    return f"""# Generated by home-sandbox-exit-proxy (sbx_render.py nft-exit). Exists only while sing-box runs:
# sandbox web connections are redirected to it; it sends listed names to the residential exit.
table inet sbx_exit
delete table inet sbx_exit
table inet sbx_exit {{
  chain prerouting {{
    type nat hook prerouting priority dstnat + 5; policy accept;
    iifname "{vn}" ip saddr {subnet} ip daddr != {{ {blocked} }} tcp dport {{ 80, 443 }} redirect to :{port}
  }}
}}
"""


def nft_dns(cfg):
    vn, subnet, dns, tn, port = cfg["SBX_VETH_NS"], cfg["_subnet"], cfg["_dns"], cfg["_tn"].ip, cfg["SBX_DNS_PORT"]
    return f"""# Generated by home-sandbox-dns (sbx_render.py nft-dns). Exists only while the netns resolver runs:
# sandbox queries to {dns}:53 (the address every guest has in resolv.conf) go to unbound on {tn}:{port},
# which resolves them itself, over TCP, through the tunnel. Resolver down or crashed: table removed,
# sandboxes ask {dns} (Mullvad's resolver) directly again (degraded, never "no DNS").
table inet sbx_dns
delete table inet sbx_dns
table inet sbx_dns {{
  chain prerouting {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "{vn}" ip saddr {subnet} ip daddr {dns} udp dport 53 dnat ip to {tn}:{port}
    iifname "{vn}" ip saddr {subnet} ip daddr {dns} tcp dport 53 dnat ip to {tn}:{port}
  }}
}}
"""


def unbound_conf(cfg):
    """unbound.conf for home-sandbox-dns (unbound inside the sandbox-egress netns, unprivileged, no chroot).

    A recursive resolver that sends every upstream query over TCP (tcp-upstream). Measured live in a Home Sandbox
    VM (#127/#128): from the Mullvad exit, UDP DNS to many authoritative servers (Fastly, AWS Route 53, Akamai,
    NS1) goes unanswered while TCP to the same servers answers, and Mullvad's own resolver (SBX_DNS) fails the
    same names (SERVFAIL / timeout: index.crates.io, static.crates.io, files.pythonhosted.org, deb.debian.org,
    ghcr.io, registry-1.docker.io ...: 8/16 common build hosts). Recursion over UDP resolved 1/16, Mullvad
    first then own recursion over TCP 14/16 (unstable), own recursion over TCP 16/16 twice (~1 s cold, cached
    after). So: no forwarder, no third-party resolver; every query still leaves only through wg-mullvad (the
    kill switch is unchanged). IPv4 only, like the rest of the sandbox path."""
    tn, port, subnet = cfg["_tn"].ip, cfg["SBX_DNS_PORT"], cfg["_subnet"]
    # Delegations into host / LAN / tailnet / private space fail fast instead of timing out against the kill
    # switch's output drop (which stays the real guard).
    no_query = "".join(f"    do-not-query-address: {net}\n" for net in BLOCKED4)
    return f"""# Generated by home-sandbox-dns (sbx_render.py unbound). Resolver for the sandboxes, inside {cfg["SBX_NETNS"]}.
server:
    verbosity: 0
    log-servfail: yes
    use-syslog: no
    logfile: ""
    username: ""
    chroot: ""
    directory: "/"
    pidfile: ""
    interface: {tn}@{port}
    port: {port}
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    tcp-upstream: yes
    tcp-idle-timeout: 10000
    # Ubuntu backported discard-timeout (default 1900 ms) with CVE-2024-33655 in 1.19.2-1ubuntu3.1 (production runs
    # 1.19.2-1ubuntu3.12): replies whose recursion took longer are silently dropped (requestlist.exceeded). Over TCP
    # through a ~116 ms tunnel a cold CNAME+DNSSEC chain takes 1-3 s, so half of cold lookups timed out (#610/#616).
    # Clients are only our sandboxes (access-control); ip-ratelimit and wait-limit still bound one sandbox.
    # tcp-reuse-timeout stays at its default: 1.19.2 also uses it as the read deadline of an in-flight upstream TCP
    # query (outside_network.c), so lowering it would SERVFAIL slow authoritative zones (#628 P1-1).
    discard-timeout: 0
    outgoing-num-tcp: 64
    incoming-num-tcp: 64
    access-control: 0.0.0.0/0 refuse
    access-control: {subnet} allow
    access-control: {tn}/32 allow
    num-threads: 2
    so-reuseport: yes
    edns-buffer-size: 1232
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    minimal-responses: yes
    harden-glue: yes
    harden-below-nxdomain: yes
    do-not-query-localhost: yes
{no_query}    # DNSSEC validation (#149 m1). The root trust anchor is tracked by RFC 5011 (auto-trust-anchor-file), never a
    # static trust-anchor-file: KSK-2024 signs the root since 2026-10-11 and KSK-2017 is revoked on 2027-01-11, so a
    # frozen anchor would turn into SERVFAIL for every name. The file lives in home-sandbox-dns.service's
    # StateDirectory (DynamicUser: /var/lib/private/home-sandbox-dns), bind-mounted inside the unit at
    # {ROOT_ANCHOR_DIR}: the only place Ubuntu's unbound AppArmor profile lets it
    # write ("owner /var/lib/unbound/** rw"). Seeded once from dns-root-data (`home-sandbox-dns seed-anchor`);
    # unbound keeps it current itself (its probes leave through the tunnel like every other query). Broken
    # signatures are SERVFAIL (a +cd query still gets the data).
    module-config: "validator iterator"
    auto-trust-anchor-file: "{ROOT_ANCHOR}"
    # unbound turns aggressive-nsec on by default with the validator: NXDOMAIN synthesized from cached NSEC ranges
    # would answer the random-label probes (health, check, acceptance) from cache on a plain-NSEC zone, so a dead
    # upstream would look alive. Off: every random label is a real upstream query.
    aggressive-nsec: no
    msg-cache-size: 32m
    rrset-cache-size: 64m
    cache-max-ttl: 86400
    prefetch: yes
    # Recover as soon as the tunnel is back (#149 P2-1): without these, servers marked down during a wg-down /
    # wg-up are not probed again until their infra-cache entry expires (default 900 s), and every uncached
    # name answers SERVFAIL meanwhile (#149: t+662 s). With these, measured on a test host with the route deleted
    # exactly as wg_down does: bimodal, 0-6 s or 22-26 s (with or without DNSSEC validation; final run 26/6/0 s);
    # capping infra-cache-max-rtt at 10/5 s was slower (37 s).
    infra-keep-probing: yes
    infra-host-ttl: 60
    # One sandbox cannot monopolise the shared resolver (generous: a busy build peaks well below this).
    ip-ratelimit: 500
    serve-expired: yes
    serve-expired-ttl: 3600
    serve-expired-client-timeout: 1800

remote-control:
    control-enable: no
"""


def parse_wg_quick(text):
    sections, cur = [], None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[(Interface|Peer)\]$", line)
        if m:
            cur = {"_kind": m.group(1)}
            sections.append(cur)
            continue
        if cur is None or "=" not in line:
            raise Bad(f"wg config line {n}: unexpected content")
        k, v = (s.strip() for s in line.split("=", 1))
        cur[k] = v
    ifaces = [s for s in sections if s["_kind"] == "Interface"]
    peers = [s for s in sections if s["_kind"] == "Peer"]
    if len(ifaces) != 1 or len(peers) != 1:
        raise Bad("wg config needs exactly one [Interface] and one [Peer]")
    i, p = ifaces[0], peers[0]
    if not WGKEY.match(i.get("PrivateKey", "")):
        raise Bad("wg config: missing or malformed PrivateKey")
    if not WGKEY.match(p.get("PublicKey", "")):
        raise Bad("wg config: missing or malformed peer PublicKey")
    addrs = [a.strip() for a in i.get("Address", "").split(",") if a.strip()]
    v4 = [a for a in addrs if ipaddress.ip_interface(a).version == 4]
    if not v4:
        raise Bad("wg config: no IPv4 Address")
    ep = p.get("Endpoint", "")
    m = re.match(r"^\[?([0-9A-Fa-f:.]+|[A-Za-z0-9.-]+)\]?:(\d{1,5})$", ep)
    if not m:
        raise Bad("wg config: missing or malformed peer Endpoint")
    allowed = [a.strip() for a in p.get("AllowedIPs", "").split(",") if a.strip()]
    if "0.0.0.0/0" not in allowed:
        raise Bad("wg config: peer AllowedIPs must include 0.0.0.0/0 (all sandbox traffic through the tunnel)")
    return {"private_key": i["PrivateKey"], "addresses4": v4, "peer_key": p["PublicKey"], "endpoint": ep,
            "allowed": allowed, "psk": p.get("PresharedKey")}


class Unresolved(Bad):
    """The peer Endpoint's host name does not resolve (yet): not a config error, retried later (exit 3)."""


def resolve_endpoint(ep, getaddrinfo=socket.getaddrinfo):
    """host:port -> an IP literal endpoint. A name is resolved here, in the host netns (wg setconf runs inside the
    kill-switched netns, which has no route or DNS before the tunnel exists): IPv4 first, then IPv6 (#691 P2-2)."""
    m = re.match(r"^\[?([0-9A-Fa-f:.]+|[A-Za-z0-9.-]+)\]?:(\d{1,5})$", ep)
    if not m or not 0 < int(m.group(2)) < 65536:
        raise Bad("wg config: missing or malformed peer Endpoint")
    host, port = m.group(1), int(m.group(2))
    try:
        ip = ipaddress.ip_address(host)
        return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    except ValueError:
        pass
    if not HOSTNAME.match(host):
        raise Bad("wg config: malformed peer Endpoint host name")
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            infos = getaddrinfo(host, port, fam, socket.SOCK_DGRAM)
        except (socket.gaierror, UnicodeError, OSError):
            continue
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
            return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    raise Unresolved(f"wg config: peer Endpoint {host} does not resolve (yet)")


def wg_setconf_text(c):
    lines = ["[Interface]", f"PrivateKey = {c['private_key']}", "", "[Peer]", f"PublicKey = {c['peer_key']}"]
    if c.get("psk"):
        if not WGKEY.match(c["psk"]):
            raise Bad("wg config: malformed PresharedKey")
        lines.append(f"PresharedKey = {c['psk']}")
    lines += [f"Endpoint = {c['endpoint']}", f"AllowedIPs = {', '.join(c['allowed'])}", "PersistentKeepalive = 25", ""]
    return "\n".join(lines)


def write_secret(path, text):
    tmp = f"{path}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_domains(path):
    names = []
    with open(path) as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip().lower().lstrip(".")
            if not line:
                continue
            if not HOSTNAME.match(line):
                raise Bad(f"bad name in {path}: {line!r}")
            if line not in names:
                names.append(line)
    return names


def singbox(cfg, domains, bypass, env):
    host, port, user, pw = (env.get(k, "") for k in ("EXIT_PROXY_HOST", "EXIT_PROXY_PORT", "EXIT_PROXY_USER", "EXIT_PROXY_PASS"))
    if not host or not port.isdigit() or not user or not pw:
        raise Bad("EXIT_PROXY_HOST/PORT/USER/PASS must be set in the environment")
    rules = [{"action": "sniff", "timeout": "300ms"}]
    if not bypass:
        # One rule per listed host: the sniffed name must match it exactly, and the connection is then dialed
        # to that NAME through the proxy (override_address), never to the IP the sandbox chose. A spoofed
        # SNI/Host can therefore only ever reach the real listed host from the residential address.
        # (sing-box 1.13+ removed sniff_override_destination; route-options override_address replaces it.)
        for name in domains:
            rules.append({"domain": [name], "action": "route", "outbound": "residential", "override_address": name})
    return {
        "log": {"level": "warn", "timestamp": False},
        "dns": {"servers": [{"type": "udp", "tag": "mullvad", "server": str(cfg["_dns"])}]},
        "inbounds": [{"type": "redirect", "tag": "sandboxes", "listen": str(cfg["_tn"].ip),
                      "listen_port": int(cfg["SBX_PROXY_PORT"])}],
        "outbounds": [
            {"type": "direct", "tag": "vpn"},
            {"type": "socks", "tag": "residential", "version": "5", "server": host, "server_port": int(port),
             "username": user, "password": pw},
        ],
        "route": {"rules": rules, "final": "vpn", "default_domain_resolver": "mullvad"},
    }


def _curl_q(v):
    """A curl config-file string: double-quoted, backslash and quote escaped. curl reads its config one line at
    a time, so a newline (or CR/NUL/any control character) would start a new option: refused, never escaped."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in str(v)):
        raise Bad("control character in a value for curl's config (refused)")
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


class MullvadApiError(Bad):
    pass


def mullvad_api(url, form=None, proxy=None):
    """GET/POST url with curl. Returns the response body (str). Everything sensitive (the account number in
    `form`, proxy credentials) is passed in a curl config on stdin: argv is only `curl --config -`.
    proxy: dict with EXIT_PROXY_HOST/PORT/USER/PASS (SOCKS5, remote DNS) or None (curl still honours
    HTTPS_PROXY / ALL_PROXY from the environment)."""
    lines = [f"url = {_curl_q(url)}", "silent", "show-error", "max-time = 60", "connect-timeout = 20",
             'write-out = "\\n%{http_code}"']
    for k, v in (form or {}).items():
        lines.append(f"data-urlencode = {_curl_q(k + '=' + v)}")
    secrets = [v for v in (form or {}).values()]
    if proxy:
        host, port, user, pw = (proxy.get(k, "") for k in ("EXIT_PROXY_HOST", "EXIT_PROXY_PORT", "EXIT_PROXY_USER", "EXIT_PROXY_PASS"))
        if not host or not str(port).isdigit() or not user or not pw:
            raise Bad("--via-exit-proxy needs EXIT_PROXY_HOST/PORT/USER/PASS (from /etc/home-sandbox/exit-proxy.env)")
        if not 0 < int(port) < 65536:
            raise Bad("EXIT_PROXY_PORT is out of range")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not HOSTNAME.match(host):
                raise Bad("EXIT_PROXY_HOST is not a host name or IP address") from None
        if ":" in host:
            host = f"[{host}]"
        lines += [f"proxy = {_curl_q(f'socks5h://{host}:{port}')}", f"proxy-user = {_curl_q(f'{user}:{pw}')}"]
        secrets += [user, pw]
    try:
        p = subprocess.run(["curl", "--config", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True)
    except FileNotFoundError:
        raise Bad("curl is not installed") from None
    host_part = urllib.parse.urlsplit(url).hostname
    if p.returncode != 0:
        err = (p.stderr.strip().splitlines() or ["no detail"])[-1]
        for sec in secrets:
            if sec:
                err = err.replace(sec, "***")
        via = " via the residential exit" if proxy else ""
        raise Bad(f"cannot reach {host_part}{via} (curl exit {p.returncode}: {err[:200]})")
    body, _, code = p.stdout.rpartition("\n")
    status = int(code) if code.isdigit() else 0
    if not 200 <= status < 300:
        detail, api_code = body.strip()[:200], ""
        try:
            doc = json.loads(body)
            if isinstance(doc, dict):
                api_code = str(doc.get("code") or doc.get("error_code") or "")
                detail = str(doc.get("error") or doc.get("detail") or doc.get("message") or "")[:200]
        except ValueError:
            pass
        for sec in secrets:
            if sec:
                detail = detail.replace(sec, "***")
        raise MullvadApiError(f"Mullvad API {host_part} answered HTTP {status}" + (f": {api_code}" if api_code else "")
                              + (f" ({detail})" if detail else ""))
    return body


def mullvad_register(location, out, proxy=None):
    account = sys.stdin.readline().strip().replace(" ", "")
    if not re.fullmatch(r"\d{16}", account):
        raise Bad("expected a 16-digit Mullvad account number on stdin")
    priv = subprocess.run(["wg", "genkey"], check=True, capture_output=True, text=True).stdout.strip()
    pub = subprocess.run(["wg", "pubkey"], input=priv, check=True, capture_output=True, text=True).stdout.strip()
    try:
        relays = json.loads(mullvad_api("https://api.mullvad.net/www/relays/wireguard/", proxy=proxy))
    except ValueError:
        raise Bad("Mullvad relay list is not JSON") from None
    pick = [x for x in relays if x.get("active") and str(x.get("hostname", "")).startswith(location + "-")]
    if not pick:
        raise Bad(f"no active Mullvad WireGuard relay matches {location!r}")
    relay = sorted(pick, key=lambda x: x["hostname"])[0]
    assigned = mullvad_api("https://api.mullvad.net/wg/", form={"account": account, "pubkey": pub}, proxy=proxy).strip()
    try:
        v4 = [a for a in assigned.split(",") if a and ipaddress.ip_interface(a).version == 4]
    except ValueError:
        raise Bad("Mullvad answered something that is not a tunnel address list") from None
    if not v4:
        raise Bad("Mullvad did not return an IPv4 tunnel address")
    pubkey = relay.get("pubkey") or relay.get("public_key")
    text = (f"[Interface]\nPrivateKey = {priv}\nAddress = {v4[0]}\n\n[Peer]\nPublicKey = {pubkey}\n"
            f"Endpoint = {relay['ipv4_addr_in']}:51820\nAllowedIPs = 0.0.0.0/0\n")
    parse_wg_quick(text)
    write_secret(out, text)
    return relay["hostname"], v4[0]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["env", "nft-host", "nft-ns", "nft-exit", "nft-dns", "unbound", "wg-setconf",
                                    "wg-validate", "singbox", "mullvad-register"])
    ap.add_argument("--env", default=os.environ.get("SBX_ENV_FILE", "/etc/home-sandbox/egress.env"))
    ap.add_argument("--conf")
    ap.add_argument("--out")
    ap.add_argument("--domains")
    ap.add_argument("--bypass", action="store_true")
    ap.add_argument("--location", default="de-fra")
    ap.add_argument("--via-exit-proxy", action="store_true")
    ap.add_argument("--wan-if", help="nft-host, direct-nat: the uplink in use")
    ap.add_argument("--lock-wan-forwarding", action="store_true",
                    help="nft-host, direct-nat: this script turned the uplink's forwarding on; drop uplink transit")
    a = ap.parse_args(argv)
    try:
        cfg = load_env(a.env)
        if a.cmd == "env":
            sys.stdout.write(public_env(cfg))
        elif a.cmd == "nft-host":
            if a.lock_wan_forwarding and not a.wan_if:
                raise Bad("--lock-wan-forwarding needs --wan-if")
            lock = a.wan_if if a.lock_wan_forwarding and cfg["SBX_EGRESS_PROFILE"] == "direct-nat" else None
            sys.stdout.write(nft_host(cfg, lock_wan=lock))
        elif a.cmd == "nft-ns":
            sys.stdout.write(nft_ns(cfg))
        elif a.cmd == "nft-exit":
            sys.stdout.write(nft_exit(cfg))
        elif a.cmd == "nft-dns":
            sys.stdout.write(nft_dns(cfg))
        elif a.cmd == "unbound":
            sys.stdout.write(unbound_conf(cfg))
        elif a.cmd in ("wg-setconf", "wg-validate"):
            if not a.conf:
                raise Bad("--conf is required")
            with open(a.conf) as f:
                c = parse_wg_quick(f.read())
            if a.cmd == "wg-setconf":
                if not a.out:
                    raise Bad("--out is required")
                c["endpoint"] = resolve_endpoint(c["endpoint"])
                write_secret(a.out, wg_setconf_text(c))
            print("\n".join(c["addresses4"]))
        elif a.cmd == "singbox":
            if not a.out or not a.domains:
                raise Bad("--out and --domains are required")
            doc = singbox(cfg, read_domains(a.domains), a.bypass, os.environ)
            write_secret(a.out, json.dumps(doc, indent=1) + "\n")
        elif a.cmd == "mullvad-register":
            if not a.out:
                raise Bad("--out is required")
            host, addr = mullvad_register(a.location, a.out, proxy=os.environ if a.via_exit_proxy else None)
            print(f"registered a new WireGuard device; relay {host}, tunnel address {addr}")
        return 0
    except Unresolved as e:
        print(f"sbx_render: {e}", file=sys.stderr)
        return 3
    except (Bad, ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"sbx_render: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
