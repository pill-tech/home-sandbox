"""OSS Phase 3 Workstream A: the egress profiles of sbx_render.py (direct-nat, wireguard-killswitch, none)."""
import ipaddress
import os
import socket
import subprocess
import sys
import tempfile
import unittest

from helpers import REPO, load

R = load("host/netns/sbx_render.py", "sbx_render_profiles")
SHIPPED = os.path.join(REPO, "host/etc/home-sandbox/egress.env")
OSS = dict(SBX_EGRESS_PROFILE="direct-nat", SBX_DNS="1.1.1.1", SBX_OCI_PORTS="", SBX_ROUTER_BRIDGE_PORT="",
           SBX_HTTP_BRIDGE_PORT="")


def cfg(**over):
    c = dict(R.DEFAULTS)
    c.update(over)
    return R.validate(c)


def env_file(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".env", delete=False)
    f.write(text)
    f.close()
    return f.name


def chain(text, name):
    lines, on = [], False
    for ln in text.splitlines():
        if ln.strip().startswith(f"chain {name} {{"):
            on = True
            continue
        if on and ln.strip() == "}":
            break
        if on:
            lines.append(ln.strip())
    return lines


class Profiles(unittest.TestCase):
    def test_default_is_wireguard_killswitch(self):
        c = R.load_env(SHIPPED)
        self.assertEqual(c["SBX_EGRESS_PROFILE"], "wireguard-killswitch")
        self.assertEqual(c["SBX_WAN_IF"], "")
        self.assertEqual(c["SBX_HTTP_BRIDGE_PORT"], "")

    def test_alias_normalized(self):
        self.assertEqual(cfg(SBX_EGRESS_PROFILE="wireguard-vpn")["SBX_EGRESS_PROFILE"], "wireguard-killswitch")
        a = R.nft_host(cfg(SBX_EGRESS_PROFILE="wireguard-vpn"))
        self.assertEqual(a, R.nft_host(cfg()))

    def test_unknown_profile_refused(self):
        for p in ("nat", "wireguard", "", "DIRECT-NAT", "direct-nat;"):
            with self.subTest(p=p), self.assertRaises(R.Bad):
                cfg(SBX_EGRESS_PROFILE=p)

    def test_wireguard_unchanged_shape(self):
        t = R.nft_host(cfg())
        self.assertNotIn("masquerade", t)
        self.assertIn('iifname "br-sbx" oifname "veth-sbx-host" ip daddr != @blocked4 accept', t)
        self.assertIn('iifname "veth-sbx-host" drop', t)
        self.assertNotIn("hb_per_src", t)
        self.assertNotIn("sandbox-local-dns", t)

    def test_direct_nat_contract(self):
        t = R.nft_host(cfg(**OSS))
        fwd = chain(t, "forward")
        self.assertEqual(fwd[0], "type filter hook forward priority filter - 10; policy accept;")
        self.assertEqual(fwd[1:], [
            'iifname "br-sbx" ip saddr != 10.200.0.0/16 drop',
            'iifname "br-sbx" ip daddr @blocked4 counter drop comment "sandbox-blocked4-drop"',
            'iifname "br-sbx" oifname != "br-sbx" ip daddr != @blocked4 accept',
            'iifname "br-sbx" counter drop comment "sandbox-fallthrough"',
            'oifname "br-sbx" ip daddr 10.200.0.0/16 ct state established,related accept',
            'oifname "br-sbx" counter drop comment "sandbox-inbound-drop"',
        ])
        self.assertNotIn("policy drop", t, "never a host-wide policy drop (Docker, libvirt keep forwarding)")
        nat = chain(t, "postrouting")
        self.assertEqual(nat[1:], ['ip saddr 10.200.0.0/16 oifname != "br-sbx" ip daddr != @blocked4 masquerade'])
        self.assertNotIn("veth-sbx-host", t)
        inp = chain(t, "input")
        self.assertEqual(inp[-1], 'iifname "br-sbx" drop')
        self.assertIn('iifname "br-sbx" ip saddr != 10.200.0.0/16 drop', inp)
        self.assertNotIn("tcp dport { ", t, "no OCI port open when SBX_OCI_PORTS is empty")

    def test_direct_nat_with_wan(self):
        t = R.nft_host(cfg(SBX_WAN_IF="enp3s0", **OSS))
        self.assertIn('iifname "br-sbx" oifname "enp3s0" ip daddr != @blocked4 accept', t)
        self.assertEqual(chain(t, "postrouting")[1:], ['ip saddr 10.200.0.0/16 oifname "enp3s0" masquerade'])

    def test_direct_nat_dns_safety(self):
        for d in ("10.64.0.1", "192.168.1.1", "100.100.100.100", "172.16.0.53", "127.0.0.53", "169.254.169.254"):
            with self.subTest(d=d), self.assertRaises(R.Bad):
                cfg(**dict(OSS, SBX_DNS=d))
        cfg(**dict(OSS, SBX_DNS="9.9.9.9"))
        c = cfg(**dict(OSS, SBX_DNS="10.200.0.1"))
        t = R.nft_host(c)
        self.assertIn('iifname "br-sbx" ip daddr 10.200.0.1 udp dport 53 accept comment "sandbox-local-dns"', t)
        self.assertIn('iifname "br-sbx" ip daddr 10.200.0.1 tcp dport 53 accept comment "sandbox-local-dns"', t)

    def test_none_drops_everything(self):
        t = R.nft_host(cfg(SBX_EGRESS_PROFILE="none", SBX_ROUTER_BRIDGE_PORT=""))
        self.assertEqual(chain(t, "forward")[1:], [
            'iifname "br-sbx" counter drop comment "sandbox-egress-none"',
            'oifname "br-sbx" counter drop comment "sandbox-inbound-drop"',
        ])
        self.assertNotIn("masquerade", t)
        self.assertNotIn("postrouting", t)
        self.assertIn("set blocked4", t)
        # none takes the legacy DNS default (no egress, the resolver is never reached)
        cfg(SBX_EGRESS_PROFILE="none")

    def test_blocked4_and_l2_spoof_in_every_profile(self):
        for p, extra in (("wireguard-killswitch", {}), ("direct-nat", OSS), ("none", {})):
            with self.subTest(p=p):
                c = dict(extra)
                c["SBX_EGRESS_PROFILE"] = p
                t = R.nft_host(cfg(**c))
                self.assertIn("elements = { " + ", ".join(R.BLOCKED4) + " }", t)
                self.assertIn('iifname "br-sbx" ip saddr != 10.200.0.0/16 drop', chain(t, "input"))
                self.assertIn('iifname "br-sbx" drop', chain(t, "input"))

    def test_http_bridge(self):
        t = R.nft_host(cfg(SBX_HTTP_BRIDGE_PORT="8080", **{k: v for k, v in OSS.items() if k != "SBX_HTTP_BRIDGE_PORT"}))
        self.assertIn("set hb_per_src {", t)
        self.assertIn('tcp dport 8080 ct state new add @hb_per_src { ip saddr ct count over 64 } counter reject with '
                      'tcp reset comment "http-bridge-per-src"', t)
        self.assertIn('iifname "br-sbx" ip daddr 10.200.0.1 tcp dport 8080 accept comment "http-bridge"', t)
        inp = chain(t, "input")
        i_cap = next(i for i, ln in enumerate(inp) if "http-bridge-per-src" in ln)
        i_acc = next(i for i, ln in enumerate(inp) if ln.endswith('comment "http-bridge"'))
        self.assertLess(i_cap, i_acc, "the cap comes before the accept")
        for bad in ("80", "1023", "65536", "5000", "8317", "12380", "5353", "x"):
            with self.subTest(bad=bad), self.assertRaises(R.Bad):
                cfg(SBX_HTTP_BRIDGE_PORT=bad)

    def test_wan_if_validation(self):
        for bad in ("br-sbx", "veth-sbx-host", "wg-mullvad", "lo", "eth 0", "a" * 16, "eth0;x"):
            with self.subTest(bad=bad), self.assertRaises(R.Bad):
                cfg(SBX_WAN_IF=bad, **OSS)
        cfg(SBX_WAN_IF="eth0", **OSS)

    def test_wan_if_vlan_and_bond_names(self):
        # G1: real uplink names the routing table shows (VLAN / bond children, underscores) are accepted.
        for good in ("eth0.100", "bond0.20", "br_lan", "enp3s0f1", "eno1", "Eth0", "wan0-1"):
            with self.subTest(good=good):
                t = R.nft_host(cfg(SBX_WAN_IF=good, **OSS))
                self.assertIn(f'ip saddr 10.200.0.0/16 oifname "{good}" masquerade', t)
        for bad in (".eth0", "-eth0", "eth0/1", "eth0 1", "eth0@x", "a" * 16, ""):
            with self.subTest(bad=bad):
                self.assertFalse(R.WAN_IFNAME.match(bad))

    def test_tcp_reset_on_closed_bridge_ports(self):
        # P2-3: direct-nat / none answer a TCP connect to a closed bridge port with a reset, right before the drop.
        rej = 'iifname "br-sbx" ip daddr 10.200.0.1 ip protocol tcp reject with tcp reset comment "sandbox-host-tcp-reject"'
        for c in (cfg(**OSS), cfg(SBX_EGRESS_PROFILE="none", SBX_ROUTER_BRIDGE_PORT="")):
            with self.subTest(p=c["SBX_EGRESS_PROFILE"]):
                inp = chain(R.nft_host(c), "input")
                self.assertEqual(inp[-2:], [rej, 'iifname "br-sbx" drop'])
        # Open ports (OCI, bridges) are accepted before the reject.
        inp = chain(R.nft_host(cfg(**dict(OSS, SBX_OCI_PORTS="5000"))), "input")
        self.assertLess(inp.index('iifname "br-sbx" ip daddr 10.200.0.1 tcp dport { 5000 } accept'), inp.index(rej))
        self.assertNotIn("sandbox-host-tcp-reject", R.nft_host(cfg()))

    def test_wan_transit_lock(self):
        # P2-1: only when the script turned the uplink's forwarding on; last in the forward chain.
        t = R.nft_host(cfg(**OSS), lock_wan="eth0.100")
        self.assertEqual(chain(t, "forward")[-1],
                         'iifname "eth0.100" oifname != "br-sbx" meta nfproto ipv4 counter drop '
                         'comment "sandbox-wan-no-transit"')
        self.assertNotIn("sandbox-wan-no-transit", R.nft_host(cfg(**OSS)))
        # #714 n1: IPv4 only. Only IPv4 forwarding is turned on by the script, so an IPv6 uplink's transit (a host
        # routing IPv6 with IPv4 forwarding off) is never dropped: no rule of the lock matches without nfproto ipv4.
        lock = [ln for ln in chain(t, "forward") if "sandbox-wan-no-transit" in ln]
        self.assertEqual(len(lock), 1)
        self.assertIn(" meta nfproto ipv4 ", lock[0])
        for bad in ("br-sbx", "lo", "eth0;drop", "a" * 16):
            with self.subTest(bad=bad), self.assertRaises(R.Bad):
                R.nft_host(cfg(**OSS), lock_wan=bad)

    def test_wireguard_killswitch_byte_identical_with_lock_args(self):
        # The live hosts' table never moves: --wan-if / --lock-wan-forwarding are ignored outside direct-nat.
        render = os.path.join(REPO, "host/netns/sbx_render.py")
        base = subprocess.run([sys.executable, "-I", render, "nft-host", "--env", SHIPPED], capture_output=True,
                              text=True, check=True).stdout
        locked = subprocess.run([sys.executable, "-I", render, "nft-host", "--env", SHIPPED, "--wan-if", "eth0",
                                 "--lock-wan-forwarding"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(base, locked)
        self.assertEqual(base, R.nft_host(R.load_env(SHIPPED)))
        self.assertNotIn("sandbox-host-tcp-reject", base)
        r = subprocess.run([sys.executable, "-I", render, "nft-host", "--env", SHIPPED, "--lock-wan-forwarding"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, "--lock-wan-forwarding without --wan-if is refused")


class Endpoint(unittest.TestCase):
    """P2-2: a host-name peer Endpoint is resolved in the host netns (wg setconf runs in the closed netns)."""

    @staticmethod
    def gai(table):
        def f(host, port, fam, typ):
            for h, af, ip in table:
                if h == host and af == fam:
                    return [(af, typ, 17, "", (ip, port) if af == socket.AF_INET else (ip, port, 0, 0))]
            raise socket.gaierror(socket.EAI_NONAME, "no such name")
        return f

    def test_literals_pass_through(self):
        self.assertEqual(R.resolve_endpoint("185.65.135.1:51820"), "185.65.135.1:51820")
        self.assertEqual(R.resolve_endpoint("[2a03:1b20::1]:51820"), "[2a03:1b20::1]:51820")

    def test_name_prefers_ipv4_then_ipv6(self):
        g = self.gai([("vpn.example.net", socket.AF_INET6, "2001:db8::7"), ("vpn.example.net", socket.AF_INET, "203.0.113.7")])
        self.assertEqual(R.resolve_endpoint("vpn.example.net:51820", getaddrinfo=g), "203.0.113.7:51820")
        g6 = self.gai([("v6.example.net", socket.AF_INET6, "2001:db8::7")])
        self.assertEqual(R.resolve_endpoint("v6.example.net:443", getaddrinfo=g6), "[2001:db8::7]:443")

    def test_unresolvable_is_its_own_error(self):
        with self.assertRaises(R.Unresolved):
            R.resolve_endpoint("nope.invalid:51820", getaddrinfo=self.gai([]))
        for bad in ("vpn.example.net", "vpn.example.net:0", "vpn.example.net:70000", "a_b.example:51820", ":51820"):
            with self.subTest(bad=bad), self.assertRaises(R.Bad) as e:
                R.resolve_endpoint(bad, getaddrinfo=self.gai([]))
            self.assertNotIsInstance(e.exception, R.Unresolved)

    def test_wg_setconf_exit_codes(self):
        key = "A" * 42 + "A="
        conf = env_file(f"[Interface]\nPrivateKey = {key}\nAddress = 10.64.1.2/32\n\n[Peer]\nPublicKey = {key}\n"
                        "Endpoint = does-not-exist.invalid:51820\nAllowedIPs = 0.0.0.0/0\n")
        out = conf + ".setconf"
        try:
            r = subprocess.run([sys.executable, "-I", os.path.join(REPO, "host/netns/sbx_render.py"), "wg-setconf",
                                "--conf", conf, "--out", out, "--env", SHIPPED], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3, r.stderr)
            self.assertIn("does not resolve", r.stderr)
            self.assertFalse(os.path.exists(out), "nothing written when the endpoint does not resolve")
        finally:
            os.unlink(conf)

    def test_oss_env_file_round_trip(self):
        p = env_file("".join(f"{k}={v}\n" for k, v in OSS.items()))
        try:
            c = R.load_env(p)
            out = R.public_env(c)
            self.assertIn("SBX_EGRESS_PROFILE=direct-nat\n", out)
            self.assertIn("SBX_ROUTER_BRIDGE_PORT=\n", out)
            self.assertIn("SBX_OCI_PORTS=\n", out)
            host = R.nft_host(c)
            self.assertNotIn("rb_per_src", host)   # the legacy router bridge's port is closed: no set, no rule
            self.assertNotIn("tcp dport 8317", host)
        finally:
            os.unlink(p)

    def test_alias_in_env_file(self):
        p = env_file("SBX_EGRESS_PROFILE=wireguard-vpn\n")
        try:
            self.assertIn("SBX_EGRESS_PROFILE=wireguard-killswitch\n", R.public_env(R.load_env(p)))
        finally:
            os.unlink(p)

    def test_blocked4_is_what_spec_lists(self):
        want = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                "192.168.0.0/16", "224.0.0.0/3"]
        self.assertEqual(R.BLOCKED4, want)
        for n in want:
            ipaddress.ip_network(n)


if __name__ == "__main__":
    unittest.main()
