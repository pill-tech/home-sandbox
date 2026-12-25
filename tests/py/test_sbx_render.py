import base64
import contextlib
import io
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest

from helpers import REPO, load

R = load("host/netns/sbx_render.py", "sbx_render")
K1 = base64.b64encode(b"\x01" * 32).decode()
K2 = base64.b64encode(b"\x02" * 32).decode()
WG = f"""[Interface]
PrivateKey = {K1}
Address = 10.66.77.88/32,fc00:bbbb:bbbb:bb01::1:1/128
DNS = 10.64.0.1

[Peer]
PublicKey = {K2}
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 185.213.154.68:51820
"""


def cfg(**over):
    c = dict(R.DEFAULTS)
    c.update(over)
    return R.validate(c)


class Settings(unittest.TestCase):
    def test_defaults(self):
        c = R.load_env(os.path.join(REPO, "host/etc/home-sandbox/egress.env"))
        self.assertEqual(c["SBX_BRIDGE"], "br-sbx")
        self.assertEqual(str(c["_subnet"]), "10.200.0.0/16")
        self.assertEqual(str(c["_br"].ip), "10.200.0.1")

    def test_shipped_env_equals_defaults(self):
        c = R.load_env(os.path.join(REPO, "host/etc/home-sandbox/egress.env"))
        for k, v in R.DEFAULTS.items():
            self.assertEqual(c[k], v, k)

    def test_refusals(self):
        bad = [
            dict(SBX_SUBNET="192.168.0.0/16", SBX_BRIDGE_ADDR="192.168.0.1/16"),
            dict(SBX_SUBNET="100.64.0.0/16", SBX_BRIDGE_ADDR="100.64.0.1/16"),
            dict(SBX_BRIDGE_ADDR="10.201.0.1/16"),
            dict(SBX_TRANSIT_NS="10.202.0.2/30"),
            dict(SBX_TRANSIT_HOST="10.200.5.1/30", SBX_TRANSIT_NS="10.200.5.2/30"),
            dict(SBX_BRIDGE="this-name-is-too-long"),
            dict(SBX_BRIDGE="br sbx"),
            dict(SBX_RULE_PRIORITY="5210"),
            dict(SBX_TABLE="254"),
            dict(SBX_TABLE="52"),
            dict(SBX_OCI_PORTS="5000,70000"),
            dict(SBX_WG_MTU="9000"),
        ]
        for b in bad:
            with self.subTest(b=b), self.assertRaises((R.Bad, ValueError)):
                cfg(**b)

    def test_unknown_key_refused(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("SBX_EVIL=$(reboot)\n")
        try:
            with self.assertRaises(R.Bad):
                R.load_env(f.name)
        finally:
            os.unlink(f.name)


class HostTable(unittest.TestCase):
    def setUp(self):
        self.t = R.nft_host(cfg())

    def test_atomic_replace(self):
        self.assertTrue(self.t.splitlines()[3:6] == ["table inet home_sandbox", "delete table inet home_sandbox",
                                                     "table inet home_sandbox {"])

    def test_blocked_ranges(self):
        for net in ("100.64.0.0/10", "192.168.0.0/16", "127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16"):
            self.assertIn(net, self.t)

    def test_input_only_oci_on_bridge_ip(self):
        inp = self.t.split("chain input")[1].split("chain forward")[0]
        lines = [l.strip() for l in inp.splitlines() if "br-sbx" in l]
        self.assertIn('iifname "br-sbx" ip daddr 10.200.0.1 tcp dport { 5000 } accept', lines)
        self.assertEqual(lines[-1], 'iifname "br-sbx" drop')
        accepts = [l for l in lines if l.endswith("accept")]
        self.assertTrue(all("10.200.0.1" in l or "established" in l for l in accepts), accepts)

    def test_forward_only_to_netns_and_not_private(self):
        fwd = self.t.split("chain forward")[1]
        self.assertIn('iifname "br-sbx" oifname "veth-sbx-host" ip daddr != @blocked4 accept', fwd)
        self.assertIn('iifname "br-sbx" counter drop comment "sandbox-fallthrough"', fwd)
        self.assertIn('oifname "br-sbx" drop', fwd)
        self.assertIn('iifname "br-sbx" ip saddr != 10.200.0.0/16 drop', fwd)

    def test_policy_accept_only_scoped(self):
        # The host table never drops traffic that does not touch the sandbox interfaces.
        for l in self.t.splitlines():
            l = l.strip()
            if l.endswith("drop"):
                self.assertTrue("br-sbx" in l or "veth-sbx-host" in l, l)

    def test_no_oci_ports(self):
        t = R.nft_host(cfg(SBX_OCI_PORTS=""))
        self.assertNotIn("tcp dport {  }", t)


class KillSwitch(unittest.TestCase):
    def setUp(self):
        self.t = R.nft_ns(cfg())

    def test_policies_drop(self):
        for chain in ("input", "forward", "output"):
            body = self.t.split(f"chain {chain} {{")[1].split("}")[0]
            self.assertIn("policy drop;", body, chain)

    def test_only_wg_out(self):
        fwd = self.t.split("chain forward {")[1].split("}")[0]
        outs = [l for l in fwd.splitlines() if "accept" in l and 'iifname "veth-sbx-ns"' in l]
        self.assertTrue(outs and all('oifname "wg-mullvad"' in l for l in outs))
        out = self.t.split("chain output {")[1].split("}")[0]
        for l in out.splitlines():
            if "accept" in l and "oifname" in l:
                self.assertTrue('"wg-mullvad"' in l or '"lo"' in l or "established" in l, l)

    def test_mss_clamp_both_directions_before_accepts(self):
        fwd = self.t.split("chain forward {")[1].split("}")[0]
        lines = [l.strip() for l in fwd.splitlines() if l.strip() and not l.strip().startswith(("#", "type"))]
        self.assertEqual(lines[0], 'oifname "wg-mullvad" tcp flags syn tcp option maxseg size set rt mtu')
        self.assertEqual(lines[1], 'iifname "wg-mullvad" tcp flags syn tcp option maxseg size set rt mtu')
        self.assertTrue(all("accept" in l for l in lines[2:]))

    def test_nat_only_on_tunnel(self):
        self.assertIn('oifname "wg-mullvad" ip saddr 10.200.0.0/16 masquerade', self.t)

    def test_exit_redirect(self):
        t = R.nft_exit(cfg())
        self.assertIn("redirect to :12380", t)
        self.assertIn('iifname "veth-sbx-ns"', t)

    def test_resolver_port_only_after_dnat(self):
        inp = self.t.split("chain input {")[1].split("}")[0]
        for proto in ("udp", "tcp"):
            # Pinned to the resolver's address (m3), and only for DNATed sandbox traffic.
            self.assertIn(f'iifname "veth-sbx-ns" ip saddr 10.200.0.0/16 ip daddr 10.201.0.2 {proto} dport 5353 '
                          'ct status dnat accept', inp)
        self.assertEqual(len([l for l in inp.splitlines() if "dport 5353" in l]), 2)
        # No plain (non-DNAT) way in to the resolver, and nothing on :53 in the netns itself.
        self.assertNotRegex(inp, r"dport 5353 accept")
        self.assertNotRegex(inp, r"dport 53 ")


class SandboxDns(unittest.TestCase):
    """home-sandbox-dns: unbound in the netns, recursive, every upstream query over TCP through the tunnel."""

    def test_port_settings(self):
        self.assertEqual(cfg()["SBX_DNS_PORT"], "5353")
        for bad in ("53", "1023", "65536", "x", "12380"):
            with self.assertRaises(R.Bad, msg=bad):
                cfg(SBX_DNS_PORT=bad)

    def test_dnat_only_sandbox_queries_to_the_guest_resolver(self):
        t = R.nft_dns(cfg())
        self.assertEqual(t.splitlines()[4:7], ["table inet sbx_dns", "delete table inet sbx_dns", "table inet sbx_dns {"])
        rules = [l.strip() for l in t.splitlines() if "dnat" in l and not l.strip().startswith("#")]
        self.assertEqual(rules, [
            'iifname "veth-sbx-ns" ip saddr 10.200.0.0/16 ip daddr 10.64.0.1 udp dport 53 dnat ip to 10.201.0.2:5353',
            'iifname "veth-sbx-ns" ip saddr 10.200.0.0/16 ip daddr 10.64.0.1 tcp dport 53 dnat ip to 10.201.0.2:5353',
        ])
        self.assertIn("type nat hook prerouting priority dstnat; policy accept;", t)

    def test_follows_settings(self):
        c = cfg(SBX_DNS="10.64.0.3", SBX_DNS_PORT="5400", SBX_TRANSIT_HOST="10.201.4.1/30", SBX_TRANSIT_NS="10.201.4.2/30")
        self.assertIn("ip daddr 10.64.0.3 udp dport 53 dnat ip to 10.201.4.2:5400", R.nft_dns(c))
        u = R.unbound_conf(c)
        self.assertIn("interface: 10.201.4.2@5400\n", u)
        self.assertIn("port: 5400\n", u)

    def test_unbound_conf(self):
        u = R.unbound_conf(cfg())
        kv = [l.strip() for l in u.splitlines() if l.strip() and not l.strip().startswith("#")]
        for want in ("interface: 10.201.0.2@5353", "port: 5353", "do-ip6: no", "access-control: 0.0.0.0/0 refuse",
                     "access-control: 10.200.0.0/16 allow", 'username: ""', 'chroot: ""', 'pidfile: ""',
                     "tcp-upstream: yes", "do-not-query-localhost: yes", 'module-config: "validator iterator"',
                     # #149 m1: RFC 5011 root anchor, writable for unbound under its AppArmor profile.
                     'auto-trust-anchor-file: "/var/lib/unbound/home-sandbox-dns/root.key"',
                     # #482 M2: no NXDOMAIN synthesized from cached NSEC: random-label probes always go upstream.
                     "aggressive-nsec: no",
                     "control-enable: no", "hide-version: yes", "serve-expired: yes", "prefetch: yes",
                     # #149 P2-1: recover right after a tunnel outage instead of SERVFAIL for up to 900 s.
                     "infra-keep-probing: yes", "infra-host-ttl: 60",
                     # m4: fairness on the shared resolver.
                     "tcp-idle-timeout: 10000", "ip-ratelimit: 500",
                     # #616: no reply dropped for slow cold recursion.
                     "discard-timeout: 0"):
            self.assertIn(want, kv)
        # #628 P1-1: tcp-reuse-timeout at its default (1.19.2 also uses it as the upstream TCP read deadline).
        self.assertFalse([l for l in kv if l.startswith("tcp-reuse-timeout:")], kv)
        # m4: delegations into blocked space fail fast (the kill switch's output drop stays the real guard).
        self.assertEqual([l.split(": ", 1)[1] for l in kv if l.startswith("do-not-query-address:")], R.BLOCKED4)
        self.assertEqual([l for l in kv if l.startswith("interface:")], ["interface: 10.201.0.2@5353"])
        # #149 m1: never a static anchor (KSK-2017 is revoked on 2027-01-11: a frozen anchor is SERVFAIL for all).
        self.assertEqual([l for l in kv if re.match(r"(trust-anchor|trusted-keys|auto-trust-anchor)", l)],
                         [f'auto-trust-anchor-file: "{R.ROOT_ANCHOR}"'])
        self.assertTrue(R.ROOT_ANCHOR.startswith("/var/lib/unbound/"), "Ubuntu's AppArmor profile: owner /var/lib/unbound/** rw")
        self.assertNotIn("val-permissive-mode: yes", u)
        # #127/#128: UDP from the Mullvad exit is lossy and Mullvad's resolver fails names, so no forwarder at all
        # (neither Mullvad nor a third-party resolver) and no upstream UDP.
        self.assertNotRegex(u, r"(?m)^\s*(forward-zone|forward-addr|forward-host|stub-zone|forward-tls-upstream)")
        self.assertNotRegex(u, r"tcp-upstream: no|do-tcp: no|interface: 0\.0\.0\.0")
        self.assertLess(kv.index("access-control: 0.0.0.0/0 refuse"), kv.index("access-control: 10.200.0.0/16 allow"))
        # The netns's own address (rules-on's cache warm-up, `home-sandbox-dns check`); nothing else may ask.
        self.assertEqual([l for l in kv if l.startswith("access-control:")],
                         ["access-control: 0.0.0.0/0 refuse", "access-control: 10.200.0.0/16 allow",
                          "access-control: 10.201.0.2/32 allow"])

    def test_cli(self):
        for cmd, want in (("unbound", "tcp-upstream: yes"), ("nft-dns", "table inet sbx_dns {")):
            p = subprocess.run(["python3", os.path.join(REPO, "host/netns/sbx_render.py"), cmd, "--env",
                                os.path.join(REPO, "host/etc/home-sandbox/egress.env")], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn(want, p.stdout)


@unittest.skipUnless(shutil.which("unbound") and shutil.which("dig") and os.path.isdir("/etc/unbound")
                     and os.access("/etc/unbound", os.W_OK), "unbound, dig and a writable /etc/unbound (root) needed")
class UnboundLive(unittest.TestCase):
    """The rendered config under a real unbound (only the listen address moves to loopback), from /etc/unbound like
    production: Ubuntu's AppArmor profile lets unbound read config nowhere else. HS_NET_TESTS=1 (needs internet, e.g.
    a build box): resolves the #127/#128 names by TCP recursion."""

    NAMES = ("index.crates.io", "static.crates.io", "static.rust-lang.org", "files.pythonhosted.org",
             "deb.debian.org", "ghcr.io", "registry-1.docker.io")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        conf = R.unbound_conf(cfg())
        conf = conf.replace("interface: 10.201.0.2@5353", f"interface: 127.0.0.1@{self.port}")
        conf = conf.replace("port: 5353", f"port: {self.port}")
        conf = conf.replace("access-control: 10.200.0.0/16 allow", "access-control: 127.0.0.0/8 allow")
        # The RFC 5011 anchor in a throwaway directory where unbound's AppArmor profile lets it write, seeded from
        # dns-root-data like `home-sandbox-dns seed-anchor` does.
        self.anchor_dir = f"/var/lib/unbound/home-sandbox-dns-test-{os.getpid()}"
        os.makedirs(self.anchor_dir, exist_ok=True)
        anchor = os.path.join(self.anchor_dir, "root.key")
        if os.path.exists("/usr/share/dns/root.key"):
            shutil.copyfile("/usr/share/dns/root.key", anchor)
        else:  # no dns-root-data here: validation tests are skipped; unbound still has to start
            conf = conf.replace('    module-config: "validator iterator"\n', '    module-config: "iterator"\n')
        conf = conf.replace(R.ROOT_ANCHOR, anchor)
        self.conf = f"/etc/unbound/home-sandbox-dns-test-{os.getpid()}.conf"
        with open(self.conf, "w") as f:
            f.write(conf)
        os.chmod(self.conf, 0o644)
        if shutil.which("unbound-checkconf"):
            c = subprocess.run(["unbound-checkconf", self.conf], capture_output=True, text=True)
            self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
        self.log = open(os.path.join(self.d, "log"), "w+")
        self.p = subprocess.Popen(["unbound", "-d", "-p", "-c", self.conf], stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            if self._dig("localhost", timeout=1):
                break
            time.sleep(0.1)

    def tearDown(self):
        self.p.terminate()
        self.p.wait(10)
        self.log.close()
        os.unlink(self.conf)
        shutil.rmtree(self.d)
        shutil.rmtree(self.anchor_dir, ignore_errors=True)

    def _dig(self, name, timeout=12, tcp=False):
        r = subprocess.run(["dig", "+short", f"+time={timeout}", "+tries=1"] + (["+tcp"] if tcp else []) +
                           ["-p", str(self.port), "@127.0.0.1", name, "A"], capture_output=True, text=True)
        return [l for l in r.stdout.split() if l.count(".") == 3 and all(p.isdigit() for p in l.split("."))]

    def _warm(self):  # like rules-on: prime the root (and, validating, its DNSKEY) before timing real names
        for q in ((".", "NS"), (".", "DNSKEY")):
            subprocess.run(["dig", "+time=20", "+tries=1", "-p", str(self.port), "@127.0.0.1", *q], capture_output=True)

    def _status(self, name, *opts):  # (rcode, flags) of a full dig answer
        r = subprocess.run(["dig", "+time=12", "+tries=1", "+dnssec", *opts, "-p", str(self.port), "@127.0.0.1", name, "A"],
                           capture_output=True, text=True).stdout
        rc = re.search(r"status: ([A-Z]+)", r)
        fl = re.search(r";; flags: ([a-z ]+);", r)
        return (rc.group(1) if rc else None), (fl.group(1).split() if fl else [])

    @unittest.skipUnless(shutil.which("unbound-checkconf"), "unbound-checkconf needed")
    def test_aggressive_nsec_off(self):  # #482 M2: unbound itself parses it as off (its default is yes)
        r = subprocess.run(["unbound-checkconf", "-o", "aggressive-nsec", self.conf], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "no"), r.stderr)

    @unittest.skipUnless(shutil.which("unbound-checkconf"), "unbound-checkconf needed")
    def test_cold_cache_timeouts(self):  # #616: discard-timeout off; #628 P1-1: tcp-reuse-timeout at its 60 s default
        for opt, want in (("discard-timeout", "0"), ("tcp-reuse-timeout", "60000")):
            r = subprocess.run(["unbound-checkconf", "-o", opt, self.conf], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, want), opt + ": " + r.stderr)

    SLOW_ZONE, SLOW_ADDR, SLOW_DELAY = "slow.hs-test.", "198.51.100.42", 2.1

    @staticmethod
    def _slow_auth(stop, delay, seen):
        """A TCP-only authoritative stub on 127.0.0.1:<ephemeral> that waits `delay` s before every answer:
        NOERROR, AA, `A SLOW_ADDR` for any A question (NODATA otherwise). Returns (listening socket, port)."""
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", 0))
        ls.listen(16)
        ls.settimeout(0.2)

        def recvn(c, n):
            b = b""
            while len(b) < n:
                chunk = c.recv(n - len(b))
                if not chunk:
                    raise ConnectionError
                b += chunk
            return b

        def serve(c):
            with c:
                c.settimeout(30)
                try:
                    while not stop.is_set():
                        q = recvn(c, int.from_bytes(recvn(c, 2), "big"))
                        i = 12
                        while q[i]:
                            i += 1 + q[i]
                        qtype = int.from_bytes(q[i + 1:i + 3], "big")
                        question = q[12:i + 5]
                        seen.append(qtype)
                        time.sleep(delay)
                        an = (b"\xc0\x0c" + (1).to_bytes(2, "big") + (1).to_bytes(2, "big") + (60).to_bytes(4, "big") +
                              (4).to_bytes(2, "big") + socket.inet_aton(UnboundLive.SLOW_ADDR)) if qtype == 1 else b""
                        flags = 0x8400 | (int.from_bytes(q[2:4], "big") & 0x0100)  # QR AA, RD copied, NOERROR
                        r = (q[:2] + flags.to_bytes(2, "big") + (1).to_bytes(2, "big") + (1 if an else 0).to_bytes(2, "big") +
                             bytes(4) + question + an)
                        c.sendall(len(r).to_bytes(2, "big") + r)
                except (ConnectionError, OSError, IndexError):
                    pass

        def accept():
            while not stop.is_set():
                try:
                    c, _ = ls.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(target=serve, args=(c,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        return ls, ls.getsockname()[1]

    def _slow_query(self, conf_edit=lambda c: c):
        """The rendered config under a throwaway iterator-only unbound whose only upstream is the slow stub (stub-zone
        SLOW_ZONE): returns (rcode, A records, unbound's log, stub's query types). Offline: nothing leaves loopback."""
        stop, seen = threading.Event(), []
        ls, sport = self._slow_auth(stop, self.SLOW_DELAY, seen)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        conf = R.unbound_conf(cfg())
        for a, b in (("interface: 10.201.0.2@5353", f"interface: 127.0.0.1@{port}"), ("port: 5353", f"port: {port}"),
                     ("access-control: 10.200.0.0/16 allow", "access-control: 127.0.0.0/8 allow"),
                     ("do-not-query-localhost: yes", "do-not-query-localhost: no"),
                     ("    do-not-query-address: 127.0.0.0/8\n", ""),
                     ('    module-config: "validator iterator"\n', '    module-config: "iterator"\n'),
                     (f'    auto-trust-anchor-file: "{R.ROOT_ANCHOR}"\n', "")):
            self.assertIn(a, conf)
            conf = conf.replace(a, b)
        self.assertNotIn("tcp-reuse-timeout:", conf)
        conf = conf_edit(conf) + f'\nstub-zone:\n    name: "{self.SLOW_ZONE}"\n    stub-addr: 127.0.0.1@{sport}\n'
        path = f"/etc/unbound/home-sandbox-dns-slow-test-{os.getpid()}.conf"  # AppArmor: config only under /etc/unbound
        log = open(os.path.join(self.d, "slow.log"), "w+")
        p = None
        try:
            with open(path, "w") as f:
                f.write(conf)
            os.chmod(path, 0o644)
            if shutil.which("unbound-checkconf"):
                c = subprocess.run(["unbound-checkconf", path], capture_output=True, text=True)
                self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
            p = subprocess.Popen(["unbound", "-d", "-p", "-c", path], stdout=log, stderr=subprocess.STDOUT)
            for _ in range(100):
                r = subprocess.run(["dig", "+short", "+time=1", "+tries=1", "-p", str(port), "@127.0.0.1", "localhost", "A"],
                                   capture_output=True, text=True)
                if "127.0.0.1" in r.stdout.split():
                    break
                time.sleep(0.1)
            r = subprocess.run(["dig", "+time=8", "+tries=1", "-p", str(port), "@127.0.0.1", self.SLOW_ZONE, "A"],
                               capture_output=True, text=True).stdout
            rc = re.search(r"status: ([A-Z]+)", r)
            ans = re.findall(r"^\S+\s+\d+\s+IN\s+A\s+(\S+)$", r, re.M)
            return (rc.group(1) if rc else None), ans, r + open(log.name).read(), seen
        finally:
            if p:
                p.terminate()
                p.wait(10)
            log.close()
            stop.set()
            ls.close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)

    def test_slow_upstream_tcp_not_dropped_or_timed_out(self):  # #616 / #628 P1-1, offline
        # An authoritative server that takes 2.1 s over TCP: past the backported discard-timeout default (1.9 s) and
        # past the read deadline a lowered tcp-reuse-timeout would put on the in-flight upstream TCP query.
        rc, ans, log, seen = self._slow_query()
        self.assertTrue(seen, "the stub was never asked (unbound did not reach it over TCP)\n" + log)
        self.assertEqual((rc, ans), ("NOERROR", [self.SLOW_ADDR]), log)

    def test_serves_on_the_rendered_config(self):
        self.assertEqual(self.p.poll(), None, open(self.log.name).read())
        self.assertEqual(self._dig("localhost", timeout=2), ["127.0.0.1"], open(self.log.name).read())

    @unittest.skipUnless(os.environ.get("HS_NET_TESTS") == "1", "HS_NET_TESTS=1 (internet) not set")
    def test_resolves_the_failing_names_by_tcp_recursion(self):
        self._warm()
        for name in self.NAMES:
            self.assertTrue(self._dig(name), f"{name}: no IPv4 address\n{open(self.log.name).read()}")
        self.assertTrue(self._dig("index.crates.io", tcp=True), "TCP client query")

    @unittest.skipUnless(os.environ.get("HS_NET_TESTS") == "1" and os.path.exists("/usr/share/dns/root.key"),
                         "HS_NET_TESTS=1 (internet) and dns-root-data needed")
    def test_dnssec_validates(self):  # #149 m1
        log = lambda: open(self.log.name).read()
        self._warm()
        rc, flags = self._status("cloudflare.com")
        self.assertEqual((rc, "ad" in flags), ("NOERROR", True), f"signed zone: {rc} {flags}\n{log()}")
        rc, _ = self._status("dnssec-failed.org")
        self.assertEqual(rc, "SERVFAIL", f"broken signatures must not validate\n{log()}")
        rc, flags = self._status("dnssec-failed.org", "+cd")
        self.assertEqual((rc, "ad" in flags), ("NOERROR", False), "checking disabled: the data, without AD")
        # unbound rewrote the seed as its RFC 5011 state file (it can write there).
        for _ in range(50):
            if ";;state=" in open(os.path.join(self.anchor_dir, "root.key")).read():
                break
            time.sleep(0.2)
        self.assertIn(";;state=", open(os.path.join(self.anchor_dir, "root.key")).read(), log())


class WireGuard(unittest.TestCase):
    def test_parse(self):
        c = R.parse_wg_quick(WG)
        self.assertEqual(c["addresses4"], ["10.66.77.88/32"])
        text = R.wg_setconf_text(c)
        self.assertNotIn("Address", text)
        self.assertNotIn("DNS", text)
        self.assertIn("PersistentKeepalive = 25", text)

    def test_bad_configs(self):
        cases = [
            WG.replace(K1, "short"),
            WG.replace(K2, "nope"),
            WG.replace("0.0.0.0/0,", "10.0.0.0/8,"),
            WG.replace("Endpoint = 185.213.154.68:51820", ""),
            WG.replace("Address = 10.66.77.88/32,", "Address = "),
            WG + "\n[Peer]\nPublicKey = " + K2 + "\nEndpoint = 1.2.3.4:1\nAllowedIPs = 0.0.0.0/0\n",
            "garbage",
        ]
        for w in cases:
            with self.subTest(w=w[:30]), self.assertRaises((R.Bad, ValueError)):
                R.parse_wg_quick(w)

    def test_cli_writes_0600_and_prints_no_key(self):
        d = tempfile.mkdtemp()
        try:
            conf, out = os.path.join(d, "wg.conf"), os.path.join(d, "setconf")
            with open(conf, "w") as f:
                f.write(WG)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = R.main(["wg-setconf", "--conf", conf, "--out", out, "--env", "/nonexistent"])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            self.assertNotIn(K1, buf.getvalue())
            self.assertEqual(buf.getvalue().strip(), "10.66.77.88/32")
        finally:
            shutil.rmtree(d)


@unittest.skipUnless(shutil.which("nft") and subprocess.run(["sudo", "-n", "nft", "list", "tables"], capture_output=True).returncode == 0
                     if shutil.which("sudo") else False, "nft with privileges not available")
class NftSyntax(unittest.TestCase):
    # Expressions a small guest kernel may be built without, each with a minimal chain that needs it.
    OPTIONAL = {
        "redirect": "type nat hook prerouting priority dstnat; tcp dport 1 redirect to :1",
        "reject": "type filter hook input priority 0; tcp dport 1 reject with tcp reset",
        "ct count": "type filter hook input priority 0; ct count over 1 drop",
    }
    # What nft prints when the kernel does not have an expression (also for a missing chain: hence the probe). With
    # other tables loaded (Docker's), it may guess at a misspelt name instead.
    ENOENT = re.compile(r"\S+?:(\d+):(\d+)-(\d+): Error: "
                        r"(?:Could not process rule: No such file or directory|No such file or directory; did you mean .*)")

    def nft(self, text):
        return subprocess.run(["sudo", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)

    def lacks(self, expr):
        p = self.nft(f"table inet probe {{\n chain c {{\n {self.OPTIONAL[expr]}\n }}\n}}\n")
        return p.returncode != 0 and any(self.ENOENT.match(ln) for ln in p.stderr.splitlines())  # sudo may warn first

    def check(self, text):
        """Passes, or skips if all that nft refuses is expressions this kernel lacks; any other error fails."""
        p = self.nft(text)
        if p.returncode == 0:
            return
        missing = set()
        for line in (ln for ln in p.stderr.splitlines() if "Error:" in ln):
            m = self.ENOENT.fullmatch(line)
            self.assertTrue(m, p.stderr)
            row, start, end = map(int, m.groups())
            at = text.splitlines()[row - 1][start - 1:end]
            # nft marks a refused reject or redirect by that word alone (a name may contain it), ct count by its statement.
            here = {e for e in self.OPTIONAL if (e in at if e == "ct count" else e == at) and self.lacks(e)}
            self.assertTrue(here, p.stderr)
            missing |= here
        self.assertTrue(missing, p.stderr)
        self.skipTest(f"kernel {os.uname().release} lacks nft {', '.join(sorted(missing))}; nft reports no other error")

    def outcome(self, text):
        try:
            self.check(text)
        except unittest.SkipTest:  # would pass through assertRaises and skip the calling test
            return "skip"
        except self.failureException:
            return "fail"
        return "pass"

    def test_host(self):
        self.check(R.nft_host(cfg()))

    def test_ns(self):
        self.check(R.nft_ns(cfg()))

    def test_exit(self):
        self.check(R.nft_exit(cfg()))

    def test_dns(self):
        self.check(R.nft_dns(cfg()))

    def test_real_defects_fail(self):
        host, rule = R.nft_host(cfg()), 'iifname "veth-sbx-host" '
        self.assertIn(rule + "drop", host)
        for bad in ("jump nochain", "jump reject_log", "jump redirect_x", "ip saddr @reject_src drop", "dorp"):
            with self.subTest(bad=bad):
                self.assertEqual(self.outcome(host.replace(rule + "drop", rule + bad, 1)), "fail")


class NftSkipRule(unittest.TestCase):
    """What NftSyntax.check skips and fails, on canned nft output: the same on every kernel, and without nft."""
    PLAIN = "Could not process rule: No such file or directory"
    GUESS = "No such file or directory; did you mean {} in table ip \u2018other\u2019?"

    def outcome(self, rule, *refused, lacks=tuple(NftSyntax.OPTIONAL), msg=PLAIN, first=""):
        """check()'s outcome when nft refuses these parts of `rule`, on a kernel without the `lacks` expressions."""
        def nft(text):
            parts = refused if text == rule else [e for e in lacks if NftSyntax.OPTIONAL[e] in text]
            err = first
            for part in parts:
                row, line = next((n, ln) for n, ln in enumerate(text.splitlines(), 1) if part in ln)
                at = line.index(part) + 1
                err += f"/dev/stdin:{row}:{at}-{at + len(part) - 1}: Error: {msg}\n{line}\n"
            return subprocess.CompletedProcess([], 1 if parts else 0, "", err)
        case = NftSyntax()
        case.nft = nft
        return case.outcome(rule)

    def test_missing_expressions_skip(self):
        count = "add @s { ip saddr ct count over 64 }"
        for rule, part in (("tcp dport 1 reject with tcp reset", "reject"), ("tcp dport 1 redirect to :1", "redirect"),
                           (count + " drop", count)):
            for msg in (self.PLAIN, self.GUESS.format("chain \u2018DOCKER\u2019")):
                with self.subTest(part=part, msg=msg):
                    self.assertEqual(self.outcome(rule, part, msg=msg), "skip")
                    self.assertEqual(self.outcome(rule, part, msg=msg, lacks=()), "fail")
        self.assertEqual(self.outcome(rule), "pass")

    def test_names_containing_an_expression_fail(self):
        for rule, part, guess in (("jump reject_log", "reject_log", "chain \u2018reject_log\u2019"),
                                  ("jump redirect_x", "redirect_x", "chain \u2018redirect_x\u2019"),
                                  ("ip saddr @reject_src drop", "@reject_src", "set \u2018reject_src\u2019")):
            for msg in (self.PLAIN, self.GUESS.format(guess)):
                with self.subTest(rule=rule, msg=msg):
                    self.assertEqual(self.outcome(rule, part, msg=msg), "fail")
                    self.assertEqual(self.outcome("reject\n" + rule, "reject", part, msg=msg), "fail")

    def test_sudo_warning_before_the_errors(self):
        warn = "sudo: unable to resolve host guest: Name or service not known\n"
        self.assertEqual(self.outcome("tcp dport 1 reject", "reject", first=warn), "skip")
        self.assertEqual(self.outcome("jump reject_log", "reject_log", first=warn), "fail")


if __name__ == "__main__":
    unittest.main()
