"""installer/baremetal/lib/config_parse.py: host.yaml subset, companion files, modes, refusals."""
import base64
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from helpers import REPO, load

C = load("installer/baremetal/lib/config_parse.py", "config_parse")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake op@example.com"
K1 = base64.b64encode(b"\x01" * 32).decode()
K2 = base64.b64encode(b"\x02" * 32).decode()
WG = "\n".join(["[Interface]", "PrivateKey = " + K1, "Address = 10.66.77.88/32", "", "[Peer]",
                "PublicKey = " + K2, "AllowedIPs = 0.0.0.0/0", "Endpoint = 192.0.2.10:51820", ""])
HOST = """# a two-disk host
hostname: hs-test
disks: [/dev/nvme0n1, /dev/nvme1n1]
confirm_serials:
  - SER0
  - "SER1"
profile: thread-tier
egress_profile: direct-nat   # default anyway
bases: [base, dev, docker]
oci_cache: no
dnssec: false
subnet: 10.210.0.0/16
admin_cidr: 192.0.2.0/24
release_tag: v0.1.0
"""


class ConfigDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.chmod(self.d, 0o700)
        self.write("host.yaml", HOST)
        self.write("authorized_keys", "# root\n" + KEY + "\n")
        os.environ["HS_SBX_RENDER"] = os.path.join(REPO, "host/netns/sbx_render.py")

    def tearDown(self):
        shutil.rmtree(self.d)

    def write(self, name, body, mode=0o644):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, mode)
        return p

    def bad(self, msg):
        with self.assertRaises(C.Bad) as cm:
            C.load(self.d)
        self.assertIn(msg, str(cm.exception))

    def test_refused_before_any_wipe(self):
        # What the first boot's install.sh would refuse is refused here, before a disk is touched.
        for old, new, msg in (("oci_cache: no", "oci_cache: yes", "oci_cache: not available"),
                              ("dnssec: false", "dnssec: true", "dnssec: only with egress_profile wireguard-killswitch")):
            with self.subTest(new=new):
                self.write("host.yaml", HOST.replace(old, new))
                with self.assertRaises(C.Bad) as cm:
                    C.load(self.d)
                self.assertIn(msg, str(cm.exception))

    def test_valid_two_disks(self):
        c = C.load(self.d)
        self.assertEqual(c["disks"], ["/dev/nvme0n1", "/dev/nvme1n1"])
        self.assertEqual(c["confirm_serials"], ["SER0", "SER1"])
        self.assertEqual(c["bases"], ["base", "dev", "docker"])
        self.assertFalse(c["oci_cache"])
        self.assertFalse(c["dnssec"])
        self.assertFalse(c["tailscale_bind"])
        self.assertEqual(c["subnet"], "10.210.0.0/16")
        env = C.emit_env(c)
        self.assertIn("HS_CFG_DISKS=/dev/nvme0n1,/dev/nvme1n1\n", env)
        self.assertIn("HS_CFG_OCI_CACHE=0\n", env)
        self.assertIn("HS_CFG_HAS_WG_CONF=0\n", env)
        self.assertIn("HS_CFG_HAS_AUTHORIZED_KEYS=1\n", env)

    def test_defaults_and_single_disk(self):
        self.write("host.yaml", "disks: [/dev/vda]\nconfirm_serials: [VSER]\n")
        c = C.load(self.d)
        self.assertEqual((c["hostname"], c["profile"], c["egress_profile"]), ("home-sandbox", "balanced", "direct-nat"))
        self.assertEqual(c["bases"], ["base", "dev"])
        self.assertEqual(c["subnet"], "10.200.0.0/16")

    def test_no_disks_is_valid_but_empty(self):
        self.write("host.yaml", "hostname: lab\n")
        c = C.load(self.d)
        self.assertEqual(c["disks"], [])
        self.assertIn("HS_CFG_DISKS=''\n", C.emit_env(c))

    def test_json_host_yaml(self):
        self.write("host.yaml", json.dumps({"disks": ["/dev/sda"], "confirm_serials": ["S"], "dnssec": False,
                                            "egress_profile": "none"}))
        c = C.load(self.d)
        self.assertIs(c["dnssec"], False)
        self.assertEqual(c["egress_profile"], "none")

    def test_alias_wireguard_vpn(self):
        self.write("host.yaml", "egress_profile: wireguard-vpn\n")
        self.write("wg.conf", WG, 0o600)  # secret-scan: allow (fake key built at runtime)
        self.assertEqual(C.load(self.d)["egress_profile"], "wireguard-killswitch")

    def test_refusals(self):
        cases = [
            ("unknown: 1\n", "unknown key"),
            ("hostname: Bad_Name\n", "hostname"),
            ("hostname: a;reboot\n", "metacharacter"),
            ("hostname: $(id)\n", "metacharacter"),
            ("hostname: 'a b'\n", "metacharacter"),
            ("disks: [/dev/sda, /dev/sdb, /dev/sdc]\nconfirm_serials: [a, b, c]\n", "1 or 2"),
            ("disks: [/dev/sda1x/../x]\nconfirm_serials: [a]\n", "whole-disk"),
            ("disks: [/dev/sda, /dev/sdb]\nconfirm_serials: [a]\n", "one serial per disk"),
            ("disks: [/dev/sda]\n", "one serial per disk"),
            ("disks: [/dev/sda, /dev/sda]\nconfirm_serials: [a, b]\n", "named twice"),
            ("disks: [/dev/sda, /dev/sdb]\nconfirm_serials: [a, a]\n", "given twice"),
            ("profile: huge\n", "profile"),
            ("egress_profile: open\n", "egress_profile"),
            ("bases: []\n", "bases"),
            ("bases: [base, custom]\n", "bases"),
            ("subnet: 192.168.0.0/16\n", "overlaps"),
            ("subnet: 10.200.0.1/16\n", "CIDR"),
            ("admin_cidr: fd00::/8\n", "IPv4"),
            ("oci_cache: maybe\n", "true or false"),
            ("release_base_url: ftp://x\n", "http"),
            ("release_base_url: http://mirror.example/r\n", "https://"),
            ("release_tag: 0.1.0\n", "latest or vX.Y.Z"),
            ("release_tag: stable\n", "latest or vX.Y.Z"),
            ("subnet: 10.192.0.0/12\n", "/16 to /24"),
            ("subnet: 10.200.0.0/25\n", "/16 to /24"),
            ("subnet: 169.254.0.0/16\n", "overlaps 169.254.0.0/16"),
            ("subnet: 10.201.0.0/24\n", "overlaps 10.201.0.0/30"),
            ("subnet: 0.0.0.0/16\n", "overlaps 0.0.0.0/8"),
            ("subnet: 224.0.0.0/16\n", "overlaps 224.0.0.0/3"),
            ("subnet: 100.64.0.0/16\n", "overlaps 100.64.0.0/10"),
            ("reinstall: maybe\n", "true or false"),
            ("offline_dir: relative/x\n", "absolute"),
            ("hostname: a\nhostname: b\n", "twice"),
            ("hostname: &anchor x\n", "unsupported"),
            ("hostname: |\n", "unsupported"),
            ("\thostname: x\n", "tab"),
            ("  - orphan\n", "outside a list"),
            ("hostname: 'unterminated\n", "quote"),
        ]
        for body, msg in cases:
            with self.subTest(body=body):
                self.write("host.yaml", body)
                self.bad(msg)

    def test_authorized_keys(self):
        os.remove(os.path.join(self.d, "authorized_keys"))
        self.bad("authorized_keys: required")
        self.write("authorized_keys", "# only a comment\n")
        self.bad("no key")
        self.write("authorized_keys", KEY + "\nnot-a-key AAAA x\n")
        self.bad("authorized_keys:2")
        self.write("authorized_keys", "ecdsa-sha2-nistp256 AAAAE2VjZHNh x\nsk-ssh-ed25519@openssh.com AAAAGnNr y\n")
        C.load(self.d)

    def test_secret_modes(self):
        self.write("host.yaml", "egress_profile: wireguard-killswitch\n")
        self.write("wg.conf", WG, 0o644)
        self.bad("0600 or 0400")
        os.chmod(os.path.join(self.d, "wg.conf"), 0o400)
        C.load(self.d)
        os.chmod(self.d, 0o755)
        self.bad("must be 0700")

    def test_secret_contents(self):
        self.write("root-password.hash", "plaintext\n", 0o600)
        self.bad("crypt")
        self.write("root-password.hash", "$6$saltsalt$" + "x" * 20 + "\n", 0o600)  # secret-scan: allow
        C.load(self.d)
        self.write("tailscale-authkey", "nope\n", 0o600)
        self.bad("Tailscale auth key")
        self.write("tailscale-authkey", "tskey-" + "auth-" + "k" * 12 + "\n", 0o600)
        C.load(self.d)
        self.write("netplan.yaml", "", 0o600)
        self.bad("empty")

    def test_wireguard(self):
        self.write("host.yaml", "egress_profile: wireguard-killswitch\n")
        self.bad("needs wg.conf")
        self.write("wg.conf", "[Interface]\nPrivateKey = x\n", 0o600)
        self.bad("wg.conf:")
        self.write("wg.conf", WG, 0o600)
        C.load(self.d)
        self.write("host.yaml", "egress_profile: direct-nat\n")
        self.bad("not wireguard-killswitch")

    def test_subnet_and_release_values_match_the_host_installer(self):
        # P2-4: first boot's install.sh must never refuse what passed here (the disks are wiped by then).
        import re
        with open(os.path.join(REPO, "installer/host/install.sh")) as f:
            sh = f.read()
        m = re.search(r'for b in \(((?:"[0-9./]+",?\s*)+)\):', sh)
        self.assertIsNotNone(m, "install.sh's blocked-subnet list moved")
        self.assertEqual(tuple(re.findall(r'"([0-9./]+)"', m.group(1))), C.SUBNET_BLOCKED)
        self.assertIn("not 16 <= n.prefixlen <= 24", sh)
        for ok in ("10.200.0.0/16", "10.210.0.0/24", "172.16.0.0/16"):
            with self.subTest(subnet=ok):
                self.write("host.yaml", f"subnet: {ok}\n")
                C.load(self.d)
        for ok in ("latest", "v0.1.0", "v1.2.3-rc1", "v1.2.3+build.5"):
            with self.subTest(tag=ok):
                self.write("host.yaml", f"release_tag: {ok}\n")
                self.assertEqual(C.load(self.d)["release_tag"], ok)
        self.write("host.yaml", "release_base_url: https://releases.example/home-sandbox/v0.1.0\n")
        C.load(self.d)

    def test_reinstall(self):
        self.assertIn("HS_CFG_REINSTALL=0\n", C.emit_env(C.load(self.d)))
        self.write("host.yaml", HOST + "reinstall: true\n")
        c = C.load(self.d)
        self.assertIs(c["reinstall"], True)
        self.assertIn("HS_CFG_REINSTALL=1\n", C.emit_env(c))

    def test_tailscale_bind_admin_cidr_must_reach_the_tailnet(self):
        # M10: the API listens on the Tailscale address; an admin_cidr outside 100.64.0.0/10 locks it out.
        self.write("tailscale-authkey", "tskey-" + "auth-" + "k" * 12 + "\n", 0o600)
        self.write("host.yaml", "tailscale_bind: true\nadmin_cidr: 192.0.2.0/24\n")
        self.bad("does not overlap the tailnet")
        for ok in ("100.64.0.0/10", "100.64.1.0/24", "0.0.0.0/0"):
            with self.subTest(admin_cidr=ok):
                self.write("host.yaml", f"tailscale_bind: true\nadmin_cidr: {ok}\n")
                C.load(self.d)
        self.write("host.yaml", "admin_cidr: 192.0.2.0/24\n")
        C.load(self.d)

    def test_tailscale_bind_needs_key(self):
        self.write("host.yaml", "tailscale_bind: true\n")
        self.bad("needs tailscale-authkey")

    def test_symlinked_secret_refused(self):
        target = self.write("elsewhere", "$6$saltsalt$" + "y" * 20 + "\n", 0o600)  # secret-scan: allow
        os.symlink(target, os.path.join(self.d, "root-password.hash"))
        self.bad("not a regular file")

    def test_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(C.main(["--config-dir", self.d, "--json"]), 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["files"], ["authorized_keys"])
        self.assertEqual(doc["hostname"], "hs-test")
        err = io.StringIO()
        self.write("host.yaml", "bogus: 1\n")
        with contextlib.redirect_stderr(err):
            self.assertEqual(C.main(["--config-dir", self.d, "--emit-env"]), 2)
        self.assertIn("unknown key", err.getvalue())

    def test_emit_env_is_shell_safe(self):
        env = C.emit_env(C.load(self.d))
        for line in env.splitlines():
            k, _, v = line.partition("=")
            self.assertRegex(k, r"^HS_CFG_[A-Z_]+$")
            self.assertNotRegex(v, r"[;&|`$<>(){}\s]")


if __name__ == "__main__":
    unittest.main()
