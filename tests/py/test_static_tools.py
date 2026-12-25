import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest import mock

from helpers import REPO, load

SS = load("scripts/lib/secret_scan.py", "secret_scan")
UL = load("scripts/lib/unit_lint.py", "unit_lint")


class SecretScan(unittest.TestCase):
    def scan_text(self, text, name="x.txt"):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write(text)
            return SS.scan(p)
        finally:
            shutil.rmtree(d)

    def test_hits(self):
        samples = [
            "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
            "key: tskey-auth-" + "kAbCdEfGh1CNTRL-xyz",
            "PrivateKey = " + "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "root:$6$" + "saltsalt$abcdefghijklmnopqrstuvwxyz0123456789",
            "account 1234" + "567812345678",
            "      password" + ": hunter2hunter2",
        ]
        for s in samples:
            with self.subTest(s=s[:20]):
                self.assertTrue(self.scan_text(s + "\n"))

    def test_allow_marker_and_clean(self):
        self.assertEqual(self.scan_text("PrivateKey = " + "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= # secret-scan" + ": allow\n"), [])
        self.assertEqual(self.scan_text("serial 0011AABB2233CCDD, sha 56c0b8779c22e3d2fefa7c8ed7ececb28381eb906a7a5fd28de9c38e3847980c\n"), [])

    def test_sandbox_id_is_not_an_account_number(self):
        digits = "1234" + "5678" + "1234" + "5678"   # fake; split so the scan of this file never sees 16 in a row
        for clean in ("sbx_" + digits, 'post_signal(&e, "sbx_' + "0" * 16 + '", &ex)', "sbx_" + "0123456789abcdef"):
            with self.subTest(s=clean[:24]):
                self.assertEqual(self.scan_text(clean + "\n"), [])
        # "pan_" (any 3-letter prefix) must still hit, so a widened lookbehind like (?<!\b[a-z]{3}_) cannot pass (#164 m1).
        for hit in (digits, "account " + digits, "acct_" + digits, "card_" + digits, "pan_" + digits, "sbx-" + digits,
                    "xsbx_" + digits, "_sbx_" + digits, "SBX_" + digits, "sbx_" + "0" * 16 + " pan " + digits):
            with self.subTest(s=hit[:24]):
                self.assertEqual(self.scan_text(hit + "\n"), [(1, "16-digit account number")])

    def test_antigravity_cli_build_id_is_not_an_account_number(self):
        digits = "4542" + "2276" + "9592" + "7296"   # split so the scan of this file never sees 16 in a row
        url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.25-" + digits + "/linux-x64/cli_linux_x64.tar.gz"
        self.assertEqual(self.scan_text("ANTIGRAVITY_CLI_URL=" + url + "\n"), [])
        self.assertEqual(self.scan_text("url: `" + url + "`, again " + url + "\n"), [])
        # .27: host/pill-harness-pins.json (verbatim, no opt-out marker possible) pins the CLI for every platform.
        for plat in ("linux-arm/cli_linux_arm64", "darwin-arm/cli_mac_arm64", "darwin-x64/cli_mac_x64"):
            with self.subTest(plat=plat):
                self.assertEqual(self.scan_text('"url": "' + url.replace("linux-x64/cli_linux_x64", plat) + '"\n'), [])
        # Only that whole URL is set aside (Minor 2: anchored to its host): the same path on another host, a bare path
        # segment, a longer path, or another number on the line still hits.
        seg = "/antigravity-cli/1.5.25-" + digits + "/"
        for hit in ("/antigravity-cli/" + digits + "/", "/antigravity-cli/1.5-" + digits + "/", "/other-cli/1.5.25-" + digits + "/",
                    "/antigravity-cli/1.5.25-" + digits, seg, "https://evil.example" + seg + "linux-x64/cli_linux_x64.tar.gz",
                    url.replace("storage.googleapis.com", "storage.googleapis.com.evil.example"),
                    url.replace("https://", "http://"), url.replace("linux-x64/", "darwin-arm/"), url + "/x",
                    url.replace("cli_linux_x64", "cli_mac_arm64"), url.replace("linux-x64/cli_linux_x64", "windows-x64/cli_win_x64"),
                    url + " card " + digits):
            with self.subTest(s=hit[:40]):
                self.assertEqual(self.scan_text(hit + "\n"), [(1, "16-digit account number")])

    def test_state_files_refused(self):
        self.assertTrue(self.scan_text("{}", name="tailscaled.state"))
        self.assertTrue(self.scan_text("x", name="60-wifi.yaml"))

    def run_main(self, files):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = SS.main(files)
        return rc, out.getvalue(), err.getvalue()

    def test_no_files_fails_closed(self):
        rc, out, err = self.run_main([])
        self.assertEqual(rc, 2)
        self.assertIn("no files given", err)
        self.assertNotIn("0 hit(s)", out)

    def test_nothing_scanned_fails_closed(self):
        d = tempfile.mkdtemp()
        try:
            rc, out, err = self.run_main([os.path.join(d, "gone.txt"), d])   # missing file + a directory
            self.assertEqual(rc, 2)
            self.assertIn("secret-scan: 2 file(s): 0 scanned, 0 hit(s), 2 missing/dir skipped", out)
            self.assertIn("none of the given files could be scanned", err)
            rc, _, _ = self.run_main([SS.__file__])   # only the scanner itself, which is always skipped
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(d)

    def test_missing_file_beside_clean_file_still_passes(self):
        d = tempfile.mkdtemp()
        try:
            clean = os.path.join(d, "ok.txt")
            with open(clean, "w") as f:
                f.write("nothing to see\n")
            rc, out, _ = self.run_main([clean, os.path.join(d, "deleted-in-worktree.txt")])
            self.assertEqual(rc, 0)
            self.assertIn("secret-scan: 2 file(s): 1 scanned, 0 hit(s), 1 missing/dir skipped", out)
        finally:
            shutil.rmtree(d)

    def test_unreadable_file_fails_closed(self):
        # Only the "locked" path raises; every other open is the real one (root in a sandbox reads a chmod 000 file).
        digits = "1234" + "5678" + "1234" + "5678"
        d = tempfile.mkdtemp()
        try:
            paths = {}
            for name, body in (("clean.txt", "nothing to see\n"), ("hit.txt", "account " + digits + "\n"),
                               ("locked.txt", "account " + digits + "\n")):
                paths[name] = os.path.join(d, name)
                with open(paths[name], "w") as f:
                    f.write(body)
            clean, hit, locked = paths["clean.txt"], paths["hit.txt"], paths["locked.txt"]
            real_open = open

            def selective_open(path, *a, **kw):
                if path == locked:
                    raise PermissionError(13, "Permission denied", path)
                return real_open(path, *a, **kw)

            with mock.patch.object(SS, "open", side_effect=selective_open, create=True):
                cases = {"clean+locked": self.run_main([clean, locked]), "hit": self.run_main([hit]),
                         "hit+locked": self.run_main([hit, locked])}
            cant = f"secret-scan: {locked}: cannot read (PermissionError); not scanned\n"
            hit_line = f"secret-scan: {hit}:1: 16-digit account number (value not shown)\n"
            # [clean, locked]: one file scanned, so only the unreadable rule (not "nothing scanned") can return 2.
            self.assertEqual(cases["clean+locked"], (2, "secret-scan: 2 file(s): 1 scanned, 0 hit(s), 1 unreadable\n",
                                                     cant + "secret-scan: 1 file(s) could not be read; refusing to pass\n"))
            self.assertEqual(cases["hit"], (1, hit_line + "secret-scan: 1 file(s): 1 scanned, 1 hit(s)\n", ""))
            # A hit (1) wins over an unreadable file (2); the unreadable file is still reported.
            self.assertEqual(cases["hit+locked"],
                             (1, hit_line + "secret-scan: 2 file(s): 1 scanned, 1 hit(s), 1 unreadable\n", cant))
            for rc, out, err in cases.values():
                self.assertNotIn(digits, out + err)   # values are masked, never printed
        finally:
            shutil.rmtree(d)


class StaticCheckEmptyFiles(unittest.TestCase):
    def run_static_check(self, env):
        r = subprocess.run(["bash", os.path.join(REPO, "scripts/static-check.sh"), "--no-cargo"], env=env,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL  no files from git ls-files", r.stdout)
        self.assertIn("static-check: FAIL", r.stdout)
        self.assertNotIn("ok    ", r.stdout)   # it stopped before any check could report a pass

    def test_empty_file_list_fails_closed(self):
        # A git that lists nothing: mapfile runs and leaves FILES an empty array.
        d = tempfile.mkdtemp()
        try:
            git = os.path.join(d, "git")
            with open(git, "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(git, 0o755)
            self.run_static_check(dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", "")))
        finally:
            shutil.rmtree(d)

    def test_mapfile_never_runs_fails_closed(self):
        # No /dev/fd: the `< <(...)` redirection fails, mapfile never runs and FILES is never assigned; under set -u
        # the guard's ${#FILES[@]} then errored and bash skipped the guard (seen on Home Sandbox). A mapfile function
        # that assigns nothing (BASH_ENV, sourced before the script) reproduces that on any OS.
        d = tempfile.mkdtemp()
        try:
            env_file = os.path.join(d, "env.sh")
            with open(env_file, "w") as f:
                f.write("mapfile() { return 1; }\n")
            self.run_static_check(dict(os.environ, BASH_ENV=env_file))
        finally:
            shutil.rmtree(d)


class StaticCheckQuotedPaths(unittest.TestCase):
    def test_non_ascii_and_quoted_names_are_scanned(self):
        # Without -z, git ls-files C-quotes such names under core.quotePath (default true): "na\303\257ve-notes.md",
        # "quote\"d.txt". [ -f ] and open() then miss them and the secret scan skipped them as missing (#202 P2-1).
        if not os.path.exists("/dev/fd"):
            self.skipTest("/dev/fd missing; process substitution unavailable")
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        digits = "1234" + "5678" + "1234" + "5678"
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "scripts/lib"))
            for rel in ("scripts/static-check.sh", "scripts/lib/secret_scan.py", "scripts/lib/unit_lint.py"):
                shutil.copy2(os.path.join(REPO, rel), os.path.join(d, rel))
            names = ["na\u00efve-notes.md", 'quote"d.txt']
            for n in names:
                with open(os.path.join(d, n), "w") as f:
                    f.write("account " + digits + "\n")
            with open(os.path.join(d, "clean.txt"), "w") as f:
                f.write("nothing to see\n")
            git = ["git", "-C", d, "-c", "user.email=t@t", "-c", "user.name=t"]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["config", "core.quotePath", "true"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            quoted = subprocess.run(git + ["ls-files"], capture_output=True, text=True, check=True).stdout
            self.assertIn('"na\\303\\257ve-notes.md"', quoted)   # the trap is armed: plain ls-files quotes it
            # The whole copied script runs (most checks FAIL in this bare tree); slow hosts need the headroom.
            r = subprocess.run(["bash", os.path.join(d, "scripts/static-check.sh"), "--no-cargo"], cwd=d,
                               capture_output=True, text=True, timeout=300)
            self.assertNotIn("no files from git ls-files", r.stdout)
            scan = [ln for ln in r.stdout.splitlines() if "secret" in ln]   # the rest fails: this tree is not the repo
            for n in names:
                self.assertIn(f"secret-scan: {n}:1: 16-digit account number (value not shown)", scan)
            self.assertIn("FAIL  secret scan", scan)
            self.assertNotIn("ok    secret scan", scan)
            self.assertNotIn(digits, r.stdout + r.stderr)
            self.assertNotEqual(r.returncode, 0)
        finally:
            shutil.rmtree(d)


class UnitLint(unittest.TestCase):
    """scripts/lib/unit_lint.py over the units the open-source installers ship (the templates as rendered units)."""

    DIRS = ("installer/host/systemd", "installer/baremetal/files")

    def lint(self, unit_dir, repo=REPO):
        out = StringIO()
        with redirect_stdout(out):
            rc = UL.main(unit_dir, repo)
        return rc, out.getvalue()

    def test_installer_units_clean(self):
        for d in self.DIRS:
            with self.subTest(d=d):
                rc, out = self.lint(os.path.join(REPO, d))
                self.assertEqual(rc, 0, out)
                n = int(re.search(r"unit-lint: (\d+) units", out).group(1))
                self.assertEqual(n, len([f for f in os.listdir(os.path.join(REPO, d))
                                         if re.search(r"\.(service|timer|socket)(\.in)?$", f)]), out)

    def copy(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        shutil.copytree(os.path.join(REPO, "installer"), os.path.join(d, "installer"))
        shutil.copytree(os.path.join(REPO, "orchestrator", "crates"), os.path.join(d, "orchestrator", "crates"),
                        ignore=shutil.ignore_patterns("target", "src"))
        return d, os.path.join(d, "installer/host/systemd")

    def test_catches_problems(self):
        d, u = self.copy()
        with open(os.path.join(u, "home-sandbox-broken.service"), "w") as f:
            f.write("[Unit]\nDescription=x\nAfter=home-sandbox-missing.service\n[Service]\nExecStart=relative/cmd\nBogusKey=1\n")
        with open(os.path.join(u, "home-sandbox-orphan.timer"), "w") as f:
            f.write("[Unit]\nDescription=x\n[Timer]\nOnBootSec=1\n")
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 1)
        for want in ("must use an absolute path", "unknown key BogusKey in [Service]",
                     "refers to missing unit home-sandbox-missing.service", "timer unit home-sandbox-orphan.service"):
            self.assertIn(want, out)

    def test_binary_must_come_from_an_installer(self):
        d, u = self.copy()
        with open(os.path.join(u, "home-sandbox-egress.service")) as f:
            body = f.read()
        with open(os.path.join(u, "home-sandbox-egress.service"), "w") as f:
            f.write(body.replace("/usr/local/sbin/home-sandbox-egress up", "/usr/local/sbin/home-sandbox-nowhere up", 1))
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 1)
        self.assertIn("/usr/local/sbin/home-sandbox-nowhere is not installed by provision-host.sh or any installer", out)
        # The release's own binaries (installed from its bin/) count: the bridge proxy is a workspace bin target.
        self.assertIn("/usr/local/bin/home-sandbox-http-bridge-proxy", UL.installed_binaries(REPO))
        self.assertIn("/usr/local/sbin/home-sandbox-egress", UL.installed_binaries(REPO))

    def test_daemon_unit_delegates_its_cgroup(self):
        # The per-VM limits (cgroup.rs) need the unit's subtree; the daemon gets no capability for it.
        d, u = self.copy()
        p = os.path.join(u, "home-sandboxd.service.in")
        with open(p) as f:
            body = f.read()
        self.assertIn("\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER "
                      "CAP_DAC_OVERRIDE CAP_KILL\n", body)
        for new in ("", "Delegate=cpu memory pids\n"):
            with open(p, "w") as f:
                f.write(body.replace("Delegate=cpu memory io pids\n", new))
            rc, out = self.lint(u, d)
            self.assertEqual(rc, 1)
            self.assertIn("home-sandboxd.service.in: must set Delegate=cpu memory io pids", out)

    def test_delegated_cgroups_stay_writable(self):
        d, u = self.copy()
        p = os.path.join(u, "home-sandboxd.service.in")
        with open(p) as f:
            body = f.read()
        self.assertNotIn("ProtectControlGroups", body)
        for v, bad in (("yes", True), ("true", True), ("1", True), ("strict", True), ("no", False), ("false", False)):
            with open(p, "w") as f:
                f.write(body.replace("\nDelegate=", f"\nProtectControlGroups={v}\nDelegate="))
            rc, out = self.lint(u, d)
            self.assertEqual(rc, int(bad), out)
            self.assertEqual(f"ProtectControlGroups={v} makes the delegated cgroups (Delegate=) read-only" in out, bad, out)
        # A unit that delegates nothing may protect them.
        with open(p, "w") as f:
            f.write(body)
        with open(os.path.join(u, "home-sandbox-x.service"), "w") as f:
            f.write("[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\nProtectControlGroups=yes\n")
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 0, out)

    def test_template_placeholders(self):
        # @REQUIRES_MOUNTS@ opens a line of the daemon's template: linted as the line it prefixes (RequiresMountsFor=
        # is then optional for this pool unit); a socket template without a listener is still caught.
        d, u = self.copy()
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 0, out)
        p = os.path.join(u, "home-sandboxd.service.in")
        with open(p) as f:
            body = f.read()
        with open(p, "w") as f:
            f.write(body.replace("@REQUIRES_MOUNTS@", ""))
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 1)
        self.assertIn("home-sandboxd.service.in: must set RequiresMountsFor=/srv/sandbox", out)
        p = os.path.join(u, "home-sandbox-http-bridge.socket.in")
        with open(p) as f:
            body = f.read()
        with open(p, "w") as f:
            f.write(re.sub(r"(?m)^ListenStream=.*\n", "", body))
        rc, out = self.lint(u, d)
        self.assertIn("home-sandbox-http-bridge.socket.in: no Listen*= in [Socket]", out)

    def test_socket_without_service(self):
        d, u = self.copy()
        with open(os.path.join(u, "home-sandbox-orphan.socket"), "w") as f:
            f.write("[Unit]\nDescription=x\n[Socket]\nListenStream=10.200.0.1:9\n")
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 1)
        self.assertIn("socket service home-sandbox-orphan.service does not exist", out)

    def test_socket_with_unknown_listen_key(self):
        d, u = self.copy()
        with open(os.path.join(u, "home-sandbox-x.socket"), "w") as f:
            f.write("[Unit]\nDescription=x\n[Socket]\nBindToDevice=br-sbx\nListenDatagram=10.200.0.1:9\nService=home-sandboxd.service\n")
        rc, out = self.lint(u, d)
        self.assertEqual(rc, 1)
        self.assertIn("unknown key ListenDatagram in [Socket]", out)
        self.assertNotIn("no Listen*= in [Socket]", out)


def make_elf(needed=(), versions=(), machine=62):
    """A minimal 64-bit LE ELF with a PT_DYNAMIC: DT_NEEDED entries and one DT_VERNEED (libc.so.6) listing versions."""
    import struct
    strtab = b"\0"
    offs = {}
    for name in list(needed) + list(versions) + ["libc.so.6"]:
        if name not in offs:
            offs[name] = len(strtab)
            strtab += name.encode() + b"\0"
    str_at = 64 + 2 * 56
    vn_at = (str_at + len(strtab) + 7) & ~7
    vn = b""
    if versions:
        vn = struct.pack("<HHIII", 1, len(versions), offs["libc.so.6"], 16, 0)
        for i, v in enumerate(versions):
            vn += struct.pack("<IHHII", 0, 0, i + 2, offs[v], 16 if i < len(versions) - 1 else 0)
    dyn_at = (vn_at + len(vn) + 7) & ~7
    dyn = b"".join(struct.pack("<qQ", 1, offs[n]) for n in needed) + struct.pack("<qQ", 5, str_at)
    if versions:
        dyn += struct.pack("<qQ", 0x6FFFFFFE, vn_at) + struct.pack("<qQ", 0x6FFFFFFF, 1)
    dyn += struct.pack("<qQ", 0, 0)
    total = dyn_at + len(dyn)
    head = struct.pack("<4sBBBB8xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 3, machine, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    ph += struct.pack("<IIQQQQQQ", 2, 6, dyn_at, dyn_at, dyn_at, len(dyn), len(dyn), 8)
    out = bytearray(total)
    out[0:64] = head
    out[64:64 + 112] = ph
    out[str_at:str_at + len(strtab)] = strtab
    out[vn_at:vn_at + len(vn)] = vn
    out[dyn_at:dyn_at + len(dyn)] = dyn
    return bytes(out)


class ElfVersions(unittest.TestCase):
    """scripts/lib/elf_needed.py --versions: the GLIBC floor check of the release build, without binutils."""

    TOOL = os.path.join(REPO, "scripts/lib/elf_needed.py")

    def run_tool(self, data, *args):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "bin")
            with open(f, "wb") as fh:
                fh.write(data)
            return subprocess.run(["python3", "-I", self.TOOL, *args, f], capture_output=True, text=True)

    def test_synthetic(self):
        elf = make_elf(["libc.so.6", "libgcc_s.so.1"], ["GLIBC_2.34", "GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.39"])
        r = self.run_tool(elf)
        self.assertEqual((r.returncode, r.stdout.split()), (0, ["libc.so.6", "libgcc_s.so.1"]), r.stderr)
        r = self.run_tool(elf, "--versions")
        self.assertEqual((r.returncode, r.stdout.split()), (0, ["GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.39"]), r.stderr)
        r = self.run_tool(make_elf(["libc.so.6"]), "--versions")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertEqual(self.run_tool(b"not an elf", "--versions").returncode, 2)

    def test_matches_objdump(self):
        target = "/bin/ls"
        with open(target, "rb") as f:
            if f.read(4) != b"\x7fELF":
                self.skipTest("no ELF here")
        if shutil.which("objdump") is None:
            self.skipTest("no objdump")
        r = subprocess.run(["python3", "-I", self.TOOL, "--versions", target], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        p = subprocess.run(["objdump", "-p", target], capture_output=True, text=True).stdout
        refs = p.split("Version References:")[1] if "Version References:" in p else ""
        want = sorted({ln.split()[-1] for ln in refs.splitlines() if re.match(r"\s+0x[0-9a-f]+ 0x", ln)})
        self.assertEqual(r.stdout.split(), want)


class ShellcheckRc(unittest.TestCase):
    def test_exists(self):
        self.assertTrue(os.path.exists(os.path.join(REPO, ".shellcheckrc")))


if __name__ == "__main__":
    unittest.main()
