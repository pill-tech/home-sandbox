"""OSS Phase 3 Workstream E: the GitHub Actions workflows (least privilege, no injection, no inbound triggers)."""
import os
import re
import unittest

from helpers import REPO

try:
    import yaml
except ImportError:  # CI and the build boxes install python3-yaml; without it the structural checks below still run
    yaml = None

WF = os.path.join(REPO, ".github", "workflows")


def text(name):
    with open(os.path.join(WF, name)) as f:
        return f.read()


class Workflows(unittest.TestCase):
    def test_no_risky_triggers_or_inline_expressions_in_run(self):
        for name in ("ci.yml", "release.yml"):
            t = text(name)
            with self.subTest(name=name):
                self.assertNotIn("pull_request_target", t)
                self.assertNotIn("workflow_run", t)
                self.assertNotIn("repository_dispatch", t)
                # ${{ }} inside a run: block is a script-injection path; values go through env: instead.
                for block in re.findall(r"run: \|\n((?:\s{10,}.*\n)+)", t) + re.findall(r"run: (.*)", t):
                    self.assertNotIn("${{", block, block)
                self.assertNotRegex(t, r"(?i)echo .*secrets\.")

    @unittest.skipIf(yaml is None, "python3-yaml not installed")
    def test_permissions(self):
        ci = yaml.safe_load(text("ci.yml"))
        self.assertEqual(ci["permissions"], {"contents": "read"})
        for job in ci["jobs"].values():
            self.assertNotIn("permissions", job)
        rel = yaml.safe_load(text("release.yml"))
        self.assertEqual(rel["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", rel["jobs"]["build"])
        self.assertEqual(rel["jobs"]["publish"]["permissions"], {"contents": "write", "id-token": "write"})
        self.assertIn("dry_run == false", rel["jobs"]["publish"]["if"])
        self.assertIs(rel[True]["workflow_dispatch"]["inputs"]["dry_run"]["default"], True)  # `on:` parses as True
        self.assertEqual(rel[True]["push"]["tags"], ["v*"])
        self.assertEqual(set(ci["jobs"]), {"static-and-hygiene", "rust-workspace"})

    @unittest.skipIf(yaml is None, "python3-yaml not installed")
    def test_steps(self):
        ci = yaml.safe_load(text("ci.yml"))
        runs = " ".join(s.get("run", "") for j in ci["jobs"].values() for s in j["steps"])
        for need in ("scripts/static-check.sh", "tests/run.sh", "cargo test --workspace --locked",
                     "scripts/build-release.sh --version v0.0.0-ci"):
            self.assertIn(need, runs)
        rel = yaml.safe_load(text("release.yml"))
        runs = " ".join(s.get("run", "") for j in rel["jobs"].values() for s in j["steps"])
        for need in ("scripts/static-check.sh", "scripts/build-release.sh", "sha256sum -c", "cosign sign-blob",
                     "gh release create"):
            self.assertIn(need, runs)
        for j in list(ci["jobs"].values()) + list(rel["jobs"].values()):
            for s in j["steps"]:
                if str(s.get("uses", "")).startswith("actions/checkout"):
                    self.assertIs(s["with"]["persist-credentials"], False)

    def test_actions_pinned_by_commit_sha(self):
        # P2-7: a mutable tag in a job holding contents:write + id-token:write is a supply-chain path.
        for name in ("ci.yml", "release.yml"):
            uses = re.findall(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$", text(name), re.M)
            self.assertTrue(uses, name)
            for ref, rest in uses:
                with self.subTest(name=name, uses=ref):
                    self.assertRegex(ref, r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")
                    self.assertRegex(rest, r"^\s+# v\d+\.\d+\.\d+$")  # the version it is, for humans

    def test_release_targets_the_built_commit_and_stamps_its_repo(self):
        t = text("release.yml")
        self.assertRegex(t, r'gh release create "\$VERSION" .*--target "\$GITHUB_SHA"')
        self.assertIn("--verify-tag", t)
        self.assertRegex(t, r'build-release\.sh .*--release-repo "\$RELEASE_REPO"')
        self.assertIn("RELEASE_REPO: ${{ github.repository }}", t)
        self.assertIn("DEFAULT_RELEASE_REPO='$GH_REPO'", t)  # publish refuses an unstamped install.sh

    def test_build_release_supply_chain(self):
        with open(os.path.join(REPO, "scripts", "build-release.sh")) as f:
            br = f.read()
        self.assertNotIn("sh.rustup.rs", br)
        self.assertRegex(br, r"GLIBC_IMAGE=\$\{HSBX_GLIBC_IMAGE:-almalinux:9@sha256:[0-9a-f]{64}\}")
        self.assertIn("$RUST_SHA256  /tmp/rust.tar.xz' | sha256sum -c", br)
        self.assertIn("--site-check", br)
        self.assertIn("--release-repo", br)
        self.assertIn("--allow-unstamped", br)

    def test_release_assets_fit_github_and_the_runner(self):
        # #726 P1-R3-1: every asset < 2,000,000,000 bytes (the ISO ships split); P1-R3-2: the runner's disk and upload.
        t = text("release.yml")
        self.assertIn("-size +1999999999c", t)  # publish's Verify: no file >= 2,000,000,000 bytes
        self.assertLess(t.index("-size +1999999999c"), t.index("gh release create"))
        self.assertIn('cat "$iso".part-* | sha256sum', t)  # ... and the parts reassemble to the .iso.sha256
        for need in ("home-sandbox-baremetal-$VERSION-amd64.iso.part-*", "home-sandbox-baremetal-$VERSION-amd64.iso.sha256",
                     "sha256sum -c --ignore-missing SHA256SUMS"):
            self.assertIn(need, t)  # the release notes say how to reassemble and check the ISO
        self.assertIn('HSBX_PRUNE_BUILD_CACHE: "1"', t)
        self.assertRegex(t, r"\n\s+compression-level: 0\n")
        self.assertIn("sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL", t)
        if yaml is None:
            return
        rel = yaml.safe_load(t)
        steps = rel["jobs"]["build"]["steps"]
        names = [s.get("name", s.get("uses", "")) for s in steps]
        free, build = names.index("Free disk space"), names.index("Build the release")
        self.assertLess(free, build)
        self.assertIn("df -h", steps[free]["run"])
        self.assertEqual(steps[build]["env"]["HSBX_PRUNE_BUILD_CACHE"], "1")
        up = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact")]
        self.assertEqual([u["with"]["compression-level"] for u in up], [0])
        pub = {s.get("name"): s for s in rel["jobs"]["publish"]["steps"]}
        self.assertIn("-size +1999999999c", pub["Verify"]["run"])
        self.assertIn(".iso.part-*", pub["Publish"]["run"])

    def test_build_release_splits_the_iso(self):
        with open(os.path.join(REPO, "scripts", "build-release.sh")) as f:
            br = f.read()
        self.assertIn("MAX_ASSET_MIB=1800", br)
        self.assertIn("--max-asset-mib)", br)
        self.assertIn("ASSET_CEILING=2000000000", br)
        self.assertIn('split_release_asset "$OUT" "$ISO_NAME" "$MAX_ASSET_MIB"', br)
        self.assertIn('asset_size_gate "$OUT" "$ASSET_CEILING"', br)
        # the gate runs in step 9, after SHA256SUMS verifies and before RELEASE PASS / signing
        gate = br.index('asset_size_gate "$OUT"')
        self.assertLess(br.index("sha256sum -c --quiet SHA256SUMS"), gate)
        self.assertLess(gate, br.index("cosign sign-blob"))
        self.assertLess(gate, br.index("RELEASE PASS"))
        self.assertLess(br.index('split_release_asset "$OUT"'), br.index('log "9/9 SHA256SUMS"'))
        for cleanup in ('rm -rf "$WORK/kernel"', 'rm -rf "$WORK/bases"', 'rm -rf "$WORK/iso"', "--prune-build-cache"):
            self.assertIn(cleanup, br)
        self.assertIn('split -b "${mib}m" -a 2 "$dir/$name" "$dir/$name.part-"', br)

    def test_install_sh_has_one_unstamped_release_repo_line(self):
        # The line build-release.sh stamps; the tree's install.sh names no default repository (P2-8).
        with open(os.path.join(REPO, "installer", "host", "install.sh")) as f:
            lines = f.read().splitlines()
        stamp = "DEFAULT_RELEASE_REPO=''  # stamped by scripts/build-release.sh --release-repo"
        self.assertEqual([l for l in lines if l.startswith("DEFAULT_RELEASE_REPO=")], [stamp])
        self.assertIn("RELEASE_REPO=${HSBX_RELEASE_REPO:-$DEFAULT_RELEASE_REPO}", lines)


if __name__ == "__main__":
    unittest.main()
