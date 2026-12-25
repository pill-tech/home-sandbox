#!/usr/bin/env python3
"""oss_hygiene.py: refuse Pill-specific or site/personal identifiers where the open-source core must have none.

Modes (exactly one):
  --core-pill-check     (alias --core-check) scan the core OSS paths (CORE_PATHS, those that exist) for Pill identifiers and for site /
                        personal identifiers. Files come from `git ls-files -co --exclude-standard` (tracked plus
                        untracked-not-ignored, as static-check.sh sees them); outside a git work tree, or for a path git
                        lists nothing under, the path is walked instead (said on stderr).
  --site-check PATH...  scan the given files / directories (walked; a `.git` dir is skipped and counted) for site /
                        personal identifiers only.
  --self-test           check the rules against synthetic positives and negatives (no site digests loaded).
Option (first): --site-digests FILE  the site's private digests (see below).

Site / personal identifiers are never spelled out here: exact ones (the site's tailnet and LAN host addresses, its
tailnet name, host and hardware names, site-only base names, the owner's names and mail) are held as SHA-256 digests
of their lowercased form, in a site's private digests file (--site-digests FILE; else site-digests.local.json beside
this file when present: a missing or malformed file named explicitly fails closed), and matched against every word, hyphenated run, dotted name (and each of its dotted
suffixes) and IPv4 address of a line. Structural rules add what no list can foresee: any host address in the
Tailscale / CGNAT range 100.64.0.0/10 other than the RFC 6598 test fixtures and Tailscale's own service addresses,
any auto-generated tailnet DNS name (tail<6 hex>.ts.net), and (core only) any mail address outside the reserved
example domains.

Findings are printed as `path:line: rule` (line 0: a symlink's target text, never followed), never with the matched
text, then a per-file count and a summary. Exit 0 clean, 1 on any finding, 2 on a usage or internal error: a file
that exists but cannot be read, a non-regular file, a git failure with no fallback, or nothing scanned at all. A path
listed by git but missing from the work tree is counted and reported (it has no content to leak), never silent.
"""
import contextlib
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CORE_PATHS = (
    "orchestrator/crates/home-sandboxd",
    "orchestrator/crates/sbx-guest-agent",
    "orchestrator/crates/sbx-proto",
    "orchestrator/crates/sbx-snapstore",
    "orchestrator/crates/sbx-http-bridge",
    "orchestrator/crates/hsbx",
    "api/openapi.yaml",
    # The clients made from it, and the agent skill.
    "sdk",
    "skills",
    "scripts/generate-sdks.py",
    # OSS Phase 3 (docs/oss-phase3-spec.md 2.5C): the installers, generic bases, release pipeline, docs and licenses.
    "guest/bases/base.Dockerfile",
    "guest/bases/dev.Dockerfile",
    "guest/bases/docker.Dockerfile",
    "guest/bases/oss-base.packages",
    "guest/bases/oss-dev.packages",
    "guest/bases/oss-docker.packages",
    "guest/versions-oss.env",
    # OSS Phase 4: the shared toolchain pins the open-source bases and the release build source.
    "guest/versions-oss-toolchains.env",
    "guest/build-oss-bases.sh",
    "installer/host",
    "installer/baremetal",
    "scripts/build-release.sh",
    ".github/workflows",
    "packaging",
    "docs/quickstart.md",
    "docs/install-existing-host.md",
    "docs/install-bare-metal.md",
    "docs/benchmarks.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "NOTICE",
)

# Pill identifiers (core only). The specific rules first; the bare word only when none of them matched the line.
PILL_RULES = [
    ("pill-router", re.compile(r"(?i)pill-router")),
    ("x-pill-header", re.compile(r"(?i)x-pill-")),
    ("pill-dotdir", re.compile(r"(?i)\.pill\b")),
    ("pill-node", re.compile(r"(?i)pill-node")),
    ("pill-sandbox", re.compile(r"(?i)pill-sandbox")),
    ("pill-hub", re.compile(r"(?i)pill-hub")),
    ("redpill", re.compile(r"(?i)redpill")),
    # The word as part of an identifier, where `\bpill\b` sees no word boundary: `PILL_TOKEN`, `pill_dir`,
    # `home_pill`, `PillClient`, `pillHub`, `newPill`. Case-sensitive per spelling, so `spill_count`, `_pillow`,
    # `MAX_PILLOWS`, `Spillover` and `Pillow` stay clean.
    ("pill-identifier", re.compile(
        r"(?<![A-Za-z0-9])(?:PILL|[Pp]ill)_"  # PILL_X, pill_x, Pill_x (identifier start or after `_`)
        r"|_(?:PILL(?![A-Z])|[Pp]ill(?![a-z]))"  # x_PILL, x_pill, x_Pill (not _PILLOW, _pillow)
        r"|Pill[A-Z]"  # PillClient, MyPillHub
        r"|(?<![A-Za-z0-9])pill[A-Z]"  # pillHub
        r"|[a-z0-9]Pill(?![a-z])"  # newPill, getPill()
    )),
]
PILL_WORD = ("pill-word", re.compile(r"(?i)\bpill\b"))
# The project's own public repository (OWNER/REPO, alone or in a github.com URL) is where its releases come from, not a
# Pill identifier: blanked before the Pill rules (never before the site rules). Exactly that slug: another repository of
# the same owner (`.../home-sandbox-extra`, `.../other`) still counts.
PROJECT_REPO = re.compile(r"(?i)(?<![\w.-])pill-tech/home-sandbox(?![\w.-]*[\w-])")

# SHA-256 of each blocked site / personal identifier, lowercased: "ip" for an IPv4 address, "name" for a word,
# hyphenated run or dotted name. Empty here: a site's own list lives in a private JSON file beside this one,
# site-digests.local.json (never exported), loaded with --site-digests FILE or, when that is left out, automatically
# from beside this file when present. Shape: {"version": 1, "digests": [{"sha256": HEX, "kind": "ip"|"name",
# "label": TEXT}, ...]}.
SITE_DIGESTS = {}
LOCAL_DIGESTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "site-digests.local.json")
# The digests in force: SITE_DIGESTS plus the loaded file's (main() fills it).
LOADED_DIGESTS = {}


class DigestFileError(Exception):
    pass


def load_digests(path):
    """{sha256: kind} from a site digests file; DigestFileError when it is missing, unreadable or malformed."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise DigestFileError(f"{path}: no such file") from None
    except (OSError, ValueError) as e:
        raise DigestFileError(f"{path}: cannot read as JSON ({type(e).__name__})") from None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("digests"), list):
        raise DigestFileError(f"{path}: not a site digests file (want version 1 and a digests list)")
    if not data["digests"]:
        raise DigestFileError(f"{path}: empty digests list")
    out = {}
    for i, e in enumerate(data["digests"]):
        if (not isinstance(e, dict) or not isinstance(e.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) or e.get("kind") not in ("ip", "name")):
            raise DigestFileError(f"{path}: entry {i} malformed (want sha256: 64 lowercase hex, kind: ip|name)")
        out[e["sha256"]] = e["kind"]
    return out


CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Not site addresses: the RFC 6598 fixtures range the tests use, Tailscale's MagicDNS / service address, and the top of
# the range (boundary tests).
CGNAT_OK = (ipaddress.ip_network("100.64.0.0/16"), ipaddress.ip_network("100.100.100.100/32"),
            ipaddress.ip_network("100.127.255.254/31"))

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
WORD = re.compile(r"[a-z0-9]+")
HYPHENATED = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")
DOTTED = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
TAILNET_DNS = re.compile(r"\btail[0-9a-f]{6}\.ts\.net\b")
# A mail address: a dotted domain ending in a letters-only TLD (`pkg@1.2.3` is a version, not a mail address).
EMAIL = re.compile(r"[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})\b")
EMAIL_OK = re.compile(r"(^|\.)(example\.(com|net|org)|example|test|invalid|localhost)$")


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


class Rules:
    """The rules of one mode. `extra` adds digests (the self-test's synthetic blocklist)."""

    def __init__(self, pill, email, extra=None):
        self.pill = pill
        self.email = email
        self.digests = dict(SITE_DIGESTS)
        self.digests.update(LOADED_DIGESTS)
        self.digests.update(extra or {})

    def _site(self, low):
        found = []
        cands = set(WORD.findall(low)) | set(HYPHENATED.findall(low))
        for d in DOTTED.findall(low):
            parts = d.split(".")
            cands.update(".".join(parts[i:]) for i in range(len(parts) - 1))
        kinds = {self.digests.get(digest(c)) for c in cands} - {None}
        if "ip" in kinds:
            found.append("site-ip")
        if "name" in kinds:
            found.append("site-identifier")
        if "site-ip" not in found:
            for m in IPV4.finditer(low):
                try:
                    a = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if a in CGNAT and not any(a in n for n in CGNAT_OK):
                    found.append("tailnet-ip")
                    break
        if TAILNET_DNS.search(low):
            found.append("tailnet-dns")
        if self.email and any(not EMAIL_OK.search(m.group(1)) for m in EMAIL.finditer(low)):
            found.append("email-address")
        return found

    def line(self, text):
        """The rules `text` breaks, each once, in a fixed order."""
        found = []
        if self.pill:
            ptext = PROJECT_REPO.sub(" ", text)
            found = [name for name, rx in PILL_RULES if rx.search(ptext)]
            if not found and PILL_WORD[1].search(ptext):
                found.append(PILL_WORD[0])
        return found + self._site(text.lower())


class Scan:
    def __init__(self, rules):
        self.rules = rules
        self.findings = []  # (path, line, rule)
        self.scanned = self.missing = self.errors = 0

    def error(self, msg):
        print(f"oss-hygiene: {msg}", file=sys.stderr, flush=True)
        self.errors += 1

    def file(self, path, shown):
        """Scans one path, never following a symlink (its target text is scanned as line 0)."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            self.missing += 1
            print(f"oss-hygiene: {shown}: listed but missing from the work tree (no content scanned)",
                  file=sys.stderr, flush=True)
            return
        except OSError as e:
            self.error(f"{shown}: cannot stat ({type(e).__name__}); not scanned")
            return
        try:
            if stat.S_ISLNK(st.st_mode):
                lines = [(0, os.readlink(path))]
            elif stat.S_ISREG(st.st_mode):
                with open(path, "rb") as f:
                    data = f.read()
                lines = enumerate(data.decode("utf-8", errors="replace").splitlines(), 1)
            else:
                self.error(f"{shown}: not a regular file or symlink; not scanned")
                return
        except OSError as e:
            self.error(f"{shown}: cannot read ({type(e).__name__}); not scanned")
            return
        self.scanned += 1
        for n, text in lines:
            for rule in self.rules.line(text):
                self.findings.append((shown, n, rule))

    def walk(self, top, shown_top, skip_git):
        def onerror(e):
            self.error(f"{getattr(e, 'filename', top)}: cannot list ({type(e).__name__}); not scanned")

        for d, dirs, files in os.walk(top, onerror=onerror, followlinks=False):
            if skip_git and ".git" in dirs:
                dirs.remove(".git")
                print(f"oss-hygiene: {os.path.join(d, '.git')}: git metadata skipped", file=sys.stderr, flush=True)
            dirs.sort()
            # A symlinked dir is listed in `dirs` but not entered: scan its link text as a file.
            for name in sorted(files) + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                p = os.path.join(d, name)
                self.file(p, os.path.join(shown_top, os.path.relpath(p, top)) if shown_top else p)

    def report(self, label):
        per_file = {}
        for path, n, rule in self.findings:
            print(f"{path}:{n}: {rule}", flush=True)
            per_file[path] = per_file.get(path, 0) + 1
        for path in sorted(per_file):
            print(f"oss-hygiene: {path}: {per_file[path]} violation(s)", flush=True)
        print(f"oss-hygiene: {label}: {self.scanned} file(s) scanned, {len(self.findings)} violation(s) in "
              f"{len(per_file)} file(s)" + (f", {self.missing} listed but missing" if self.missing else "")
              + (f", {self.errors} error(s)" if self.errors else ""), flush=True)
        if self.findings:
            return 1
        if self.errors:
            print("oss-hygiene: some input could not be scanned; refusing to pass", file=sys.stderr, flush=True)
            return 2
        if not self.scanned:
            print("oss-hygiene: nothing scanned; refusing to pass", file=sys.stderr, flush=True)
            return 2
        return 0


def git_files(root, rel):
    """Tracked + untracked-not-ignored files under `rel`, or None when git cannot answer (not a work tree)."""
    try:
        r = subprocess.run(["git", "-C", root, "ls-files", "-z", "-co", "--exclude-standard", "--", rel],
                           capture_output=True, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return sorted({p for p in r.stdout.decode("utf-8", errors="surrogateescape").split("\0") if p})


def core_check(root=ROOT, paths=CORE_PATHS, rules=None):
    s = Scan(rules or Rules(pill=True, email=True))
    present = [p for p in paths if os.path.lexists(os.path.join(root, p))]
    absent = [p for p in paths if p not in present]
    # A core path that is gone (renamed, moved, a typo here) would otherwise pass unscanned: fail closed (exit 2,
    # unless a finding already makes it 1) after scanning the rest, so the report still shows everything else.
    for p in absent:
        s.error(f"{p}: core path missing; the core cannot be verified clean without it")
    if not present:
        print("oss-hygiene: none of the core paths exist", file=sys.stderr, flush=True)
        return 2
    for rel in present:
        files = git_files(root, rel)
        if not files:
            why = "not a git work tree" if files is None else "git lists nothing there"
            print(f"oss-hygiene: {rel}: {why}; walking the directory instead", file=sys.stderr, flush=True)
            full = os.path.join(root, rel)
            if os.path.isdir(full) and not os.path.islink(full):
                s.walk(full, rel, skip_git=False)
            else:
                s.file(full, rel)
            continue
        for f in files:
            s.file(os.path.join(root, f), f)
    return s.report("core-pill-check")


def site_check(paths, rules=None):
    if not paths:
        print("oss-hygiene: --site-check needs at least one path", file=sys.stderr)
        return 2
    s = Scan(rules or Rules(pill=False, email=False))
    for p in paths:
        if not os.path.lexists(p):
            s.error(f"{p}: no such file or directory")
        elif os.path.isdir(p) and not os.path.islink(p):
            s.walk(p, "", skip_git=True)
        else:
            s.file(p, p)
    return s.report("site-check")


def self_test():
    # Synthetic blocklist: names and an RFC 5737 address that appear nowhere real.
    extra = {digest(t): k for t, k in (("zqsitehost", "name"), ("zq-build-rig", "name"),
                                       ("lab.zq-example.invalid", "name"), ("203.0.113.77", "ip"))}
    core = Rules(pill=True, email=True, extra=extra)
    site = Rules(pill=False, email=False, extra=extra)
    cgnat_site = ".".join(["100", "88", "1", "2"])
    tailnet = "tail" + "0a1b2c" + ".ts" + ".net"
    cases = [
        # (rules, line, expected rules)
        (core, "ssh zqsitehost", ["site-identifier"]),
        (core, "host ZQSiteHost.lan", ["site-identifier"]),
        (core, "see https://ci.lab.zq-example.invalid/x", ["site-identifier"]),
        (core, "a zq-build-rig box", ["site-identifier"]),
        (core, "bind 203.0.113.77:7420", ["site-ip"]),
        (core, f"bind {cgnat_site}:7420", ["tailnet-ip"]),
        (core, f"url http://h.{tailnet}/", ["tailnet-dns"]),
        (core, "mail dev@corp-mail.zq", ["email-address"]),
        (core, "uses pill-router", ["pill-router"]),
        (core, "strip X-Pill-Private", ["x-pill-header"]),
        (core, "keep ~/.pill/bin", ["pill-dotdir"]),
        (core, "the pill-node binary", ["pill-node"]),
        (core, "pill-sandbox-home", ["pill-sandbox"]),
        (core, "on pill-hub", ["pill-hub"]),
        (core, "0.1.1-redpill.30", ["redpill"]),
        (core, "Pill retries", ["pill-word"]),
        (core, "Pill on zqsitehost", ["pill-word", "site-identifier"]),
        (core, "env PILL_TOKEN", ["pill-identifier"]),
        (core, "const SBX_PILL_DIR", ["pill-identifier"]),
        (core, "let pill_dir = 1", ["pill-identifier"]),
        (core, "fn home_pill()", ["pill-identifier"]),
        (core, "MAX_PILL = 3", ["pill-identifier"]),
        (core, "struct PillClient", ["pill-identifier"]),
        (core, "use crate::MyPillHub", ["pill-identifier"]),
        (core, "let pillHub", ["pill-identifier"]),
        (core, "newPill()", ["pill-identifier"]),
        (core, "Pill_Mode", ["pill-identifier"]),
        (core, "x_Pill", ["pill-identifier"]),
        (core, "PILL_URL on pill-router", ["pill-router", "pill-identifier"]),
        (core, "see github.com/pill-tech/other", ["pill-word"]),
        (core, "repo pill-tech/home-sandbox-extra", ["pill-word"]),
        (core, "repo pill-tech/home-sandbox_x", ["pill-word"]),
        (core, "Pill on github.com/pill-tech/home-sandbox", ["pill-word"]),
        (core, "a.pill-tech/home-sandbox", ["pill-dotdir"]),
        (core, "https://github.com/pill-tech/home-sandbox/releases/latest/download/install.sh", []),
        (core, "--release-repo pill-tech/home-sandbox.", []),
        (core, "`pill-tech/home-sandbox`, PILL-TECH/HOME-SANDBOX", []),
        # negatives: fixtures, look-alikes, other modes
        (core, "fixtures 100.64.0.10 100.64.0.2 100.64.0.9 198.51.100.10 192.0.2.1 10.200.0.1", []),
        (core, "magicdns 100.100.100.100, top 100.127.255.254, net 100.64.0.0/10", []),
        (core, "sandbox.example.test example.ts.net h.ts.net tail1234.ts.net", []),
        (core, "a pillow, a spill, pills, spillway, pillar", []),
        (core, "spill_count _pillow MAX_PILLOWS Spillover SpillOver Pillow pillars_x spills_ getSpill() Pills", []),
        (core, "PILLOWCASE _pillar x_Pillow tooSpill pillow_size Pillowy", []),
        (core, "zqsitehosts zqsitehostx 203.0.113.7 203.0.113.770", []),
        (core, "mail a@example.com b@host.example c@x.test d@y.invalid", []),
        (core, "version 1.100.88.1.2, npm @scope/cli@1.0.3", []),
        (site, "uses pill-router on .pill", []),
        (site, "mail dev@corp-mail.zq", []),
        (site, "ssh zqsitehost", ["site-identifier"]),
    ]
    bad = 0
    for rules, text, want in cases:
        got = rules.line(text)
        if got != want:
            print(f"oss-hygiene self-test: {text!r}: got {got}, want {want}", file=sys.stderr)
            bad += 1
    # The real blocklist is digests only.
    for h, kind in SITE_DIGESTS.items():
        if not re.fullmatch(r"[0-9a-f]{64}", h) or kind not in ("ip", "name"):
            print(f"oss-hygiene self-test: malformed digest entry {h[:12]}", file=sys.stderr)
            bad += 1
    # The public table stays empty: a site's digests live only in its private file.
    if SITE_DIGESTS:
        print(f"oss-hygiene self-test: SITE_DIGESTS holds {len(SITE_DIGESTS)} entr(ies); a site's digests belong in "
              "site-digests.local.json", file=sys.stderr)
        bad += 1
    # Files: findings by line, a symlink never followed, missing files counted, unreadable fails closed. Their
    # report lines are the self-test's own business: captured, not printed.
    noise = io.StringIO()
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(noise), contextlib.redirect_stderr(noise):
        clean = os.path.join(d, "clean.rs")
        dirty = os.path.join(d, "dirty.rs")
        outside = os.path.join(d, "outside.txt")
        link = os.path.join(d, "link.rs")
        with open(clean, "w") as f:
            f.write("fn main() {}\n// 100.64.0.10\n")
        with open(dirty, "w") as f:
            f.write("ok\nssh zqsitehost\nPill\n")
        with open(outside, "w") as f:
            f.write("zqsitehost\n")
        os.symlink(outside, link)
        s = Scan(core)
        for p in (clean, dirty, link, os.path.join(d, "gone.rs")):
            s.file(p, os.path.basename(p))
        want = [("dirty.rs", 2, "site-identifier"), ("dirty.rs", 3, "pill-word")]
        if s.findings != want or s.scanned != 3 or s.missing != 1 or s.errors:
            print(f"oss-hygiene self-test: file scan: {s.findings} {s.scanned} {s.missing} {s.errors}",
                  file=sys.stderr)
            bad += 1
        s = Scan(core)
        s.file(clean, "clean.rs")
        if s.report("self-test clean") != 0:
            bad += 1
        s = Scan(core)
        s.file(dirty, "dirty.rs")
        if s.report("self-test dirty") != 1:
            bad += 1
        os.mkfifo(os.path.join(d, "fifo"))
        s = Scan(core)
        s.file(clean, "clean.rs")
        s.file(os.path.join(d, "fifo"), "fifo")
        if s.report("self-test fifo") != 2:
            bad += 1
        if os.geteuid() != 0:
            os.chmod(clean, 0)
            s = Scan(core)
            s.file(clean, "clean.rs")
            if s.report("self-test unreadable") != 2:
                bad += 1
            os.chmod(clean, 0o600)
        if Scan(core).report("self-test empty") != 2:
            bad += 1
        # Walking: every file found, a symlinked dir not entered.
        sub = os.path.join(d, "tree", "a")
        os.makedirs(sub)
        with open(os.path.join(sub, "x.rs"), "w") as f:
            f.write("zqsitehost\n")
        os.symlink(d, os.path.join(d, "tree", "loop"))
        s = Scan(core)
        s.walk(os.path.join(d, "tree"), "tree", skip_git=False)
        if s.findings != [(os.path.join("tree", "a", "x.rs"), 1, "site-identifier")] or s.scanned != 2:
            print(f"oss-hygiene self-test: walk: {s.findings} {s.scanned}", file=sys.stderr)
            bad += 1
        # The core check fails closed when a core path is missing, even with the rest clean; all present and clean
        # passes; a finding still wins over a missing path.
        croot = os.path.join(d, "core")
        os.makedirs(os.path.join(croot, "crate"))
        with open(os.path.join(croot, "crate", "lib.rs"), "w") as f:
            f.write("fn main() {}\n")
        with open(os.path.join(croot, "api.yaml"), "w") as f:
            f.write("openapi: 3.1.0\n")
        got = (core_check(croot, ("crate", "api.yaml"), core), core_check(croot, ("crate", "api.yaml", "gone"), core),
               core_check(croot, ("gone",), core))
        with open(os.path.join(croot, "crate", "lib.rs"), "a") as f:
            f.write("const PILL_X: u8 = 0;\n")
        got += (core_check(croot, ("crate", "gone"), core),)
        if got != (0, 2, 2, 1):
            print(f"oss-hygiene self-test: core check: {got}, want (0, 2, 2, 1)", file=sys.stderr)
            bad += 1
        # --site-digests: a good file blocks its names; missing, malformed or empty files fail closed.
        good = os.path.join(d, "digests.json")
        with open(good, "w") as f:
            json.dump({"version": 1, "digests": [{"sha256": digest("zqotherhost"), "kind": "name", "label": "x"},
                                                 {"sha256": digest("203.0.113.88"), "kind": "ip", "label": "y"}]}, f)
        probe = os.path.join(d, "probe.txt")
        with open(probe, "w") as f:
            f.write("ssh zqotherhost\nbind 203.0.113.88\n")
        try:
            loaded = load_digests(good)
        except DigestFileError as e:
            print(f"oss-hygiene self-test: good digests file refused: {e}", file=sys.stderr)
            loaded = {}
        s = Scan(Rules(pill=False, email=False, extra=loaded))
        s.file(probe, "probe.txt")
        if s.findings != [("probe.txt", 1, "site-identifier"), ("probe.txt", 2, "site-ip")]:
            print(f"oss-hygiene self-test: --site-digests good file: {s.findings}", file=sys.stderr)
            bad += 1
        bad_files = {"missing": None, "not-json": "{", "no-version": '{"digests": []}', "empty": '{"version": 1, "digests": []}',
                     "short-hex": '{"version": 1, "digests": [{"sha256": "abc", "kind": "name"}]}',
                     "bad-kind": '{"version": 1, "digests": [{"sha256": "' + "a" * 64 + '", "kind": "word"}]}',
                     "upper-hex": '{"version": 1, "digests": [{"sha256": "' + "A" * 64 + '", "kind": "name"}]}'}
        for name, text in bad_files.items():
            bp = os.path.join(d, f"bad-{name}.json")
            if text is not None:
                with open(bp, "w") as f:
                    f.write(text)
            try:
                load_digests(bp)
            except DigestFileError:
                continue
            print(f"oss-hygiene self-test: --site-digests accepted a {name} file", file=sys.stderr)
            bad += 1
        if main(["--site-digests", os.path.join(d, "bad-missing.json"), "--site-check", clean]) != 2:
            print("oss-hygiene self-test: --site-digests MISSING did not exit 2", file=sys.stderr)
            bad += 1
        if main(["--site-digests", good, "--site-check", probe]) != 1 or main(["--site-digests", good, "--site-check", clean]) != 0:
            print("oss-hygiene self-test: --site-digests end to end", file=sys.stderr)
            bad += 1
    print(f"oss-hygiene self-test: {len(cases)} line cases, {'FAIL' if bad else 'ok'}", flush=True)
    return 1 if bad else 0


USAGE = ("usage: oss_hygiene.py [--site-digests FILE] --core-pill-check | --core-check | --site-check PATH... | "
         "--self-test")


def main(argv):
    if not argv:
        print(USAGE, file=sys.stderr)
        return 2
    global LOADED_DIGESTS
    saved = LOADED_DIGESTS
    digests_file, explicit = LOCAL_DIGESTS_FILE, False
    if argv[0] == "--site-digests":
        if len(argv) < 3:
            print(USAGE, file=sys.stderr)
            return 2
        digests_file, explicit, argv = argv[1], True, argv[2:]
    mode, rest = argv[0], argv[1:]
    # The self-test runs on synthetic digests only (and checks --site-digests itself): no site file loaded for it.
    if mode != "--self-test" and (explicit or os.path.exists(digests_file)):
        try:
            LOADED_DIGESTS = load_digests(digests_file)
        except DigestFileError as e:
            print(f"oss-hygiene: --site-digests {e}; refusing to pass", file=sys.stderr)
            return 2
        print(f"oss-hygiene: {len(LOADED_DIGESTS)} site digest(s) from {os.path.basename(digests_file)}"
              + ("" if explicit else " (beside this file)"), file=sys.stderr, flush=True)
    try:
        # --core-check: the same scan under a name a core file can spell (the scanner flags its own mode's name).
        if mode in ("--core-pill-check", "--core-check") and not rest:
            return core_check()
        if mode == "--site-check":
            return site_check(rest)
        if mode == "--self-test" and not rest:
            return self_test()
    except Exception as e:  # noqa: BLE001: any internal failure must fail closed, not pass
        print(f"oss-hygiene: internal error ({type(e).__name__}: {e}); refusing to pass", file=sys.stderr)
        return 2
    finally:
        LOADED_DIGESTS = saved
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
