#!/usr/bin/env python3
"""secret_scan.py FILE...: refuse anything that looks like a credential or site secret.

Flags private keys, Tailscale auth keys, WireGuard private/preshared keys, crypt password hashes, 16-digit
(Mullvad account / card) numbers, inline passwords/PSKs, and staged state files. A Home Sandbox ID (`sbx_` + 16
hex chars, which may all be decimal digits) is not an account number and is not flagged; any other prefix still is.
Nor is the build id in the Antigravity CLI's release URL, as Pill pins it
(`https://storage.googleapis.com/antigravity-public/antigravity-cli/<x.y.z>-<16 digits>/linux-x64/cli_linux_x64.tar.gz`,
and since .27 the other three platforms' URLs host/pill-harness-pins.json carries verbatim: linux-arm/cli_linux_arm64,
darwin-arm/cli_mac_arm64, darwin-x64/cli_mac_x64): only that whole URL is set aside, so the same path on another host, or another 16-digit number on the line, is flagged.
A line may opt out with the marker "secret-scan: allow" (test fixtures with fake values only). Exit 1 on any hit;
hits are reported by file and line number with the value masked, never printed.
Fails closed (exit 2) when it cannot vouch for the input: no files given, a file that exists but cannot be read, or
nothing scanned at all. A listed path that is missing or a directory (a tracked file deleted in the work tree, a
submodule) is skipped, as before, and counted in the summary.
"""
import os
import re
import sys

MARK = "secret-scan" + ": allow"
PATTERNS = [
    ("private key block", re.compile("-----BEGIN [A-Z ]*" + "PRIVATE KEY-----")),
    ("tailscale auth key", re.compile(r"tskey-[a-z]+-[A-Za-z0-9]{8,}")),
    ("wireguard key", re.compile(r"(?i)(private|preshared)key\s*=\s*[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=")),
    ("crypt hash", re.compile(r"\$(1|5|6|y|2[aby])\$[./A-Za-z0-9$]{8,}")),
    ("16-digit account number", re.compile(r"(?<![0-9A-Fa-f])(?<!\bsbx_)\d{16}(?![0-9A-Fa-f])")),
    ("inline password", re.compile(r"(?i)\b(password|passwd|psk)\s*[:=]\s*['\"]?[^\s'\"$<{]{4,}")),
]
# Not secrets, removed from a line before PATTERNS look at it.
NOT_SECRETS = re.compile(r"https://storage\.googleapis\.com/antigravity-public/antigravity-cli/\d+\.\d+\.\d+-\d{16}/"
                         r"(?:linux-x64/cli_linux_x64|linux-arm/cli_linux_arm64|darwin-arm/cli_mac_arm64|"
                         r"darwin-x64/cli_mac_x64)\.tar\.gz(?![\w/.-])")
BAD_NAMES = re.compile(r"(^|/)(\.staging/|tailscaled\.state$|60-wifi\.yaml$|exit-proxy\.env$|wg-mullvad\.conf$|"
                       r"tailscale-authkey$|root-password\.hash$|authorized_keys$)")


def scan(path):
    """Hits as (line, what); None when there is nothing to read (missing path or a directory). Other OSErrors
    (permission denied, I/O error) propagate: the caller must not count an unread file as clean."""
    hits = []
    if BAD_NAMES.search(path):
        hits.append((0, "state/secret file must not be committed"))
        return hits
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                if MARK in line:
                    continue
                line = NOT_SECRETS.sub("<antigravity-cli-url>", line)
                for name, rx in PATTERNS:
                    if rx.search(line):
                        hits.append((n, name))
    except (IsADirectoryError, FileNotFoundError):
        return None
    return hits


def main(files):
    if not files:
        print("secret-scan: no files given; refusing to pass an empty scan", file=sys.stderr)
        return 2
    me = os.path.abspath(__file__)
    bad = scanned = skipped = unreadable = 0
    for p in files:
        if os.path.abspath(p) == me:
            continue
        try:
            hits = scan(p)
        except OSError as e:
            print(f"secret-scan: {p}: cannot read ({type(e).__name__}); not scanned", file=sys.stderr)
            unreadable += 1
            continue
        if hits is None:
            skipped += 1
            continue
        scanned += 1
        for n, what in hits:
            print(f"secret-scan: {p}:{n}: {what} (value not shown)", flush=True)
            bad += 1
    # flush=True: refusals go to stderr, and a piped stdout must not land after them.
    print(f"secret-scan: {len(files)} file(s): {scanned} scanned, {bad} hit(s)"
          + (f", {skipped} missing/dir skipped" if skipped else "")
          + (f", {unreadable} unreadable" if unreadable else ""), flush=True)
    if bad:
        return 1
    if unreadable:
        print(f"secret-scan: {unreadable} file(s) could not be read; refusing to pass", file=sys.stderr)
        return 2
    if not scanned:
        print("secret-scan: none of the given files could be scanned; refusing to pass", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
