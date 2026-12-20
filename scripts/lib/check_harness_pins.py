#!/usr/bin/env python3
"""check_harness_pins.py PINS ENV [--upstream FILE]: Pill's harness pins (0.1.1-redpill.30) and the env that pins them.

PINS is host/pill-harness-pins.json, a verbatim copy of the pinned release's pill/packaging/harness-pins.json (the file
its pill-node embeds: what `pill-node install-harness` installs and links, and what hub base_name_for_pins() hashes);
ENV is the pins file with the harness and Antigravity lines (guest/packs/pill/versions-pill.env, or a pins file that
includes it; includes are followed). Passes (exit 0, one summary line) only when:
- PINS is JSON with `schema` 1 and every managed CLI harness Pill installs (claude-code, codex, codex-security,
  opencode, pi, muse) plus antigravity;
- each managed harness's `version` is its `install.pinned[0].version` and the exact version its env line names
  (CLAUDE_CODE_VERSION, CODEX_VERSION, CODEX_SECURITY_VERSION, OPENCODE_VERSION, PI_CODING_AGENT_VERSION,
  MUSE_VERSION);
- each npm harness pins a package, a bin and a `sha512-<base64 of 64 bytes>` integrity; muse pins a `binary` with a
  sha256 digest, its linux-x86_64 build an https:// URL and 64 lowercase hex digits;
- antigravity's two pinned archives (agy_acp_server, antigravity-cli) for linux-x86_64 are exactly the
  ANTIGRAVITY_{ACP,CLI}_{VERSION,URL,SHA512} lines of ENV;
- with --upstream FILE (a pill checkout of the pinned release), PINS is byte-identical to it.
Exit 1 on any mismatch (one `harness pins:` line per problem), 2 on a usage error.

`--install-lines DIR` prints instead what the release's `pill-node install-harness <h> --dir DIR` says, one line per
managed harness, of a completed install it trusts (pill node sandbox_server.rs install_managed_cli): guest/build-bases.sh
compares a built base's offline output with it.
"""
import base64
import os
import json
import re
import sys

MANAGED = ("claude-code", "codex", "codex-security", "opencode", "pi", "muse")
ENV_KEYS = {"claude-code": "CLAUDE_CODE_VERSION", "codex": "CODEX_VERSION", "codex-security": "CODEX_SECURITY_VERSION",
            "opencode": "OPENCODE_VERSION", "pi": "PI_CODING_AGENT_VERSION", "muse": "MUSE_VERSION"}
PLATFORM = "linux-x86_64"
VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")


def _load_pins_env():
    """scripts/lib/pins_env.py by path (python3 -I leaves this directory off sys.path)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "pins_env", os.path.join(os.path.dirname(os.path.abspath(__file__)), "pins_env.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_env(path):
    """KEY=value pins of PATH and of every file it includes (scripts/lib/pins_env.py)."""
    return _load_pins_env().read_env(path)


def managed(pins):
    """{harness: {version, bin, kind, package, digest, entry}} of the managed harnesses as pill-node reads them
    (pill node harness_install.rs parse_pins / Pin::digest / Pin::entry on linux-x86_64): the digest an install's
    .pill-install-ok holds, the entry its wrapper runs (relative to <dir>/<harness>/<version>)."""
    out = {}
    for h in MANAGED:
        entry = pins["harnesses"][h]
        step = entry["install"]["pinned"][0]
        if step["kind"] == "npm":
            out[h] = {"version": step["version"], "bin": step["bin"], "kind": "npm", "package": step["package"],
                      "digest": step["integrity"], "entry": f"pkg/node_modules/.bin/{step['bin']}"}
        else:
            out[h] = {"version": step["version"], "bin": step["name"], "kind": step["kind"], "package": None,
                      "digest": "sha256:" + step["platforms"][PLATFORM]["sha256"], "entry": step["name"]}
    return out


def install_lines(pins, root):
    """What `pill-node install-harness <h> --dir ROOT` prints for each managed harness already installed there."""
    return lines_of(managed(pins), root)


def lines_of(m, root):
    """install_lines() of a managed() dict."""
    return [f"{h} {p['version']} already installed in {root}/{h}/{p['version']} ({p['digest']}); its command: "
            f"{root}/bin/{p['bin']}" for h, p in m.items()]


def problems(pins, env):
    out = []
    if pins.get("schema") != 1:
        out.append(f"schema is {pins.get('schema')!r}, not 1")
    hs = pins.get("harnesses")
    if not isinstance(hs, dict):
        return out + ["no `harnesses` object"]
    for h in MANAGED + ("antigravity",):
        if h not in hs:
            out.append(f"{h} is not pinned")
    for h in MANAGED:
        e = hs.get(h) or {}
        try:
            step = e["install"]["pinned"][0]
        except (KeyError, IndexError, TypeError):
            out.append(f"{h}: no install.pinned[0]")
            continue
        v, want = e.get("version"), env.get(ENV_KEYS[h], "")
        if not isinstance(v, str) or not VERSION.match(v):
            out.append(f"{h}: version {v!r} is not an exact version")
        if step.get("version") != v:
            out.append(f"{h}: install.pinned[0].version {step.get('version')!r} is not its version {v!r}")
        if want != v:
            out.append(f"{h}: {ENV_KEYS[h]}={want!r} in the env, {v!r} in the pins")
        if h == "muse":
            plat = (step.get("platforms") or {}).get(PLATFORM) or {}
            if step.get("kind") != "binary" or step.get("digest") != "sha256":
                out.append(f"muse: pinned as {step.get('kind')!r}/{step.get('digest')!r}, not a sha256 binary")
            if not str(plat.get("url", "")).startswith("https://"):
                out.append(f"muse: {PLATFORM} url is not https")
            if not HEX64.match(str(plat.get("sha256", ""))):
                out.append(f"muse: {PLATFORM} sha256 is not 64 lowercase hex digits")
        else:
            integ = str(step.get("integrity", ""))
            ok = integ.startswith("sha512-")
            if ok:
                try:
                    ok = len(base64.b64decode(integ[7:], validate=True)) == 64
                except ValueError:
                    ok = False
            if step.get("kind") != "npm" or not step.get("package") or not step.get("bin"):
                out.append(f"{h}: not an npm package with a bin")
            if not ok:
                out.append(f"{h}: integrity {integ[:16]!r}... is not sha512-<64 bytes>")
    agy = ((hs.get("antigravity") or {}).get("install") or {}).get("pinned") or []
    names = {s.get("name"): s for s in agy if isinstance(s, dict)}
    for key, name in (("ACP", "agy_acp_server"), ("CLI", "antigravity-cli")):
        s = names.get(name)
        if not s:
            out.append(f"antigravity: no pinned {name}")
            continue
        plat = (s.get("platforms") or {}).get(PLATFORM) or {}
        for field, got in (("VERSION", s.get("version")), ("URL", plat.get("url")), ("SHA512", plat.get("sha512"))):
            if env.get(f"ANTIGRAVITY_{key}_{field}") != got:
                out.append(f"antigravity: ANTIGRAVITY_{key}_{field} is not {name}'s pinned {PLATFORM} {field.lower()}")
        if s.get("digest") != "sha512" or not HEX128.match(str(plat.get("sha512", ""))):
            out.append(f"antigravity: {name} is not pinned by a SHA-512")
    return out


def main(argv):
    if len(argv) == 3 and argv[1] == "--install-lines":
        with open(argv[0]) as f:
            print("\n".join(install_lines(json.load(f), argv[2])))
        return 0
    upstream = None
    if len(argv) == 4 and argv[2] == "--upstream":
        upstream = argv[3]
        argv = argv[:2]
    if len(argv) != 2:
        print("usage: check_harness_pins.py PINS ENV [--upstream FILE] | PINS --install-lines DIR", file=sys.stderr)
        return 2
    try:
        with open(argv[0], "rb") as f:
            raw = f.read()
        pins = json.loads(raw)
        env = read_env(argv[1])
    except (OSError, ValueError) as e:
        print(f"harness pins: cannot read: {e}")
        return 1
    probs = problems(pins, env) if isinstance(pins, dict) else ["not a JSON object"]
    if upstream is not None:
        try:
            with open(upstream, "rb") as f:
                if f.read() != raw:
                    probs.append(f"{argv[0]} differs from {upstream}")
        except OSError as e:
            probs.append(f"cannot read {upstream}: {e}")
    if probs:
        for p in probs:
            print(f"harness pins: {p}")
        return 1
    m = managed(pins)
    print("harness pins: " + ", ".join(f"{h} {p['version']}" for h, p in m.items())
          + f"; antigravity {env['ANTIGRAVITY_ACP_VERSION']}/{env['ANTIGRAVITY_CLI_VERSION']} (= {os.path.basename(argv[1])})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
