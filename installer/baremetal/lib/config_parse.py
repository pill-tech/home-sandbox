#!/usr/bin/env python3
"""config_parse.py: validate a bare-metal install config directory (stdlib only).

  config_parse.py --config-dir DIR --emit-env     shell-safe HS_CFG_* lines (for `eval` / `.` in bash)
  config_parse.py --config-dir DIR --json         the validated config as JSON
  config_parse.py --config-dir DIR --check        validate only (exit 0 / 2)

DIR holds:
  host.yaml           required  the install settings (a strict YAML subset, or a JSON object)
  authorized_keys     required  root's SSH public keys on the installed host (one key per line)
  root-password.hash  optional  crypt hash for a console login (mode 0600/0400)
  wg.conf             optional  a wg-quick config for the wireguard-killswitch egress (mode 0600/0400)
  tailscale-authkey   optional  a Tailscale auth key, used once on first boot (mode 0600/0400)
  netplan.yaml        optional  replaces the default "DHCP on every wired port" netplan (mode 0600/0400)
DIR itself must be mode 0700 when any of the optional secret files is present.

host.yaml keys (anything else is refused):
  hostname          RFC 1123 label, default home-sandbox
  disks             1 or 2 /dev paths of whole disks, e.g. [/dev/nvme0n1, /dev/nvme1n1]
  confirm_serials   the disks' serial numbers (same count as disks); without both nothing is ever wiped
  profile           balanced | thread-tier | workstation (default balanced)
  egress_profile    direct-nat | wireguard-killswitch | none (default direct-nat; wireguard-vpn = alias)
  bases             non-empty subset of [base, dev, docker] (default [base, dev])
  tailscale_bind    bool (default false): the API listens on the host's Tailscale address (with admin_cidr, that
                    network must overlap the tailnet's 100.64.0.0/10, else SSH and the API are unreachable)
  oci_cache         bool (default false)
  dnssec            bool (default false)
  subnet            IPv4 CIDR of the sandbox bridge, /16 to /24 (default 10.200.0.0/16), outside the ranges the host
                    installer refuses (0/8, 100.64/10, 127/8, 169.254/16, 192.168/16, 224/3, the egress transit
                    10.201.0.0/30)
  admin_cidr        optional IPv4 CIDR: SSH and the API answer only from it (and loopback)
  release_tag       latest or vX.Y.Z (first boot's install.sh --release-tag)
  release_base_url  an https:// URL (first boot's install.sh --release-base-url)
  offline_dir       an absolute path in the live system holding a release + SHA256SUMS (checked before any wipe)
  reinstall         bool (default false): allow wiping disks that already hold a Home Sandbox install (partition
                    labels hs-esp / hs-root / hs-pool). Without it such disks are refused, so an installer ISO left
                    attached (or picked by a firmware boot-order reset) never erases an installed host.

The YAML subset: `key: scalar`, `key: [a, b]`, `key:` followed by `  - item` lines, `#` comments, quoted
scalars ('...' or "..."), booleans true/false/yes/no. No anchors, no multi-line strings, no nesting.
Every value is refused if it holds a shell metacharacter or whitespace (fail closed). Secrets are never printed.
"""
import argparse
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import stat
import sys

KEYS = ("hostname", "disks", "confirm_serials", "profile", "egress_profile", "bases", "tailscale_bind", "oci_cache",
        "dnssec", "subnet", "admin_cidr", "release_tag", "release_base_url", "offline_dir", "reinstall")
LISTS = {"disks", "confirm_serials", "bases"}
BOOLS = {"tailscale_bind", "oci_cache", "dnssec", "reinstall"}
DEFAULTS = {"hostname": "home-sandbox", "profile": "balanced", "egress_profile": "direct-nat", "bases": ["base", "dev"],
            "tailscale_bind": False, "oci_cache": False, "dnssec": False, "subnet": "10.200.0.0/16", "reinstall": False}
PROFILES = ("balanced", "thread-tier", "workstation")
EGRESS = {"direct-nat": "direct-nat", "wireguard-killswitch": "wireguard-killswitch",
          "wireguard-vpn": "wireguard-killswitch", "none": "none"}
BASES = ("base", "dev", "docker")
SECRETS = ("root-password.hash", "wg.conf", "tailscale-authkey", "netplan.yaml")
SAFE = re.compile(r"^[A-Za-z0-9._:/@+=,-]+$")
HOSTNAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
DISK = re.compile(r"^/dev/[a-z][a-z0-9]*$")
SERIAL = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
# Exactly what installer/host/install.sh accepts (first boot runs it with these values): `latest` or `v<digit>...`.
TAG = re.compile(r"^(latest|v[0-9][A-Za-z0-9.+_-]{0,62})$")
URL = re.compile(r"^https://[A-Za-z0-9._:/@+=,-]+$")
# The subnets installer/host/install.sh refuses (keep the two lists equal; tests/py/test_baremetal_config.py checks).
SUBNET_BLOCKED = ("0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16", "224.0.0.0/3",
                  "10.201.0.0/30")
TAILNET = ipaddress.ip_network("100.64.0.0/10")
SSH_KEY = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|"
                     r"sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( [^\x00-\x1f]*)?$")
CRYPT = re.compile(r"^\$(1|5|6|y|2[aby])\$[./A-Za-z0-9$]{8,}$")
TS_KEY = re.compile(r"^tskey-[A-Za-z0-9_-]{8,}$")


class Bad(Exception):
    pass


def _scalar(raw, where):
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    elif "#" in v:
        v = v.split("#", 1)[0].strip()
    return v


def _strip_comment(line):
    """Drops a `#` comment that is not inside quotes."""
    out, q = [], None
    for c in line:
        if q:
            if c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "#":
            break
        out.append(c)
    if q:
        raise Bad("unterminated quote")
    return "".join(out).rstrip()


def parse_yaml(text, where="host.yaml"):
    """The strict YAML subset described in the module doc: a flat mapping of scalars and scalar lists."""
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError as e:
            raise Bad(f"{where}: not valid JSON ({e.msg})") from None
        if not isinstance(doc, dict):
            raise Bad(f"{where}: the JSON document must be an object")
        return doc
    doc, cur = {}, None
    for n, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise Bad(f"{where}:{n}: tab characters are not allowed")
        try:
            line = _strip_comment(raw)
        except Bad as e:
            raise Bad(f"{where}:{n}: {e}") from None
        if not line.strip():
            continue
        if line.startswith((" ", "-")):
            m = re.match(r"^\s*-\s+(.*)$", line)
            if not m or cur is None:
                raise Bad(f"{where}:{n}: a list item outside a list")
            doc[cur].append(_scalar(m.group(1), where))
            continue
        m = re.match(r"^([a-z_]+):(?:\s+(.*))?$", line)
        if not m:
            raise Bad(f"{where}:{n}: expected `key: value`")
        k, v = m.group(1), (m.group(2) or "").strip()
        if k in doc:
            raise Bad(f"{where}:{n}: {k} given twice")
        cur = None
        if v == "":
            doc[k] = []
            cur = k
        elif v.startswith("["):
            if not v.endswith("]"):
                raise Bad(f"{where}:{n}: unterminated [list]")
            inner = v[1:-1].strip()
            doc[k] = [_scalar(x, where) for x in inner.split(",")] if inner else []
        elif v[0] in "{&*|>!%@`":
            raise Bad(f"{where}:{n}: unsupported YAML syntax")
        else:
            doc[k] = _scalar(v, where)
    return doc


def _bool(k, v):
    if isinstance(v, bool):
        return v
    s = str(v).lower()
    if s in ("true", "yes", "on"):
        return True
    if s in ("false", "no", "off"):
        return False
    raise Bad(f"{k}: expected true or false")


def _safe(k, v):
    if not isinstance(v, str) or not SAFE.match(v):
        raise Bad(f"{k}: empty value, whitespace or a shell metacharacter (refused)")
    return v


def validate(doc):
    unknown = sorted(set(doc) - set(KEYS))
    if unknown:
        raise Bad(f"host.yaml: unknown key(s): {', '.join(unknown)}")
    cfg = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    for k, v in doc.items():
        if k in LISTS:
            if isinstance(v, str):
                v = [v]
            if not isinstance(v, list):
                raise Bad(f"{k}: expected a list")
            cfg[k] = [_safe(k, str(x)) for x in v]
        elif k in BOOLS:
            cfg[k] = _bool(k, v)
        else:
            if isinstance(v, (list, dict, bool)) or v is None:
                raise Bad(f"{k}: expected a single value")
            cfg[k] = _safe(k, str(v))
    if not HOSTNAME.match(cfg["hostname"]):
        raise Bad("hostname: must match ^[a-z0-9][a-z0-9-]{0,62}$")
    disks, serials = cfg.get("disks", []), cfg.get("confirm_serials", [])
    if disks or serials:
        if not 1 <= len(disks) <= 2:
            raise Bad("disks: name 1 or 2 whole disks")
        for d in disks:
            if not DISK.match(d):
                raise Bad(f"disks: {d!r} is not a whole-disk /dev path")
        if len(set(disks)) != len(disks):
            raise Bad("disks: a disk is named twice")
        if len(serials) != len(disks):
            raise Bad("confirm_serials: one serial per disk is required")
        for s in serials:
            if not SERIAL.match(s):
                raise Bad("confirm_serials: a serial is empty or has unexpected characters")
        if len(set(serials)) != len(serials):
            raise Bad("confirm_serials: a serial is given twice")
    cfg["disks"], cfg["confirm_serials"] = disks, serials
    if cfg["profile"] not in PROFILES:
        raise Bad(f"profile: one of {', '.join(PROFILES)}")
    if cfg["egress_profile"] not in EGRESS:
        raise Bad("egress_profile: direct-nat, wireguard-killswitch (wireguard-vpn) or none")
    cfg["egress_profile"] = EGRESS[cfg["egress_profile"]]
    # Refused here, before any disk is touched, exactly as the first boot's installer/host/install.sh would refuse them.
    if cfg["oci_cache"]:
        raise Bad("oci_cache: not available in this release (the host installer carries no OCI cache yet)")
    if cfg["dnssec"] and cfg["egress_profile"] != "wireguard-killswitch":
        raise Bad("dnssec: only with egress_profile wireguard-killswitch (the resolver runs in its netns)")
    if not cfg["bases"] or any(b not in BASES for b in cfg["bases"]) or len(set(cfg["bases"])) != len(cfg["bases"]):
        raise Bad("bases: a non-empty subset of base, dev, docker")
    for k in ("subnet", "admin_cidr"):
        if k not in cfg:
            continue
        try:
            net = ipaddress.ip_network(cfg[k], strict=True)
        except ValueError:
            raise Bad(f"{k}: not an IPv4 network in CIDR form") from None
        if net.version != 4:
            raise Bad(f"{k}: IPv4 only")
        if k == "subnet":
            if not 16 <= net.prefixlen <= 24:
                raise Bad(f"subnet: {net} must be an IPv4 network of /16 to /24")
            for b in SUBNET_BLOCKED:
                if net.overlaps(ipaddress.ip_network(b)):
                    raise Bad(f"subnet: overlaps {b} (LAN, tailnet, loopback, link-local, multicast or the egress transit)")
        if k == "admin_cidr" and cfg["tailscale_bind"] and not net.overlaps(TAILNET):
            raise Bad(f"admin_cidr: {net} does not overlap the tailnet {TAILNET}: with tailscale_bind the API listens "
                      "on the Tailscale address, which admin_cidr would make unreachable")
    if "release_tag" in cfg and not TAG.match(cfg["release_tag"]):
        raise Bad("release_tag: latest or vX.Y.Z (letters, digits, '.', '+', '_' and '-')")
    if "release_base_url" in cfg and not URL.match(cfg["release_base_url"]):
        raise Bad("release_base_url: an https:// URL")
    if "offline_dir" in cfg and not cfg["offline_dir"].startswith("/"):
        raise Bad("offline_dir: an absolute path")
    return cfg


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def _regular(path, name):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise Bad(f"{name}: not a regular file")


def sbx_render():
    """host/netns/sbx_render.py, for its wg-quick parser: $HS_SBX_RENDER, the repo / ISO layout, or installed."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    for c in (os.environ.get("HS_SBX_RENDER"), os.path.join(root, "host", "netns", "sbx_render.py"),
              "/home-sandbox/host/netns/sbx_render.py", "/usr/local/lib/home-sandbox/sbx_render.py"):
        if c and os.path.isfile(c):
            spec = importlib.util.spec_from_file_location("hs_sbx_render", c)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise Bad("wg.conf: cannot find sbx_render.py to validate it (set HS_SBX_RENDER)")


def check_companions(d, cfg):
    files = {}
    ak = os.path.join(d, "authorized_keys")
    if not os.path.exists(ak):
        raise Bad("authorized_keys: required (root would be locked out)")
    _regular(ak, "authorized_keys")
    keys = 0
    with open(ak, encoding="utf-8", errors="replace") as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not SSH_KEY.match(line):
                raise Bad(f"authorized_keys:{n}: not an SSH public key")
            keys += 1
    if not keys:
        raise Bad("authorized_keys: no key in it")
    files["authorized_keys"] = ak
    present = [s for s in SECRETS if os.path.lexists(os.path.join(d, s))]
    if present and _mode(d) != 0o700:
        raise Bad(f"{d}: mode {_mode(d):04o}; must be 0700 when it holds secrets")
    for s in present:
        p = os.path.join(d, s)
        _regular(p, s)
        if _mode(p) not in (0o600, 0o400):
            raise Bad(f"{s}: mode {_mode(p):04o}; secrets must be 0600 or 0400")
        with open(p, encoding="utf-8", errors="replace") as f:
            body = f.read()
        if not body.strip():
            raise Bad(f"{s}: empty")
        if s == "root-password.hash" and not CRYPT.match(body.strip()):
            raise Bad("root-password.hash: not a crypt(3) hash")
        if s == "tailscale-authkey" and not TS_KEY.match(body.strip()):
            raise Bad("tailscale-authkey: not a Tailscale auth key")
        if s == "wg.conf":
            mod = sbx_render()
            try:
                mod.parse_wg_quick(body)
            except Exception as e:  # sbx_render.Bad or a ValueError from ipaddress
                raise Bad(f"wg.conf: {e}") from None
        files[s] = p
    if cfg["egress_profile"] == "wireguard-killswitch" and "wg.conf" not in files:
        raise Bad("egress_profile wireguard-killswitch needs wg.conf in the config directory")
    if "wg.conf" in files and cfg["egress_profile"] != "wireguard-killswitch":
        raise Bad("wg.conf given but egress_profile is not wireguard-killswitch")
    if cfg["tailscale_bind"] and "tailscale-authkey" not in files:
        raise Bad("tailscale_bind needs tailscale-authkey in the config directory")
    return files


def load(d):
    if not os.path.isdir(d):
        raise Bad(f"{d}: not a directory")
    hy = os.path.join(d, "host.yaml")
    if not os.path.isfile(hy):
        raise Bad("host.yaml: missing")
    with open(hy, encoding="utf-8") as f:
        cfg = validate(parse_yaml(f.read()))
    cfg["files"] = check_companions(d, cfg)
    cfg["config_dir"] = os.path.abspath(d)
    return cfg


def emit_env(cfg):
    out = []
    for k in KEYS:
        if k not in cfg:
            continue
        v = cfg[k]
        if isinstance(v, bool):
            v = "1" if v else "0"
        elif isinstance(v, list):
            v = ",".join(v)
        out.append(f"HS_CFG_{k.upper()}={shlex.quote(v)}")
    out.append(f"HS_CFG_DIR={shlex.quote(cfg['config_dir'])}")
    for s in ("authorized_keys",) + SECRETS:
        flag = s.upper().replace("-", "_").replace(".", "_")
        out.append(f"HS_CFG_HAS_{flag}={'1' if s in cfg['files'] else '0'}")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config-dir", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--emit-env", action="store_true")
    g.add_argument("--json", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    try:
        cfg = load(a.config_dir)
    except (Bad, OSError, UnicodeDecodeError) as e:
        print(f"config_parse: {e}", file=sys.stderr)
        return 2
    if a.emit_env:
        sys.stdout.write(emit_env(cfg))
    elif a.json:
        doc = {k: v for k, v in cfg.items() if k != "files"}
        doc["files"] = sorted(cfg["files"])
        print(json.dumps(doc, indent=1, sort_keys=True))
    else:
        print(f"config_parse: {a.config_dir} ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
