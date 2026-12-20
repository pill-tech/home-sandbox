#!/usr/bin/env python3
"""render-zot-config.py: render and validate the zot v2.1.24 pull-through cache config for Home Sandbox v2.

  render-zot-config.py [--out /etc/home-sandbox/zot/config.json] [--zot /usr/local/bin/zot]
  render-zot-config.py --print                      write the JSON to stdout instead
  render-zot-config.py --validate FILE              validate an existing config (exit 1 on any violation)

  --address / --port / --root-dir                    override the defaults (10.200.0.1:5000, /var/lib/home-sandbox-oci/cache)
  --credentials FILE                                 sync credentials (included only if it exists, is 0600 and, when
                                                     run as root, is owned by home-sandbox-oci so zot can read it)
  --allow-loopback                                   tests on a disposable box only: also accept 127.0.0.1

Hard rules the validator enforces (render and --validate alike):
  * listens on the br-sbx bridge address only (10.200.0.0/16): never 0.0.0.0/::, LAN, Tailscale or loopback
  * anonymous clients may only read: accessControl anonymousPolicy == ["read"] on "**", no other policies,
    so a sandbox can never push (cache poisoning) or delete
  * sync: on demand only (no pollInterval), TLS verified, NOT streamed (blocking sync with maxRetries/retryDelay),
    docker2s2 compat
  * storage.rootDirectory is absolute, has no '..' component, is not / or /srv/sandbox, and uses only the
    characters [/A-Za-z0-9_. ~+-]. zot v2.1.24's sync stages each image through a regclient v0.11.7 reference
    ocidir://<rootDirectory>/<repo>/.sync/<uuid>/<repo>:<tag>, and regclient's ocidir path class is exactly that
    set: anything else ('@', ':', '%', '=', ',', '#', non-ASCII...) fails with "invalid path for scheme ocidir"
    and every on-demand pull 404s (Phase 1's @oci-cache as the root did). home-sandbox-oci-cache.service
    bind-mounts /srv/sandbox/@oci-cache onto /var/lib/home-sandbox-oci/cache in its own mount namespace
    (BindPaths=) and zot uses that path.
"""
import argparse
import ipaddress
import json
import os
import posixpath
import pwd
import re
import stat
import subprocess
import sys
from pathlib import PurePosixPath

BRIDGE_NET = ipaddress.ip_network("10.200.0.0/16")
UPSTREAMS = [
    ("https://registry-1.docker.io", "/docker.io"),
    ("https://ghcr.io", "/ghcr.io"),
    ("https://gcr.io", "/gcr.io"),
    ("https://registry.k8s.io", "/registry.k8s.io"),
    ("https://quay.io", "/quay.io"),
]
DEFAULT_CREDS = "/etc/home-sandbox/zot/sync-credentials.json"
# @-free view of /srv/sandbox/@oci-cache inside home-sandbox-oci-cache.service (BindPaths=); see the docstring.
DEFAULT_ROOT = "/var/lib/home-sandbox-oci/cache"
OCI_USER = "home-sandbox-oci"
# regclient v0.11.7 types/ref/ref.go: ocidir path class pathS = [/a-zA-Z0-9_\-. ~\+]+ (see the docstring).
OCIDIR_PATH = re.compile(r"[/A-Za-z0-9_. ~+-]+")


class Bad(Exception):
    pass


def check_address(addr, allow_loopback=False):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        raise Bad(f"http.address {addr!r} is not an IP address")
    if allow_loopback and ip.is_loopback:
        return
    if ip.version != 4 or ip not in BRIDGE_NET or ip in (BRIDGE_NET.network_address, BRIDGE_NET.broadcast_address):
        raise Bad(f"http.address {addr} is not on the br-sbx bridge network {BRIDGE_NET} "
                  "(0.0.0.0, LAN, Tailscale and loopback are refused)")


def check_root_dir(rd):
    if not isinstance(rd, str) or not rd.startswith("/"):
        raise Bad(f"storage.rootDirectory {rd!r} must be an absolute path")
    if ".." in PurePosixPath(rd).parts:
        raise Bad(f"storage.rootDirectory {rd!r} must not contain a '..' component")
    # normpath keeps a leading "//" (POSIX), so collapse leading slashes before comparing.
    if "/" + posixpath.normpath(rd).lstrip("/") in ("/", "/srv/sandbox"):
        raise Bad(f"storage.rootDirectory {rd!r} must not be / or the /srv/sandbox pool itself")
    if not OCIDIR_PATH.fullmatch(rd):
        bad = sorted({c for c in rd if not OCIDIR_PATH.fullmatch(c)})
        raise Bad(f"storage.rootDirectory {rd!r} contains {', '.join(repr(c) for c in bad)}: zot's sync stages images "
                  "through regclient ocidir:// references, whose path allows only [/A-Za-z0-9_. ~+-] "
                  "(\"invalid path for scheme ocidir\", every on-demand pull 404s). Point zot at the @-free bind "
                  f"mount {DEFAULT_ROOT} (home-sandbox-oci-cache.service BindPaths=), not /srv/sandbox/@oci-cache")


def oci_uid():
    try:
        return pwd.getpwnam(OCI_USER).pw_uid
    except KeyError:
        return None


def creds_ok(path, euid=None, owner_uid=None):
    """True when the credentials file exists and is safe to hand to zot. As root (the unit's ExecStartPre),
    it must also be owned by home-sandbox-oci: a root-owned 0600 file passes the mode check but zot, running
    as home-sandbox-oci, could not read it."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(st.st_mode):
        raise Bad(f"{path} is not a regular file")
    if st.st_mode & 0o077:
        raise Bad(f"{path} must be mode 0600 (it holds registry credentials)")
    euid = os.geteuid() if euid is None else euid
    if euid == 0:
        want = oci_uid() if owner_uid is None else owner_uid
        if want is None:
            raise Bad(f"user {OCI_USER} does not exist (run install-zot.sh)")
        if st.st_uid != want:
            raise Bad(f"{path} must be owned by {OCI_USER} (uid {want}), not uid {st.st_uid}: zot runs as {OCI_USER}")
    return True


def render(address="10.200.0.1", port=5000, root_dir=DEFAULT_ROOT, credentials=DEFAULT_CREDS,
           allow_loopback=False):
    check_address(address, allow_loopback)
    sync = {"enable": True, "registries": []}
    if credentials and creds_ok(credentials):
        sync["credentialsFile"] = credentials
    for url, dest in UPSTREAMS:
        sync["registries"].append({
            "urls": [url],
            "onDemand": True,
            "tlsVerify": True,
            # No stream: with stream on, zot v2.1.24 answers the manifest GET at once and syncs in the
            # background, and the config blob containerd asks for ~50 ms later is still a 404 (caught by the
            # docker-in-docker test stage), so every pull fell back to upstream. A blocking on-demand sync finishes the
            # image before the manifest answers, and may retry (zot refuses retries together with stream).
            "stream": False,
            "maxRetries": 3,
            "retryDelay": "5s",
            "manifestCheckInterval": "10m",
            "content": [{"prefix": "**", "destination": dest}],
        })
    cfg = {
        "distSpecVersion": "1.1.1",
        "storage": {
            "rootDirectory": root_dir,
            "dedupe": True,
            "gc": True,
            "gcDelay": "24h",
            "gcInterval": "6h",
        },
        "http": {
            "address": address,
            "port": str(port),
            "compat": ["docker2s2"],
            "accessControl": {"repositories": {"**": {"anonymousPolicy": ["read"]}}},
        },
        "log": {"level": "info"},
        "extensions": {"sync": sync},
    }
    validate(cfg, allow_loopback)
    return cfg


def validate(cfg, allow_loopback=False):
    http = cfg.get("http") or {}
    check_address(str(http.get("address", "")), allow_loopback)
    try:
        port = int(http.get("port", 0))
    except (TypeError, ValueError):
        raise Bad("http.port is not a number")
    if not 0 < port < 65536:
        raise Bad("http.port out of range")
    if http.get("compat") != ["docker2s2"]:
        raise Bad('http.compat must be ["docker2s2"]')
    if "auth" in http:
        raise Bad("http.auth is not used here: sandboxes are anonymous, read-only")
    ac = http.get("accessControl")
    if not isinstance(ac, dict) or set(ac) != {"repositories"}:
        raise Bad("http.accessControl must hold only 'repositories' (no adminPolicy, no groups)")
    repos = ac["repositories"]
    if set(repos) != {"**"}:
        raise Bad('accessControl must have exactly one repository pattern, "**"')
    pol = repos["**"]
    if pol != {"anonymousPolicy": ["read"]}:
        raise Bad('accessControl "**" must be exactly {"anonymousPolicy": ["read"]} (no create/update/delete)')
    st = cfg.get("storage") or {}
    for k, want in (("dedupe", True), ("gc", True)):
        if st.get(k) is not want:
            raise Bad(f"storage.{k} must be {want}")
    check_root_dir(st.get("rootDirectory"))
    sync = ((cfg.get("extensions") or {}).get("sync")) or {}
    if sync.get("enable") is not True:
        raise Bad("extensions.sync.enable must be true")
    regs = sync.get("registries") or []
    if [r.get("urls") for r in regs] != [[u] for u, _ in UPSTREAMS]:
        raise Bad("sync registries must be exactly docker.io, ghcr.io, gcr.io, registry.k8s.io, quay.io")
    for r, (_, dest) in zip(regs, UPSTREAMS):
        if "pollInterval" in r:
            raise Bad(f"{r['urls'][0]}: pollInterval is forbidden (on-demand only)")
        if r.get("stream") is not False:
            raise Bad(f"{r['urls'][0]}: stream must be false (streamed on-demand sync 404s blobs mid-sync)")
        if r.get("maxRetries") != 3 or r.get("retryDelay") != "5s":
            raise Bad(f"{r['urls'][0]}: maxRetries must be 3 and retryDelay 5s")
        if r.get("onDemand") is not True or r.get("tlsVerify") is not True:
            raise Bad(f"{r['urls'][0]}: onDemand and tlsVerify must be true")
        if r.get("content") != [{"prefix": "**", "destination": dest}]:
            raise Bad(f"{r['urls'][0]}: content must map ** to {dest}")


def zot_verify(zot, path):
    if not zot or not os.access(zot, os.X_OK):
        return None
    r = subprocess.run([zot, "verify", path], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        tail = (r.stderr or r.stdout).strip().splitlines()[-3:]
        raise Bad("zot verify failed: " + " | ".join(tail))
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/etc/home-sandbox/zot/config.json")
    ap.add_argument("--print", action="store_true")
    ap.add_argument("--validate")
    ap.add_argument("--address", default="10.200.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--root-dir", default=DEFAULT_ROOT)
    ap.add_argument("--credentials", default=DEFAULT_CREDS)
    ap.add_argument("--zot", default="/usr/local/bin/zot")
    ap.add_argument("--allow-loopback", action="store_true")
    a = ap.parse_args()
    try:
        if a.validate:
            with open(a.validate) as f:
                validate(json.load(f), a.allow_loopback)
            v = zot_verify(a.zot, a.validate)
            print(f"render-zot-config: {a.validate} valid" + (" (zot verify ok)" if v else ""))
            return 0
        cfg = render(a.address, a.port, a.root_dir, a.credentials, a.allow_loopback)
        body = json.dumps(cfg, indent=2) + "\n"
        if a.print:
            sys.stdout.write(body)
            return 0
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        tmp = a.out + ".tmp"
        with open(tmp, "w") as f:
            f.write(body)
        os.chmod(tmp, 0o644)
        zot_verify(a.zot, tmp)
        os.replace(tmp, a.out)
        print(f"render-zot-config: wrote {a.out}")
        return 0
    except Bad as e:
        print(f"render-zot-config: ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
