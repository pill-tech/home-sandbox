#!/usr/bin/env python3
"""unit_lint.py UNIT_DIR REPO_ROOT: syntax and reference checks for the Home Sandbox systemd units.

Checks: INI structure, known sections and keys, absolute Exec* paths, every /usr/local/... binary a unit runs is laid
down by one of the tree's installers, every home-sandbox-* unit a unit refers to exists, every timer has its service,
every socket its service and a Listen*= line, every unit that host/provision-host.sh enables (when the tree has it)
has an [Install] section. Templates (NAME.service.in, NAME.socket.in, rendered by installer/host/install.sh) are
linted as NAME.service / NAME.socket: a placeholder that opens a line (@REQUIRES_MOUNTS@) renders to a whole line or
nothing, so it is dropped. Exit 1 on any problem.

What counts as installed (no hand-kept list of names): host/sbin/* (provision-host.sh lays them down), every
/usr/local/{bin,sbin}/NAME path an installer script names, every $BIN/NAME or $SBIN/NAME it writes, and, when
installer/host/install.sh is present (it installs a release's bin/* into /usr/local/bin), every bin target of the
Rust workspace.
"""
import os
import re
import sys

SECTIONS = {
    "Unit": {"Description", "Documentation", "After", "Before", "Wants", "Requires", "Requisite", "BindsTo",
             "PartOf", "Conflicts", "DefaultDependencies", "ConditionPathExists", "ConditionPathIsMountPoint",
             "ConditionVirtualization", "StartLimitIntervalSec", "StartLimitBurst", "RequiresMountsFor"},
    "Service": {"Type", "RemainAfterExit", "ExecCondition", "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost",
                "ExecReload", "Restart", "RestartSec", "RestartSteps", "RestartMaxDelaySec", "OOMPolicy", "KillMode", "TimeoutStartSec", "TimeoutStopSec", "LimitNOFILE",
                "NetworkNamespacePath", "DynamicUser", "NoNewPrivileges", "ProtectHome", "ProtectSystem", "RuntimeDirectory",
                "RuntimeDirectoryMode", "RuntimeDirectoryPreserve", "StateDirectory", "StateDirectoryMode",
                "Environment", "EnvironmentFile", "User", "Group", "Nice", "CPUWeight", "CapabilityBoundingSet",
                "AmbientCapabilities", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules",
                "ProtectControlGroups", "RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute",
                "RestrictAddressFamilies", "SystemCallFilter", "ReadWritePaths", "BindPaths", "MemoryMax",
                "TasksMax", "Delegate", "IPAddressDeny", "IPAddressAllow", "LogRateLimitIntervalSec", "LogRateLimitBurst", "LogLevelMax",
                "StandardOutput", "StandardError"},
    "Socket": {"ListenStream", "BindToDevice", "Accept", "NoDelay", "KeepAlive", "Backlog", "FreeBind", "Service",
               "IPAddressDeny", "IPAddressAllow"},
    "Timer": {"OnBootSec", "OnUnitActiveSec", "OnCalendar", "AccuracySec", "RandomizedDelaySec", "Persistent", "Unit"},
    "Install": {"WantedBy", "RequiredBy", "Also", "Alias"},
}
NO = {"", "no", "n", "false", "f", "off", "0"}  # what systemd reads as false (an empty value: the default)
POOL_UNITS = ("home-sandbox-oci-", "home-sandboxd")
EXEC = re.compile(r"^Exec(Condition|Start|StartPre|StartPost|Stop|StopPost|Reload)$")
REFS = {"After", "Before", "Wants", "Requires", "Requisite", "BindsTo", "PartOf", "Unit", "Also"}


def parse(path, errors, template=False):
    sections, cur = {}, None
    with open(path) as f:
        for n, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if template:
                # A placeholder opening a line renders to a whole line or nothing (install.sh's @REQUIRES_MOUNTS@:
                # RequiresMountsFor= when the pool is a mount point).
                m = re.match(r"^@([A-Z_]+)@", line)
                if m:
                    if m.group(1) == "REQUIRES_MOUNTS":
                        sections["_requires_mounts_placeholder"] = [(n, "", "")]
                    line = line[m.end():]
            s = line.strip()
            if not s or s.startswith(("#", ";")):
                continue
            m = re.match(r"^\[([A-Za-z]+)\]$", s)
            if m:
                cur = m.group(1)
                if cur not in SECTIONS:
                    errors.append(f"{path}:{n}: unknown section [{cur}]")
                sections.setdefault(cur, [])
                continue
            if cur is None:
                errors.append(f"{path}:{n}: key outside a section")
                continue
            if "=" not in s:
                errors.append(f"{path}:{n}: not key=value")
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            if cur in SECTIONS and k not in SECTIONS[cur]:
                errors.append(f"{path}:{n}: unknown key {k} in [{cur}]")
            if line != line.rstrip():
                errors.append(f"{path}:{n}: trailing whitespace")
            sections[cur].append((n, k, v.strip()))
    return sections


# The tree's installer scripts (those present are read).
INSTALLER_SCRIPTS = ("host/provision-host.sh", "host/install-firecracker.sh", "host/oci-cache/install-zot.sh",
                     "host/install-endpoint-tls.sh", "installer/host/install.sh",
                     "installer/baremetal/wipe-and-install.sh", "installer/baremetal/lib/common.sh")
INSTALLER_GLOBS = ("host/install-",)  # every other host/install-*.sh too
LOCAL_PATH = re.compile(r"/usr/local/(s?bin)/([A-Za-z0-9][A-Za-z0-9._+-]*)")
VAR_PATH = re.compile(r"\$\{?(S?BIN)\}?/([A-Za-z0-9][A-Za-z0-9._+-]*)")


def workspace_bins(repo):
    """Bin target names of orchestrator/crates/*: each [[bin]] name, else the package of a src/main.rs."""
    out = set()
    crates = os.path.join(repo, "orchestrator", "crates")
    if not os.path.isdir(crates):
        return out
    for c in sorted(os.listdir(crates)):
        toml = os.path.join(crates, c, "Cargo.toml")
        if not os.path.isfile(toml):
            continue
        with open(toml) as f:
            text = f.read()
        bins = re.findall(r'^\[\[bin\]\]\s*\nname\s*=\s*"([^"]+)"', text, re.M)
        if not bins and os.path.exists(os.path.join(crates, c, "src", "main.rs")):
            m = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', text, re.M | re.S)
            bins = [m.group(1)] if m else []
        out.update(bins)
    return out


def installer_scripts(repo):
    found = [s for s in INSTALLER_SCRIPTS if os.path.isfile(os.path.join(repo, s))]
    hd = os.path.join(repo, "host")
    if os.path.isdir(hd):
        for f in sorted(os.listdir(hd)):
            rel = "host/" + f
            if rel.startswith(INSTALLER_GLOBS) and rel.endswith(".sh") and rel not in found:
                found.append(rel)
    return found


def installed_binaries(repo):
    out = set()
    sbin = os.path.join(repo, "host", "sbin")
    if os.path.isdir(sbin):
        for f in os.listdir(sbin):
            out.add("/usr/local/sbin/" + f)
    for script in installer_scripts(repo):
        with open(os.path.join(repo, script)) as f:
            body = f.read()
        for d, name in LOCAL_PATH.findall(body) + VAR_PATH.findall(body):
            out.add(f"/usr/local/{d.lower()}/{name}")
    if os.path.isfile(os.path.join(repo, "installer", "host", "install.sh")):
        out |= {"/usr/local/bin/" + b for b in workspace_bins(repo)}
    return out


def unit_name(fname):
    return fname[:-3] if fname.endswith(".in") else fname


def main(unit_dir, repo):
    errors = []
    files = sorted(f for f in os.listdir(unit_dir)
                   if unit_name(f).endswith((".service", ".timer", ".socket")) and os.path.isfile(os.path.join(unit_dir, f)))
    names = {unit_name(f) for f in files}
    bins = installed_binaries(repo)
    prov_path = os.path.join(repo, "host", "provision-host.sh")
    enabled = set()
    # provision-host.sh enables units of host/systemd (the units it installs); other unit dirs have their own installer.
    same = os.path.realpath(unit_dir) == os.path.realpath(os.path.join(repo, "host", "systemd"))
    if same and os.path.isfile(prov_path):
        with open(prov_path) as f:
            prov = f.read()
        enabled = set(re.findall(r"^\s+(home-sandbox-[a-z0-9-]+\.(?:service|timer|socket))\s*$", prov, re.M))
    units = []
    for fname in files:
        u = unit_name(fname)
        units.append(u)
        path = os.path.join(unit_dir, fname)
        secs = parse(path, errors, template=fname.endswith(".in"))
        if "Unit" not in secs or not any(k == "Description" for _, k, _ in secs["Unit"]):
            errors.append(f"{path}: missing [Unit] Description")
        if u.endswith(".service"):
            svc = secs.get("Service", [])
            if not any(k == "ExecStart" for _, k, _ in svc):
                errors.append(f"{path}: no ExecStart")
            for n, k, v in svc:
                if EXEC.match(k):
                    # Exec prefixes: - (ignore failure), @ (argv0), : (no env expansion), + (full privileges),
                    # ! / !! (privileges without User= switch).
                    cmd = v.lstrip("-@:+!").split()[0] if v.strip() else ""
                    if not cmd.startswith("/"):
                        errors.append(f"{path}:{n}: {k} must use an absolute path")
                    elif cmd.startswith("/usr/local/") and cmd not in bins:
                        errors.append(f"{path}:{n}: {cmd} is not installed by provision-host.sh or any installer")
            types = [v for _, k, v in svc if k == "Type"]
            if types == ["oneshot"] and any(k == "Restart" and v == "always" for _, k, v in svc):
                errors.append(f"{path}: Type=oneshot cannot use Restart=always")
        # Each VMM gets its own limited cgroup inside the unit's delegated subtree (home-sandboxd's cgroup.rs).
        if u == "home-sandboxd.service":
            got = {c for _, k, v in secs.get("Service", []) if k == "Delegate" for c in v.split()}
            if got != {"cpu", "memory", "io", "pids"}:
                errors.append(f"{path}: must set Delegate=cpu memory io pids")
        # A delegated subtree is there to be written to; ProtectControlGroups= makes all of cgroupfs read-only.
        if u.endswith(".service") and any(k == "Delegate" and v.lower() not in NO for _, k, v in secs.get("Service", [])):
            for n, k, v in secs["Service"]:
                if k == "ProtectControlGroups" and v.lower() not in NO:
                    errors.append(f"{path}:{n}: ProtectControlGroups={v} makes the delegated cgroups (Delegate=) read-only")
        if u.endswith(".timer"):
            target = next((v for _, k, v in secs.get("Timer", []) if k == "Unit"), u[:-6] + ".service")
            if target not in names:
                errors.append(f"{path}: timer unit {target} does not exist")
        if u.endswith(".socket"):
            target = next((v for _, k, v in secs.get("Socket", []) if k == "Service"), u[:-7] + ".service")
            if target not in names:
                errors.append(f"{path}: socket service {target} does not exist")
            if not any(k.startswith("Listen") for _, k, _ in secs.get("Socket", [])):
                errors.append(f"{path}: no Listen*= in [Socket]")
        for sec in secs.values():
            for n, k, v in sec:
                if k in REFS:
                    for ref in v.split():
                        if ref.startswith("home-sandbox-") and ref not in names:
                            errors.append(f"{path}:{n}: refers to missing unit {ref}")
        # Units that live on the Btrfs pool.
        if u.startswith(POOL_UNITS) and u.endswith(".service") and not secs.get("_requires_mounts_placeholder"):
            if not any(k == "RequiresMountsFor" and "/srv/sandbox" in v.split() for _n, k, v in secs.get("Unit", [])):
                errors.append(f"{path}: must set RequiresMountsFor=/srv/sandbox")
        if u in enabled and "Install" not in secs:
            errors.append(f"{path}: enabled by provision-host.sh but has no [Install] section")
    for u in enabled:
        if u not in names:
            errors.append(f"provision-host.sh enables {u}, which does not exist")
    for e in errors:
        print(f"unit-lint: {e}")
    print(f"unit-lint: {len(units)} units, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
