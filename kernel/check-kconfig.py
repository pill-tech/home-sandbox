#!/usr/bin/env python3
"""check-kconfig.py [--fragment FILE] (.config | --self-test)

Fails (exit 1) unless every required symbol is built in (=y) in the given kernel .config: not =m, not
"# CONFIG_X is not set", not absent. Required = every CONFIG_X=y line of the fragment PLUS the fixed list
below (SPEC: the kernel's required feature list; so dropping a line from the fragment cannot pass silently).
--self-test only checks that the fragment covers the spec list.
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The required feature list, verbatim symbol names (see ALIAS for the two that Kconfig spells differently).
SPEC = """
KVM_GUEST VIRTIO_BLK VIRTIO_NET VIRTIO_VSOCKETS VIRTIO_BALLOON HW_RANDOM_VIRTIO VIRTIO_MMIO
VIRTIO_MMIO_CMDLINE_DEVICES SERIAL_8250_CONSOLE PTP_KVM ACPI PCI
OVERLAY_FS CGROUPS MEMCG CGROUP_PIDS CGROUP_CPUACCT CGROUP_SCHED CFS_BANDWIDTH CGROUP_FREEZER CGROUP_DEVICE
CGROUP_BPF NAMESPACES UTS_NS IPC_NS PID_NS NET_NS USER_NS CGROUP_NS SECCOMP SECCOMP_FILTER KEYS POSIX_MQUEUE
BPF_SYSCALL BRIDGE BRIDGE_NETFILTER VETH DUMMY MACVLAN IPVLAN VXLAN NETFILTER NETFILTER_ADVANCED NF_CONNTRACK
NF_NAT NF_TABLES NF_TABLES_INET NF_TABLES_IPV4 NFT_NAT NFT_MASQ NFT_CT NFT_COMPAT IP_NF_IPTABLES IP_NF_FILTER
IP_NF_NAT IP_NF_TARGET_MASQUERADE NETFILTER_XT_MATCH_ADDRTYPE NETFILTER_XT_MATCH_CONNTRACK
NETFILTER_XT_MATCH_COMMENT NETFILTER_XT_TARGET_MASQUERADE BLK_DEV_DM DM_THIN_PROVISIONING BLK_DEV_LOOP
EROFS_FS EROFS_FS_ZIP EROFS_FS_ZIP_ZSTD EROFS_FS_ZIP_LZMA EXT4_FS TMPFS TMPFS_POSIX_ACL TMPFS_XATTR
INIT_ON_FREE_DEFAULT_ON
""".split()
# Spec names that are not Kconfig symbols in 6.18: PTP_KVM is PTP_1588_CLOCK_KVM; CGROUP_NS was removed in
# 2.6.39 and cgroup namespaces are built whenever CGROUPS=y (kernel/cgroup/Makefile builds namespace.o with it).
ALIAS = {"PTP_KVM": "PTP_1588_CLOCK_KVM", "CGROUP_NS": "CGROUPS"}
# Required since Phase 5a: home-sandboxd's SBX_BALLOON_FREE_PAGE_REPORTING asks the virtio-balloon for free page
# reporting, which the guest driver only offers with PAGE_REPORTING (VIRTIO_BALLOON selects it in 6.18; this keeps a
# fragment or base-config change from dropping it silently).
# Phase 5f: the balloon statistics home-sandboxd's page-cache reclaim reads (`oom_kill`, `alloc_stall`, faults) are vm
# event counters; without VM_EVENT_COUNTERS they silently read 0 and the controller's OOM / stall guards go blind.
PHASE5 = ["PAGE_REPORTING", "VM_EVENT_COUNTERS"]
# sbx-init mounts binfmt_misc for multi-arch Docker emulation and skips it silently on a kernel without it.
GUEST_INIT = ["BINFMT_MISC"]


def spec_symbols():
    return [ALIAS.get(s, s) for s in SPEC] + PHASE5 + GUEST_INIT


def fragment_symbols(path):
    out = []
    with open(path) as f:
        for line in f:
            m = re.match(r"^CONFIG_([A-Z0-9_]+)=y\s*$", line)
            if m:
                out.append(m.group(1))
    return out


def parse_config(path):
    cfg = {}
    with open(path) as f:
        for line in f:
            m = re.match(r"^CONFIG_([A-Z0-9_]+)=(.*)$", line.strip())
            if m:
                cfg[m.group(1)] = m.group(2)
                continue
            m = re.match(r"^# CONFIG_([A-Z0-9_]+) is not set$", line.strip())
            if m:
                cfg[m.group(1)] = "n"
    return cfg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config", nargs="?")
    ap.add_argument("--fragment", default=os.path.join(HERE, "docker-sandbox.fragment.config"))
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    frag = fragment_symbols(a.fragment)
    missing_in_fragment = [s for s in spec_symbols() if s not in frag]
    if missing_in_fragment:
        print("check-kconfig: fragment lacks spec symbols: " + " ".join(missing_in_fragment))
        return 1
    if a.self_test:
        print(f"check-kconfig: fragment covers all {len(spec_symbols())} spec symbols ({len(frag)} =y lines)")
        return 0
    if not a.config:
        ap.error("give a .config or --self-test")
    cfg = parse_config(a.config)
    required = sorted(set(frag) | set(spec_symbols()))
    bad = []
    for s in required:
        v = cfg.get(s)
        if v != "y":
            bad.append(f"CONFIG_{s}={'absent' if v is None else ('not set' if v == 'n' else v)}")
    if bad:
        for b in bad:
            print(f"check-kconfig: FAIL {b}")
        print(f"check-kconfig: {len(bad)} of {len(required)} required symbols are not built in")
        return 1
    print(f"check-kconfig: all {len(required)} required symbols are =y")
    return 0


if __name__ == "__main__":
    sys.exit(main())
