# pill-agent (optional Pill add-on pack, outside the open-source core): the generic `dev` base + what a Pill sandboxed
# thread runs, laid out exactly as guest/bases/generic.Dockerfile lays it out for the site bases: pill-node and
# pill-shim (PILL_VERSION of guest/packs/pill/versions-pill.env; nothing else of the release), Pill's six managed CLI harnesses in
# /opt/pill-harnesses/managed (installed by that pill-node as Pill pins them), the IS_SANDBOX=1 claude wrapper,
# Antigravity's two adapters in /opt/pill-harnesses/adapters and the reserved sandbox-server port 41932 in
# /etc/sysctl.d. Built by guest/packs/pill/build-pill-pack.sh on home-sandbox/oss-dev (and, as the layer under
# pill-rust, on home-sandbox/oss-docker); every pinned download arrives in dl/, already checked by that script. The
# base's Docker autostart choice is kept as it is (dev: no-docker-autostart stays; docker: none).
ARG BASE=home-sandbox/oss-dev
FROM ${BASE}
ARG PILL_VERSION
ARG CLAUDE_CODE_VERSION
ARG CODEX_VERSION
ARG CODEX_SECURITY_VERSION
ARG OPENCODE_VERSION
ARG PI_CODING_AGENT_VERSION
ARG MUSE_VERSION
ARG ANTIGRAVITY_ACP_VERSION
ARG ANTIGRAVITY_ACP_SHA512
ARG ANTIGRAVITY_CLI_VERSION
ARG ANTIGRAVITY_CLI_SHA512
ENV DEBIAN_FRONTEND=noninteractive
# The Pill sandbox server's port, kept out of the ephemeral range from boot (sbx-init Stage 2 applies /etc/sysctl.d).
COPY 90-home-sandbox-ports.conf /etc/sysctl.d/90-home-sandbox-ports.conf
RUN chown root:root /etc/sysctl.d/90-home-sandbox-ports.conf && chmod 0644 /etc/sysctl.d/90-home-sandbox-ports.conf \
 && grep -qx 'net.ipv4.ip_local_reserved_ports = 41932' /etc/sysctl.d/90-home-sandbox-ports.conf
# Pill's sandbox runtime: pill-node and pill-shim from the release archive, nothing else of it (no app/, pill-hub,
# libkrun, channel plugins or cua/). pill-node --version is checked the way Pill's warm-base staging checks it, and
# the sandbox server really starts: on loopback with a throwaway secret, /healthz (asked by python3, so no fetcher
# enters a base Dockerfile) must say `sandbox-server` mode
# (`sandbox-server --help` is not an option of this release: it exits 1). What it wrote (/root/.pill: a device id,
# IPC tokens, its stores) is removed, so no two sandboxes share them.
COPY dl/pill.tar.gz /tmp/dl/
RUN mkdir -p /tmp/x/pill \
 && tar -C /tmp/x/pill -xzf /tmp/dl/pill.tar.gz \
 && for b in pill-node pill-shim; do \
      f=$(find /tmp/x/pill -name "$b" -type f | head -1) \
      && [ -n "$f" ] && install -o root -g root -m 0755 "$f" "/usr/local/bin/$b" || exit 1; \
    done \
 && rm -rf /tmp/dl /tmp/x \
 && v=$(pill-node --version) \
 && case " $v " in *" ${PILL_VERSION} "* | *" ${PILL_VERSION}+"*) ;; *) echo "pill-node is '$v', not ${PILL_VERSION}" >&2; exit 1 ;; esac \
 && if ldd /usr/local/bin/pill-node | grep -q 'not found'; then ldd /usr/local/bin/pill-node >&2; exit 1; fi \
 && test -x /usr/local/bin/pill-shim \
 && s=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n') \
 && { PILL_SANDBOX_SECRET=$s pill-node sandbox-server --listen 127.0.0.1:41931 >/tmp/ss.log 2>&1 & p=$!; } \
 && up= && for i in $(seq 100); do \
      python3 -c 'import json, sys, urllib.request as u; sys.exit(json.load(u.urlopen("http://127.0.0.1:41931/healthz", timeout=1)).get("mode") != "sandbox-server")' \
        2>/dev/null && up=1 && break; sleep 0.1; \
    done \
 && { kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; } \
 && if [ -z "$up" ]; then cat /tmp/ss.log >&2; exit 1; fi \
 && ! grep -qF "$s" /tmp/ss.log \
 && rm -rf /tmp/ss.log /root/.pill
# .27: Pill's six managed CLI harnesses (Claude Code, Codex, Codex Security, OpenCode, Pi, Muse Code), installed by the
# release's own `pill-node install-harness <h> --dir /opt/pill-harnesses/managed` (the folder Pill's sandbox server
# links from at its start, node harness_install.rs SYSTEM_HARNESSES_DIR, and the one Pill's warm-base STAGING installs
# into): each pinned in the release's embedded pill/packaging/harness-pins.json (host/pill-harness-pins.json), its
# top-level npm tarball's sha512 (or Muse's binary's sha256) checked before anything is kept (the tarball's own
# dependencies are resolved from the registry, unpinned, and their install scripts run as root, pi's excepted: see
# the header), staged in .tmp-* and renamed into <h>/<version> with its .pill-install-ok (the digest) last, then
# `<wrapper> --version` run before bin/<bin> is put.
# - PATH is exactly sbx-guest-agent's BASE_PATH and sbx-init's: pill-node finds /usr/local/bin/npm first, so each
#   bin/<bin> wrapper names /usr/local/bin/node, byte for byte what the same pill-node writes when STAGING (or a thread)
#   runs install-harness in a VM. It then finds every install complete and its wrapper already right: nothing is
#   fetched or rewritten, nothing copied up into the VM's overlay upper.
# - Owned by root and not group- or world-writable (links aside: a symlink's own mode is 0777), as Pill's sandbox
#   server links in only an install others may not write (sandbox_server.rs link_system_harnesses / others_may_write).
# - Phase 4d: /usr/local/bin/{codex,codex-security,opencode,pi,muse} are links to the managed wrappers; claude is a
#   0755 root:root wrapper that exports IS_SANDBOX=1 and execs the managed one (pill-node's sandbox server sets
#   IS_SANDBOX=1 itself since .27, main.rs; a direct exec or a root shell does not). Proven offline here, as uid 0
#   under env -i: the managed binary hits Claude Code's root guard (negative control), the wrapper gets past it to
#   `-p`'s missing-input error (no network or login needed). Each harness reports its pinned version.
# - Then pill-node takes the bake as it is: every harness `already installed`. What the installs, their --version
#   runs and the probes leave in /root and /tmp is removed (build-bases.sh's verify allowlists /root).
RUN M=/opt/pill-harnesses/managed \
 && [ ! -e "$M" ] \
 && install -d -o root -g root -m 0755 /opt/pill-harnesses "$M" \
 && export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
 && for x in claude-code codex codex-security opencode pi muse; do \
      pill-node install-harness "$x" --dir "$M" || exit 1; \
    done \
 && chown -R root:root "$M" \
 && chmod -R go-w "$M" \
 && [ -z "$(find "$M" ! -type l \( -perm /022 -o ! -user root -o ! -group root \) -print -quit)" ] \
 && [ "$(LC_ALL=C ls -A "$M" | tr '\n' ' ')" = "bin claude-code codex codex-security muse opencode pi " ] \
 && [ -z "$(find "$M" -maxdepth 3 \( -name '.tmp-*' -o -name '.link-*' -o -name '.verify-*' \) -print -quit)" ] \
 && said=$(for x in claude-code codex codex-security opencode pi muse; do pill-node install-harness "$x" --dir "$M" || exit 1; done) \
 && [ "$(printf '%s\n' "$said" | grep -c "^[a-z-]* [^ ]* already installed in $M/")" = 6 ] \
 && for b in codex codex-security opencode pi muse; do \
      [ -f "$M/bin/$b" ] && [ -x "$M/bin/$b" ] && ln -sf "$M/bin/$b" "/usr/local/bin/$b" || exit 1; \
    done \
 && [ -f "$M/bin/claude" ] && [ -x "$M/bin/claude" ] \
 && printf '%s\n' '#!/bin/sh' 'export IS_SANDBOX=1' 'exec /opt/pill-harnesses/managed/bin/claude "$@"' >/usr/local/bin/.claude.new \
 && chown root:root /usr/local/bin/.claude.new && chmod 0755 /usr/local/bin/.claude.new \
 && mv -f /usr/local/bin/.claude.new /usr/local/bin/claude \
 && sh -n /usr/local/bin/claude \
 && rm -rf /root/.npm /root/.config /root/.local /root/.claude* /root/.codex* /root/.pi /root/.gemini /root/.opencode \
      /root/.muse* /root/.pill /tmp/* /tmp/.[!.]* \
 && find /root/.cache -mindepth 1 -maxdepth 1 ! -name node -exec rm -rf {} + \
 && [ "$(id -u)" = 0 ] && mkdir -m 0700 /tmp/hv && cd /tmp/hv \
 && export HOME=/tmp/hv MUSE_NO_AUTO_UPDATE=1 OPENCODE_DISABLE_AUTOUPDATE=1 DISABLE_AUTOUPDATER=1 DO_NOT_TRACK=1 \
 && timeout 60 claude --version 2>&1 | grep -qF "${CLAUDE_CODE_VERSION}" \
 && timeout 60 codex --version 2>&1 | grep -qF "${CODEX_VERSION}" \
 && timeout 60 codex-security --version 2>&1 | grep -qF "${CODEX_SECURITY_VERSION}" \
 && timeout 60 opencode --version 2>&1 | grep -qF "${OPENCODE_VERSION}" \
 && timeout 60 pi --version 2>&1 | grep -qF "${PI_CODING_AGENT_VERSION}" \
 && timeout 60 muse --version 2>&1 | grep -qF "${MUSE_VERSION}" \
 && cd /tmp \
 && neg=$(timeout 120 env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp \
      /opt/pill-harnesses/managed/bin/claude --dangerously-skip-permissions -p </dev/null 2>&1 || true) \
 && case $neg in *"cannot be used with root/sudo privileges"*) ;; \
      *) echo "negative control: the real claude did not hit the root guard: $neg" >&2; exit 1 ;; esac \
 && pos=$(timeout 120 env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp \
      /usr/local/bin/claude --dangerously-skip-permissions -p </dev/null 2>&1 || true) \
 && case $pos in *"cannot be used with root/sudo privileges"*) echo "the claude wrapper hit the root guard: $pos" >&2; exit 1 ;; \
      *"Input must be provided"*) ;; *) echo "the claude wrapper did not reach -p's input check: $pos" >&2; exit 1 ;; esac \
 && cd / \
 && rm -rf /root/.npm /root/.config /root/.local /root/.claude* /root/.codex* /root/.pi /root/.gemini /root/.opencode \
      /root/.muse* /root/.pill /tmp/* /tmp/.[!.]* \
 && find /root/.cache -mindepth 1 -maxdepth 1 ! -name node -exec rm -rf {} + \
 && [ -z "$(find "$M" ! -type l \( -perm /022 -o ! -user root -o ! -group root \) -print -quit)" ]
# Post-5c: Antigravity's adapters, installed exactly as Pill's own install leaves them (pill crates/harness
# archive_install.rs) in the folder Pill's sandbox server reads first (node sandbox_server.rs SYSTEM_ADAPTERS_DIR):
#   /opt/pill-harnesses/adapters/antigravity-acp/<ACP version>/{agy_acp_server.par, localharness_external, .zeron-install-ok}
#   /opt/pill-harnesses/adapters/antigravity-cli/<CLI version>/{antigravity, .zeron-install-ok}
# Each archive is unpacked as it is (both are flat: these entries and nothing else, no links or folders), its files
# made 0755 (Pill's mark_executables; the zip ships localharness_external 0575, group-writable), all of it root:root
# with 0755 folders, so nothing is group- or world-writable (Pill's sandbox server links in only an install others may
# not write). The marker goes in last and holds the archive's pinned SHA-512 and a newline, exactly what Pill writes and
# the only marker it trusts for that version. The digests are checked again here before anything is unpacked. Then
# agy-smoke (uid 0, env -i, nothing signed in): both --version labels and an ACP initialize of each server; it removes
# its HOME and TMPDIR (/tmp/agy-test), /root/.gemini and anything else it left in /tmp.
COPY dl/antigravity-acp.zip dl/antigravity-cli.tar.gz agy-smoke /tmp/dl/
RUN A=/opt/pill-harnesses/adapters \
 && acp=$A/antigravity-acp/${ANTIGRAVITY_ACP_VERSION} && cli=$A/antigravity-cli/${ANTIGRAVITY_CLI_VERSION} \
 && echo "${ANTIGRAVITY_ACP_SHA512}  /tmp/dl/antigravity-acp.zip" | sha512sum -c --quiet - \
 && echo "${ANTIGRAVITY_CLI_SHA512}  /tmp/dl/antigravity-cli.tar.gz" | sha512sum -c --quiet - \
 && [ ! -e "$A" ] \
 && install -d -o root -g root -m 0755 "$A" "$A/antigravity-acp" "$A/antigravity-cli" "$acp" "$cli" \
 && unzip -q /tmp/dl/antigravity-acp.zip -d "$acp" \
 && tar -C "$cli" --no-same-owner -xzf /tmp/dl/antigravity-cli.tar.gz \
 && [ "$(LC_ALL=C ls -A "$acp" | tr '\n' ' ')" = "agy_acp_server.par localharness_external " ] \
 && [ "$(LC_ALL=C ls -A "$cli" | tr '\n' ' ')" = "antigravity " ] \
 && [ -z "$(find "$acp" "$cli" -mindepth 1 ! -type f)" ] \
 && chown -R root:root "$A" && chmod 0755 "$acp"/* "$cli"/* \
 && printf '%s\n' "${ANTIGRAVITY_ACP_SHA512}" >"$acp/.zeron-install-ok" \
 && printf '%s\n' "${ANTIGRAVITY_CLI_SHA512}" >"$cli/.zeron-install-ok" \
 && chown root:root "$acp/.zeron-install-ok" "$cli/.zeron-install-ok" \
 && chmod 0644 "$acp/.zeron-install-ok" "$cli/.zeron-install-ok" \
 && [ -z "$(find "$A" \( -perm /022 -o ! -user root -o ! -group root \) -print -quit)" ] \
 && sh /tmp/dl/agy-smoke "${ANTIGRAVITY_ACP_VERSION}" "${ANTIGRAVITY_CLI_VERSION}" \
 && rm -rf /tmp/dl /tmp/agy-test /root/.gemini /tmp/* /tmp/.[!.]*
