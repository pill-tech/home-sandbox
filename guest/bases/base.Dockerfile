# base: the smallest open-source Home Sandbox EROFS image. Ubuntu 24.04 (digest-pinned by guest/build-oss-bases.sh)
# with the guest contract (/sbin/sbx-init, the static sbx-guest-agent, profile.d) and a minimal shell toolset
# (guest/bases/oss-base.packages). No Docker Engine: the no-docker-autostart marker is set, so sbx-init Stage 3 starts
# no dockerd (and, guarded by `command -v dockerd`, would not even if sbx.docker=1 asked for it).
# Every byte comes from apt or from the build context; nothing else is downloaded here.
ARG BASE
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
COPY oss-base.packages /tmp/oss-base.packages
RUN apt-get update -qq \
 && grep -v '^#' /tmp/oss-base.packages | xargs apt-get install -y -qq --no-install-recommends >/dev/null \
 && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/log/*.log /tmp/oss-base.packages
COPY sbx-init /sbin/sbx-init
COPY sbx-guest-agent /usr/local/bin/sbx-guest-agent
COPY profile.d/ /etc/profile.d/
RUN chown root:root /sbin/sbx-init /usr/local/bin/sbx-guest-agent \
 && chmod 0755 /sbin/sbx-init /usr/local/bin/sbx-guest-agent \
 && chmod 0644 /etc/profile.d/sbx-*.sh \
 && mkdir -p /mnt/rw /mnt/lower /mnt/root /workspace \
 && printf 'sbx\n' >/etc/hostname \
 && install -d -o root -g root -m 0755 /etc/home-sandbox \
 && printf '%s\n' \
      '# Home Sandbox: sbx-init starts no dockerd at boot while this file exists.' \
      '# This base has no Docker Engine; create sandboxes from the docker base for Docker work.' \
      >/etc/home-sandbox/no-docker-autostart \
 && chown root:root /etc/home-sandbox/no-docker-autostart \
 && chmod 0644 /etc/home-sandbox/no-docker-autostart \
 && rm -rf /tmp/* /root/.cache
