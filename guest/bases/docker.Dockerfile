# docker: dev + Docker Engine (docker-ce, containerd, compose and buildx plugins) with the guest's dockerd config
# (containerd snapshotter, MTU 1380, capped json-file logs, 172.80.0.0/12 address pools, no registry-mirrors) and the
# five optional pull-through mirrors on the sandbox bridge (certs.d hosts.toml; each falls back to its upstream
# registry when no cache listens there). sbx-init Stage 3 autostarts dockerd here: the no-docker-autostart marker of
# base is removed. Docker's apt key arrives as dl/docker.asc, its fingerprint already checked by
# guest/build-oss-bases.sh against DOCKER_APT_KEY_FPR; nothing but apt downloads here.
ARG BASE=home-sandbox/oss-dev
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
COPY dl/docker.asc /etc/apt/keyrings/docker.asc
COPY oss-docker.packages /tmp/oss-docker.packages
RUN chown root:root /etc/apt/keyrings/docker.asc && chmod 0644 /etc/apt/keyrings/docker.asc \
 && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" \
      >/etc/apt/sources.list.d/docker.list \
 && apt-get update -qq \
 && grep -v '^#' /tmp/oss-docker.packages | xargs apt-get install -y -qq --no-install-recommends >/dev/null \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/log/*.log /tmp/oss-docker.packages \
 && dockerd --version && docker --version && containerd --version
COPY daemon.json /etc/docker/daemon.json
COPY certs.d/ /etc/docker/certs.d/
COPY certs.d/ /etc/containerd/certs.d/
RUN chmod 0644 /etc/docker/daemon.json \
 && rm -f /etc/home-sandbox/no-docker-autostart \
 && { rmdir /etc/home-sandbox 2>/dev/null || true; } \
 && test ! -e /etc/home-sandbox/no-docker-autostart \
 && rm -rf /var/lib/docker/* /var/lib/containerd/* /tmp/*
