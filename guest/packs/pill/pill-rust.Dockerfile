# pill-rust (optional Pill add-on pack): the generic `docker` base with the Pill agent runtime layered on it
# (pill-agent.Dockerfile built on home-sandbox/oss-docker by build-pill-pack.sh, tagged home-sandbox/pack-pill-agent-docker)
# + the x86_64-unknown-linux-musl Rust std (pinned RUST_STD_MUSL_* of guest/versions-oss-toolchains.env, from dl/), musl-tools,
# clang and lld. A Docker preset: sbx-init Stage 3 autostarts dockerd (no no-docker-autostart marker).
ARG BASE=home-sandbox/pack-pill-agent-docker
FROM ${BASE}
ARG RUST_VERSION
ENV DEBIAN_FRONTEND=noninteractive
COPY dl/rust-std-musl.tar.xz /tmp/dl/
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends musl-tools clang lld >/dev/null \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/log/*.log \
 && mkdir -p /tmp/x/musl \
 && tar -C /tmp/x/musl --strip-components=1 -xJf /tmp/dl/rust-std-musl.tar.xz \
 && /tmp/x/musl/install.sh --prefix=/usr/local --disable-ldconfig >/dev/null \
 && rm -rf /tmp/dl /tmp/x /usr/local/share/doc/rust \
 && rustc --version | grep -q "^rustc ${RUST_VERSION} " \
 && test -d /usr/local/lib/rustlib/x86_64-unknown-linux-musl/lib
RUN rm -f /etc/home-sandbox/no-docker-autostart \
 && { rmdir /etc/home-sandbox 2>/dev/null || true; } \
 && test ! -e /etc/home-sandbox/no-docker-autostart \
 && command -v dockerd
