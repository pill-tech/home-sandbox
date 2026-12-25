# dev: base + the everyday developer toolchains: build-essential, cmake, Python 3 (pip, venv), SQLite, and pinned
# Node.js 24 (corepack + pnpm), bun, uv, Go and a standalone Rust stable (rustc, cargo, rust-std, rustfmt, clippy; no
# rustup). Every toolchain archive arrives in dl/, already checked by guest/build-oss-bases.sh against
# guest/versions-oss-toolchains.env or guest/versions-oss.env; the only other downloads are apt and corepack's registry-signed
# pnpm. No Docker Engine (base's no-docker-autostart marker stays).
ARG BASE=home-sandbox/oss-base
FROM ${BASE}
ARG NODE24_VERSION
ARG PNPM_VERSION
ARG GO_VERSION
ARG RUST_VERSION
ARG BUN_VERSION
ARG UV_VERSION
ENV DEBIAN_FRONTEND=noninteractive
COPY oss-dev.packages /tmp/oss-dev.packages
RUN apt-get update -qq \
 && grep -v '^#' /tmp/oss-dev.packages | xargs apt-get install -y -qq --no-install-recommends >/dev/null \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb /var/log/*.log /tmp/oss-dev.packages
# Go and Node 24 with pnpm. Go keeps upstream's GOTOOLCHAIN=auto (the build fails if a release ships another default):
# only a go.mod that asks for a newer Go downloads one, into the user's module cache.
COPY dl/go.tar.gz dl/node24.tar.xz /tmp/dl/
RUN tar -C /usr/local -xzf /tmp/dl/go.tar.gz \
 && grep -qx 'GOTOOLCHAIN=auto' /usr/local/go/go.env \
 && ln -sf /usr/local/go/bin/go /usr/local/go/bin/gofmt /usr/local/bin/ \
 && go env GOTOOLCHAIN | grep -qx auto \
 && go version | grep -qF "go${GO_VERSION} " \
 && rm -rf /root/.config/go \
 && mkdir -p /opt/node/24 \
 && tar -C /opt/node/24 --strip-components=1 -xJf /tmp/dl/node24.tar.xz \
 && export PATH=/opt/node/24/bin:$PATH COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
 && corepack enable --install-directory /opt/node/24/bin \
 && corepack install -g "pnpm@${PNPM_VERSION}" \
 && for b in node npm npx corepack pnpm pnpx; do ln -sf "/opt/node/24/bin/$b" "/usr/local/bin/$b"; done \
 && node --version | grep -qx "v${NODE24_VERSION}" \
 && COREPACK_ENABLE_NETWORK=0 pnpm --version | grep -qx "${PNPM_VERSION}" \
 && rm -rf /tmp/dl /root/.npm
# Rust: the standalone installer's rustc, cargo, gnu std, rustfmt and clippy into /usr/local. No rustup.
COPY dl/rust.tar.xz /tmp/dl/
RUN mkdir -p /tmp/x/rust \
 && tar -C /tmp/x/rust --strip-components=1 -xJf /tmp/dl/rust.tar.xz \
 && comps=$(grep -E '^(rustc|cargo|rust-std-x86_64-unknown-linux-gnu|rustfmt-preview|clippy-preview)$' /tmp/x/rust/components | paste -sd, -) \
 && /tmp/x/rust/install.sh --prefix=/usr/local --components="$comps" --disable-ldconfig >/dev/null \
 && rm -rf /tmp/dl /tmp/x /usr/local/share/doc/rust \
 && rustc --version | grep -q "^rustc ${RUST_VERSION} " \
 && cargo --version && rustfmt --version && cargo clippy --version \
 && test -d /usr/local/lib/rustlib/x86_64-unknown-linux-gnu/lib \
 && test ! -e /usr/local/bin/rustup
# bun (+ bunx) and uv (+ uvx).
COPY dl/bun.zip dl/uv.tar.gz /tmp/dl/
RUN unzip -q /tmp/dl/bun.zip -d /tmp/bun \
 && install -o root -g root -m 0755 "$(find /tmp/bun -name bun -type f | head -1)" /usr/local/bin/bun \
 && ln -sf bun /usr/local/bin/bunx \
 && bun --version | grep -qx "${BUN_VERSION}" \
 && mkdir -p /tmp/uv \
 && tar -C /tmp/uv --strip-components=1 -xzf /tmp/dl/uv.tar.gz \
 && install -o root -g root -m 0755 /tmp/uv/uv /tmp/uv/uvx /usr/local/bin/ \
 && uv --version | grep -q "^uv ${UV_VERSION}" \
 && rm -rf /tmp/dl /tmp/bun /tmp/uv /tmp/* /root/.cache/uv /root/.bun /root/.config /root/.cargo /root/.npm \
 && { [ ! -d /root/.cache ] || find /root/.cache -mindepth 1 -maxdepth 1 ! -name node -exec rm -rf {} +; }
