# syntax=docker/dockerfile:1
FROM docker.io/library/rust:1.89-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add x86_64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Optional extra Cargo features (all modules are in the default set).
# Empty (default) builds with every module compiled in.
ARG FEATURES=""
# .git is excluded from the build context. scripts/image.sh supplies the commit.
ARG STOA_GIT_SHA
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    if [ -n "$FEATURES" ]; then \
      cargo build --release --locked -p stoa --target x86_64-unknown-linux-musl --features "$FEATURES"; \
    else \
      cargo build --release --locked -p stoa --target x86_64-unknown-linux-musl; \
    fi \
    && cp target/x86_64-unknown-linux-musl/release/stoa /stoa

# Node runtime for the OpenBot peer sidecar (openbot feature): the peer is
# a Node subprocess (NativePeerTransport spawns `node <peer binary>`), so
# the runtime image must carry node + the vendored peer bundle. Node image
# digest is pinned.
FROM docker.io/library/node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS node

# Peer runtime dependencies are installed at build time from
# peer/package-lock.json (node_modules is not tracked) and the local
# node-datachannel patch is applied by the same script CI runs.
FROM node AS peer
RUN apt-get update && apt-get install -y --no-install-recommends patch \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY peer ./peer
COPY scripts/peer-install.sh ./scripts/peer-install.sh
RUN bash scripts/peer-install.sh

# Runtime base is distroless/cc (glibc + libstdc++): node and the peer's
# node-datachannel native module are glibc binaries, unlike the static
# Rust binary that previously shipped alone on distroless/static.
FROM node AS datadir
RUN mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
# Data directory writable by the non-root runtime user (distroless has no
# shell, so it is created in a build stage and copied with ownership).
COPY --from=datadir --chown=24165:24165 /data /data
COPY --from=build /stoa /usr/local/bin/stoa
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# Vendored peer runtime (see peer/UPSTREAM for the pinned upstream commit
# and scripts/build-peer-bundle.sh for how the bundle is regenerated): the
# bundle plus node_modules installed in the `peer` stage (node-datachannel,
# detect-libc, platform native package), patched.
COPY --from=peer /src/peer/ /opt/openbot-peer/
USER 24165:24165
ENV STOA_BIND=0.0.0.0:18765 \
    STOA_DATA_DIR=/data
VOLUME /data
EXPOSE 18765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/stoa", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/stoa"]
