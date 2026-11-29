# A pinned, neutral-path build environment for reproducible, identity-clean release binaries.
#
# Nothing here embeds the developer's host identity: the toolchain lives at /opt/zig, the
# source is mounted read-only at /src, and every cache is redirected to /cache. A binary
# compiled inside this image records only those neutral paths, never a home directory.
#
# This file lives in pouch/ so it ships to the public pouch mirror: the shared build environment
# is part of the foundation layer. It is also the source for the public GHCR image
# (ghcr.io/acidicoala/zig-build), which the pouch mirror re-publishes whenever this file or the
# Zig pin changes; the mirror release builds and the local build both invoke that one image the
# same way, so a release reproduces byte-for-byte in either place.
#
# Build it with docker or podman:  docker build -t ghcr.io/acidicoala/zig-build:local -f pouch/Containerfile .
# tools/release.sh does this for you and reuses the cached layers on every later run.

# The base is pinned by digest so the environment is byte-stable across rebuilds. Re-pin by
# running `docker pull debian:bookworm-slim` and reading the new digest when you deliberately
# move the base forward.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

# The Zig toolchain, pinned by version and verified by SHA-256, installed to a neutral path.
# Take both values from https://ziglang.org/download/ for the version each build.zig.zon pins
# (.minimum_zig_version); update them together when that pin moves. The checksum is verified,
# so a tampered or truncated download fails the build instead of poisoning the output.
ARG ZIG_VERSION=0.17.1
ARG ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils \
        binutils file; \
    curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" \
        -o /tmp/zig.tar.xz; \
    echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/zig; \
    tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1; \
    rm /tmp/zig.tar.xz; \
    apt-get purge -y curl xz-utils; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/zig:${PATH}"

# Redirect every Zig cache off the read-only /src mount onto a neutral, writable path. Mount a
# persistent volume at /cache (tools/release.sh does) and the fetched C dependencies (Zydis,
# hash-pinned in pouch/build.zig.zon) and the compile cache survive between runs — so after the
# first run a rebuild needs no network and recompiles only what changed.
ENV ZIG_GLOBAL_CACHE_DIR=/cache/global
ENV ZIG_LOCAL_CACHE_DIR=/cache/local

WORKDIR /src
