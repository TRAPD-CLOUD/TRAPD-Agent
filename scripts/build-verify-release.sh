#!/usr/bin/env bash
# Build the standalone release verifier (trapd-verify-release) as a fully
# static musl binary, so the installers can run it on any Linux distribution
# regardless of its glibc.
#
# Builds natively inside the pinned rust:alpine image for the requested
# architecture (CI runs it on an x86_64 and on an arm64 runner; locally a
# foreign architecture needs binfmt/QEMU and is slow).
#
# Usage: scripts/build-verify-release.sh [x86_64|aarch64]   (default: host)
# Output: target/verify-release/<arch>/trapd-verify-release. Needs docker.
set -euo pipefail

# Multi-arch index digest of rust:1.98.1-alpine3.22; bump deliberately.
IMAGE="rust@sha256:a1796ca6fa216d6727b5f61c69e4c665b120b1a4dcb969639e2f25f1ed309456"

arch="${1:-$(uname -m)}"
case "$arch" in
    x86_64 | amd64) arch=x86_64 platform=linux/amd64 ;;
    aarch64 | arm64) arch=aarch64 platform=linux/arm64 ;;
    *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/target/verify-release/$arch"
mkdir -p "$out"

docker run --rm --platform "$platform" \
    -e CARGO_HOME=/out/.cargo -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -e TARGET="${arch}-unknown-linux-musl" \
    -v "$root:/src:ro" -v "$out:/out" -w /src \
    "$IMAGE" sh -euc '
        trap "chown -R \"\$HOST_UID:\$HOST_GID\" /out" EXIT
        apk add --no-cache musl-dev gcc make perl >/dev/null
        cargo build --release --locked --target "$TARGET" --target-dir /out/target \
            -p trapd-verify-release
        cp "/out/target/$TARGET/release/trapd-verify-release" /out/trapd-verify-release
    '

bin="$out/trapd-verify-release"
# Fail if anything is dynamically linked: the installers rely on that.
if grep -q "dynamically linked" <<<"$(file "$bin")"; then
    echo "error: $bin is dynamically linked" >&2
    exit 1
fi
file "$bin"
sha256sum "$bin"
