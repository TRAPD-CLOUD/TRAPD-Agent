#!/usr/bin/env bash
# Build the shipped Linux userspace binary (trapd-agent) against glibc 2.28.
#
# The binary links the build host's glibc symbol versions, so building on
# ubuntu-latest raises the floor with every runner image (v0.7.11 needed
# GLIBC_2.39 and did not start on Ubuntu 22.04 or RHEL 8/9). This builds in
# the manylinux_2_28 image (AlmaLinux 8, glibc 2.28) with a pinned Rust
# toolchain, which keeps the binary runnable on Ubuntu 22.04+, Debian 12+,
# RHEL/Alma/Rocky 8+, Amazon Linux 2023 and SLES 15.
#
# Usage: scripts/build-linux-portable.sh [extra cargo args]
# Output: target/portable/release/trapd-agent. Needs docker.
# TRAPD_EBPF_SHA256: digest of the eBPF object released with it (releases only);
# the agent then refuses any other.
set -euo pipefail

# Pinned by digest; bump deliberately (and rerun scripts/check-glibc-floor.sh).
IMAGE="quay.io/pypa/manylinux_2_28_x86_64@sha256:138aa47510791068def4919c447e639cbcf5b40ccd70950015782bfda3f0503f"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.98.1}"

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/target/portable"
mkdir -p "$out"

# Toolchain and registry are cached under target/portable/.home. Runs as root
# in the container (rustup needs a writable home) and hands the output back.
docker run --rm \
    -e HOME=/out/.home -e CARGO_HOME=/out/.home/cargo -e RUSTUP_HOME=/out/.home/rustup \
    -e TRAPD_EBPF_SHA256="${TRAPD_EBPF_SHA256:-}" \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$root:/src:ro" -v "$out:/out" -w /src \
    "$IMAGE" bash -euo pipefail -c '
        trap "chown -R \"\$HOST_UID:\$HOST_GID\" /out" EXIT
        if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
            curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs \
                | sh -s -- -y -q --profile minimal --default-toolchain none --no-modify-path
        fi
        export PATH="$CARGO_HOME/bin:$PATH"
        rustup toolchain install "$0" --profile minimal
        rustc +"$0" --version
        cargo +"$0" build --release --locked --target-dir /out \
            --manifest-path agent/Cargo.toml "${@}"
    ' "$RUST_TOOLCHAIN" "$@"

echo "built: $root/target/portable/release/trapd-agent"
