#!/usr/bin/env bash
# Run `trapd-agent --version` (no root, no backend) on the supported distros.
# Usage: scripts/smoke-linux-distros.sh <trapd-agent-binary>. Needs docker.
set -euo pipefail

bin="$(realpath "$1")"
read -ra IMAGES <<< "${SMOKE_IMAGES:-ubuntu:22.04 ubuntu:24.04 debian:12 debian:13 almalinux:8 almalinux:9 rockylinux:8 amazonlinux:2023 opensuse/leap:15 registry.suse.com/suse/sle15:15.6}"

# A registry that resets a connection must not fail a release build.
pull() {
    local delay
    for delay in 5 5 10 10 20 20 30 30 40 0; do
        docker pull -q "$1" >/dev/null && return
        sleep "$delay"
    done
    return 1
}

status=0
for image in "${IMAGES[@]}"; do
    pull "$image" || { echo "::error::$image: could not be pulled"; status=1; continue; }
    # Any stderr counts as failure: the loader only warns about a missing
    # *weak* symbol version, which still breaks the code path that uses it.
    if out="$(docker run --rm --network none -u 65534:65534 -v "$bin:/trapd-agent:ro" "$image" /trapd-agent --version 2>&1)" \
        && [[ "$out" =~ ^trapd-agent\ v[0-9][^$'\n']*$ ]]; then
        echo "ok   $image: $out"
    else
        echo "::error::$image: $out"
        status=1
    fi
done
exit $status
