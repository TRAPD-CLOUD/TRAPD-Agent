#!/bin/bash
# End-to-end test of the ceremony image in QEMU with OVMF Secure Boot
# (Microsoft keys enrolled), driven over the serial console. Throwaway keys
# only; everything secret is shredded at the end.
#
#   deploy/ceremony/test/qemu-test.sh IMAGE.iso XTASK_BINARY EVIDENCE_FILE
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ISO=$(realpath "$1") XT=$(realpath "$2") EVID=$(realpath -m "$3")
IMG=trapd-ceremony-qemu-test:local
docker build --network=host -q -t "$IMG" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    qemu-system-x86 ovmf expect mtools dosfstools fdisk xorriso coreutils ssss age bsdutils tar >/dev/null \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
W=$(mktemp -d "${TMPDIR:-/tmp}/trapd-ceremony-test.XXXX")
trap 'docker run --rm -v "$W:/w" "$IMG" sh -c "find /w -type f -exec shred -u {} + ; rm -rf /w/*"; rm -rf "$W"' EXIT
docker run --rm -v "$HERE:/t:ro" -v "$ISO:/in/image.iso:ro" -v "$XT:/in/xtask:ro" -v "$W:/w" \
  "$IMG" bash /t/qemu-test-run.sh
cp "$W/evidence.txt" "$EVID"
echo "evidence: $EVID"
