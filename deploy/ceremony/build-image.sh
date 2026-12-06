#!/bin/bash
# Build the TRAPD offline root ceremony live image (Debian 13, Secure Boot via
# Debian's Microsoft-signed shim). Needs docker (privileged containers) and
# network on the BUILD host only. See deploy/ceremony/README.md.
#
#   deploy/ceremony/build-image.sh OUT_DIR [XTASK_REF]
#
# XTASK_REF: commit the xtask binary is built from (default: pinned below).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
OUT=$(realpath -m "${1:?usage: build-image.sh OUT_DIR [XTASK_REF]}")
XTASK_REF=${2:-88bbdf2fc83f13b83d4707f10eb5aaf721fa3ca0}

# Builder images, pinned by digest.
RUST_IMG=rust:slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
DEB_IMG=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

XTASK_COMMIT=$(git -C "$REPO" rev-parse --verify "$XTASK_REF^{commit}")
IMAGE_COMMIT=$(git -C "$REPO" rev-parse HEAD)
DIRTY=$(git -C "$REPO" status --porcelain -- deploy/ceremony | wc -l)
mkdir -p "$OUT"
WORK=$(mktemp -d "$OUT/.work.XXXX")
cleanup() {
  docker run --rm -v "$WORK:/w" "$DEB_IMG" rm -rf /w/build /w/src /w/target /w/cargo 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$WORK"/{src,stage,iso}

echo "== xtask from $XTASK_COMMIT"
git -C "$REPO" archive "$XTASK_COMMIT" | tar -x -C "$WORK/src"
docker run --rm -u "$(id -u):$(id -g)" -e CARGO_HOME=/w/cargo -e CARGO_TARGET_DIR=/w/target \
  -v "$WORK:/w" -w /w/src "$RUST_IMG" \
  sh -c 'cargo build --release --locked -p xtask && rustc --version > /w/stage/rustc-version'
install -m 0755 "$WORK/target/release/xtask" "$WORK/stage/xtask"
XTASK_SHA=$(sha256sum "$WORK/stage/xtask" | cut -d' ' -f1)
IMAGE_ID="trapd-root-ceremony-$(date -u +%Y%m%d)-${IMAGE_COMMIT:0:8}"
cat >"$WORK/stage/BUILD-INFO" <<INFO
image_id=$IMAGE_ID
image_commit=$IMAGE_COMMIT
image_tree_dirty_files=$DIRTY
build_date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
xtask_commit=$XTASK_COMMIT
xtask_sha256=$XTASK_SHA
xtask_rustc=$(cat "$WORK/stage/rustc-version")
rust_builder=$RUST_IMG
live_builder=$DEB_IMG
INFO
cat "$WORK/stage/BUILD-INFO"

echo "== live-build (takes a while)"
docker run --rm --privileged -e MIRROR="${MIRROR:-}" \
  -v "$HERE:/in:ro" -v "$WORK/stage:/stage:ro" -v "$WORK/iso:/out" -v "$WORK:/w" \
  -e BUILD_DIR=/w/build "$DEB_IMG" bash -c '/in/live/lb-build.sh; rc=$?; chown -R '"$(id -u):$(id -g)"' /out; exit $rc'

ISO="$OUT/$IMAGE_ID.iso"
mv "$WORK/iso/image.iso" "$ISO"
mv "$WORK/iso/image.packages" "$OUT/$IMAGE_ID.packages"
cp "$WORK/stage/BUILD-INFO" "$OUT/$IMAGE_ID.BUILD-INFO"
# The same xtask binary as in the image (public; used by the QEMU test).
install -m 0755 "$WORK/stage/xtask" "$OUT/$IMAGE_ID.xtask"
(cd "$OUT" && sha256sum "$IMAGE_ID.iso" >"$IMAGE_ID.iso.sha256")
echo "== done"
cat "$OUT/$IMAGE_ID.iso.sha256"
ls -l "$ISO"
