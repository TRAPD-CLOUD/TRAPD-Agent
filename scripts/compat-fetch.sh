#!/usr/bin/env bash
# Download the agent binaries of a published release for a compatibility
# recording (.github/workflows/compat-record.yml) and verify them.
#
#   compat-fetch.sh TAG OUT_DIR
#
# Env: PINNED_PUBKEY, the release public key (base64, raw 32 bytes).
#
# A recording speaks for a released binary, so only bytes that the signed
# statement of exactly this release names are kept. Writes into OUT_DIR:
# trapd-agent-linux-x86_64, trapd-agent-exec, trapd-agent-windows-x86_64.exe.
set -euo pipefail
[[ $# -eq 2 ]] || { echo "usage: $0 TAG OUT_DIR" >&2; exit 2; }
tag=$1 out=$2
CDN="https://updates.trapd.de/agent/releases"
die() { echo "::error::$*" >&2; exit 1; }
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid release tag '$tag' (expected vX.Y.Z)"
[[ -n ${PINNED_PUBKEY:-} ]] || die "PINNED_PUBKEY is not set"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() { # asset
  curl -fsS --proto '=https' --max-time 300 --retry 3 "$CDN/$tag/$1" -o "$work/$1" \
    || die "$tag has no readable $1 on the release CDN"
}
keep() { # asset sha256
  [[ $2 =~ ^[0-9a-f]{64}$ ]] || die "the statement for $1 has no digest"
  fetch "$1"
  echo "$2  $work/$1" | sha256sum --check --strict --status || die "$1 of $tag does not match its signed statement"
}

# SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 key.
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$PINNED_PUBKEY" | base64 -d; } > "$work/pub.der"
[[ $(stat -c %s "$work/pub.der") -eq 44 ]] || die "PINNED_PUBKEY is not a raw 32-byte Ed25519 key"

fetch release-statements.ndjson
platforms=
while IFS= read -r line; do
  jq -j .payload <<<"$line" > "$work/payload"
  jq -j .signature <<<"$line" | base64 -d > "$work/sig"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/pub.der" -rawin \
    -in "$work/payload" -sigfile "$work/sig" >/dev/null 2>&1 \
    || die "a statement of $tag does not verify against the pinned release key"
  [[ $(jq -r .version "$work/payload") == "${tag#v}" ]] || die "a statement of $tag names another version"
  os=$(jq -r .os "$work/payload")
  case $os in
    linux)
      keep trapd-agent-linux-x86_64 "$(jq -r .sha256 "$work/payload")"
      keep trapd-agent-exec "$(jq -r .ebpf.sha256 "$work/payload")"
      ;;
    windows) keep trapd-agent-windows-x86_64.exe "$(jq -r .sha256 "$work/payload")" ;;
    *) die "a statement of $tag names the unknown platform '$os'" ;;
  esac
  platforms+="$os "
done < "$work/release-statements.ndjson"
[[ $platforms == "linux windows " ]] || die "expected one statement each for linux and windows, got: ${platforms:-none}"

mkdir -p "$out"
for asset in trapd-agent-linux-x86_64 trapd-agent-exec trapd-agent-windows-x86_64.exe; do
  mv "$work/$asset" "$out/$asset"
done
chmod 0755 "$out/trapd-agent-linux-x86_64"
echo "$tag: binaries match the signed release statements"
