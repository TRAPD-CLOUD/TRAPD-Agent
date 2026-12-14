#!/bin/sh
# Cross-check: a root signed with OpenSSL >= 3.5 (the ceremony tool) must be
# accepted by the Rust verifier (trapd-sig / slh-dsa crate), exactly along the
# ceremony path: root-set -> delegation-request -> openssl sign -> assemble.
#
# Usage: slh-dsa-openssl-crosscheck.sh <path-to-xtask-binary>
# xtask runs on the host; every OpenSSL step runs in alpine:3.22 (OpenSSL 3.5)
# unless OPENSSL_LOCAL=1 (host openssl must then be >= 3.5). Throwaway keys only.
set -eu
XT="$(realpath "$1")"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cd "$W"
openssl() {
  if [ "${OPENSSL_LOCAL:-0}" = 1 ]; then command openssl "$@"; return; fi
  docker run --rm -e OWNER="$(id -u):$(id -g)" -v "$W:/w" -w /w \
    alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f \
    sh -c 'apk add -q --no-cache openssl >/dev/null && openssl "$@"; rc=$?; chown -R "$OWNER" /w; exit $rc' \
    openssl "$@"
}
openssl version
openssl genpkey -algorithm SLH-DSA-SHAKE-192s -out slh.pem
openssl genpkey -algorithm ED25519 -out ed.pem
openssl pkey -in slh.pem -pubout -outform DER -out slh.pub.der
openssl pkey -in ed.pem -pubout -outform DER -out ed.pub.der
KID="$("$XT" root-set --slh-pub slh.pub.der --ed25519-pub ed.pub.der --out root-set.json)"
[ -n "$KID" ] || { echo "root-set printed no key id"; exit 1; }
"$XT" release-keygen-v2 --secret-out release.secret.json > release.pub.json
"$XT" delegation-request --root-set root-set.json --root-key-id "$KID" \
  --release-pub release.pub.json --epoch 1 --days 30 --out req
openssl pkeyutl -sign -rawin -inkey slh.pem -in req/signing-input.bin -out slh.sig
openssl pkeyutl -sign -rawin -inkey ed.pem -in req/signing-input.bin -out ed.sig
"$XT" delegation-assemble --root-set root-set.json --protected req/protected.json \
  --slh-sig slh.sig --ed25519-sig ed.sig > delegation.json
# Negative: a flipped byte in the SLH-DSA signature must be refused.
# The byte is inverted, not overwritten: a fixed value would leave the
# signature intact whenever it already holds that value.
BYTE=$(dd if=slh.sig bs=1 skip=100 count=1 2>/dev/null | od -An -tu1 | tr -d ' \n')
[ -n "$BYTE" ] || { echo "could not read the signature byte to corrupt"; exit 1; }
printf "\\$(printf '%03o' $((BYTE ^ 255)))" | dd of=slh.sig bs=1 seek=100 conv=notrunc 2>/dev/null
if "$XT" delegation-assemble --root-set root-set.json --protected req/protected.json \
  --slh-sig slh.sig --ed25519-sig ed.sig > /dev/null 2>&1; then
  echo "corrupted SLH-DSA signature was accepted"; exit 1
fi
echo "OK: OpenSSL SLH-DSA-SHAKE-192s + Ed25519 root signature verified by trapd-sig"
