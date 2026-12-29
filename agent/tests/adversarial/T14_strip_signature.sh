#!/usr/bin/env bash
# Adversarial row T14: remove the release signature of the installed agent.
#
#   TRAPD_ADVERSARIAL_OK=1 sudo -E ./T14_strip_signature.sh
#
# Expected: within about three minutes the guard records
# selfprotect.peer_binary_tampered (critical, evidence.problem =
# signature_missing) and the running agent ships it. The agent keeps running.
#
# Safe: the signature is moved aside and put back on exit.
set -euo pipefail

[[ "${TRAPD_ADVERSARIAL_OK:-}" == 1 ]] || { echo "refusing: set TRAPD_ADVERSARIAL_OK=1" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 2; }

sig=/etc/trapd/binary.sig
memory=/var/lib/trapd/binary_signature.json
[[ -f "$sig" ]] || { echo "no $sig: this host has no signed agent" >&2; exit 2; }
[[ -f "$memory" ]] || { echo "the guard has not seen the signature yet" >&2; exit 2; }
backup="$(mktemp /var/tmp/trapd-binary.sig.XXXXXX)"
cp -p "$sig" "$backup"
trap 'mv -f "$backup" "$sig"; echo "signature restored"' EXIT
since="$(date '+%Y-%m-%d %H:%M:%S')"

rm -f "$sig"
echo "T14: removed $sig at $(date -u +%T)"
for _ in $(seq 1 40); do
    sleep 5
    if journalctl -q --since "$since" SYSLOG_IDENTIFIER=trapd-agent-security \
        TRAPD_RULE_ID=selfprotect.peer_binary_tampered -o cat | grep -q .; then
        echo "RESULT: PASS (reported)"
        exit 0
    fi
done
echo "RESULT: FAIL (no peer_binary_tampered entry within 200 s)"
exit 1
