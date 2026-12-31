#!/usr/bin/env bash
# `trapd-agent uninstall` under a real systemd (PID 1 in a
# container): an enrolled script install refuses every removal without a valid
# uninstall token and changes nothing; the right token removes it for good.
#
# Usage: deploy/test-uninstall-systemd.sh <path-to-linux-trapd-agent-binary>
# Needs docker 28 or newer, openssl 3 and python3 on the host.
set -euo pipefail
BIN="$(realpath "${1:?usage: $0 <trapd-agent binary>}")"
HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${TRAPD_SYSTEMD_IMAGE:-trapd-systemd-test}"
NAME="trapd-uninstall-$$"
TMP="$(mktemp -d)"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    printf 'FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' \
        | docker build --network=host -q -t "$IMAGE" - >/dev/null
fi

openssl genpkey -algorithm ed25519 -out "$TMP/key.pem"
openssl pkey -in "$TMP/key.pem" -pubout -outform DER | tail -c 32 > "$TMP/maintenance_signing.pub"
AGENT=agent_0123456789abcdef
# token <purpose> <agent id>
token() {
    python3 - "$1" "$2" "$TMP/key.pem" <<'PY'
import base64, json, secrets, subprocess, sys, tempfile, time
purpose, agent, key = sys.argv[1:]
now = int(time.time())
payload = json.dumps({'v': 1, 'agent_id': agent, 'tenant_id': 'test', 'purpose': purpose,
                      'nonce': secrets.token_hex(16), 'iat': now, 'exp': now + 600}, separators=(',', ':')).encode()
with tempfile.NamedTemporaryFile() as message:
    message.write(b'trapd-maintenance-token-v1\0' + payload)
    message.flush()
    signature = subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', message.name],
                               check=True, capture_output=True).stdout
print('.'.join(base64.urlsafe_b64encode(part).decode().rstrip('=') for part in (payload, signature)))
PY
}

# Not --privileged: systemd would then apply its sysctl files to the host kernel.
docker run -d --name "$NAME" --cap-add SYS_ADMIN --cgroupns=private --tmpfs /run --tmpfs /tmp \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt writable-cgroups=true \
    -v "$BIN:/opt/trapd-agent:ro" "$IMAGE" >/dev/null
ctr() { docker exec -i "$NAME" bash -c "umask 077; $1"; }
for _ in $(seq 60); do ctr 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' && break; sleep 1; done

# The layout of install.sh, with stand-ins for the two long-running processes.
ctr 'install -m 0755 /opt/trapd-agent /usr/local/bin/trapd-agent
ln -s trapd-agent /usr/local/bin/trapdctl
mkdir -p /var/lib/trapd /etc/trapd /etc/trapd-release /var/log/trapd /usr/lib/trapd-agent /etc/systemd/system/trapd-agent.service.d /usr/lib/systemd/system-sleep
echo "TRAPD_OFFLINE=1" > /etc/trapd/agent.env
{ printf X; printf "f%.0s" $(seq 31); } > /etc/trapd/command_signing.pub # a valid key: the curve base point
touch /usr/local/bin/trapd-update /usr/lib/trapd-agent/trapd-agent-exec /usr/lib/systemd/system-sleep/trapd-agent /etc/systemd/system/trapd-agent.service.d/deception.conf
cat > /etc/systemd/system/trapd-agent.service <<EOF
[Unit]
Wants=trapd-guard.service
[Service]
ExecStart=/bin/sleep infinity
Restart=always
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/trapd-guard.service <<EOF
[Service]
ExecStart=/bin/bash -c "while sleep 1; do systemctl start trapd-agent; done"
Restart=always
[Install]
WantedBy=multi-user.target
EOF
echo "{\"agent_id\":\"'"$AGENT"'\",\"agent_secret\":\"s\",\"project_id\":\"p\"}" > /var/lib/trapd/credentials.json
chmod 600 /var/lib/trapd/credentials.json'
for unit in trapd-agent-update.path trapd-agent-update.service trapd-trust.socket trapd-trust.service; do
    sed 's#=/usr/bin/trapd-agent#=/usr/local/bin/trapd-agent#; s#^ReadWritePaths=/usr/bin #ReadWritePaths=/usr/local/bin #' "$HERE/deb/$unit" \
        | ctr "cat > /etc/systemd/system/$unit"
done
ctr 'systemctl daemon-reload && systemctl enable --now trapd-trust.socket trapd-agent trapd-guard trapd-agent-update.path >/dev/null 2>&1'

FAILS=0
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else fail "$name"; fi; }
INTACT='systemctl is-active -q trapd-agent && systemctl is-active -q trapd-guard && systemctl is-enabled -q trapd-agent && test -x /usr/local/bin/trapd-agent && test -e /etc/systemd/system/trapd-guard.service'
# refused <name> <expected reason> [uninstall arguments]
refused() {
    local out
    if out="$(ctr "/usr/local/bin/trapd-agent uninstall ${3:-} 2>&1")"; then
        fail "$1: was not refused"
    elif ! grep -q "$2" <<<"$out"; then
        fail "$1: $out"
    else
        check "$1 is refused and nothing changed" ctr "$INTACT"
    fi
}
WITH_TOKEN='--token-file /tmp/token'

check "the installation runs" ctr "$INTACT"
token uninstall "$AGENT" | ctr 'cat > /tmp/token'
refused "an agent without the maintenance key" "maintenance signing key" "$WITH_TOKEN"
ctr 'cat > /etc/trapd-release/maintenance_signing.pub' < "$TMP/maintenance_signing.pub"
refused "a removal without a token" "requires a maintenance token"
echo abc.def | ctr 'cat > /tmp/token'
refused "a malformed token" "malformed" "$WITH_TOKEN"
token stop "$AGENT" | ctr 'cat > /tmp/token'
refused "a stop token" "different purpose" "$WITH_TOKEN"
token uninstall agent_ffffffffffffffff | ctr 'cat > /tmp/token'
refused "the token of another agent" "agent" "$WITH_TOKEN"
ctr 'cp /var/lib/trapd/credentials.json /tmp/keep && echo broken > /var/lib/trapd/credentials.json'
refused "an unreadable enrollment" "enrollment state cannot be read"
ctr 'cp /tmp/keep /var/lib/trapd/credentials.json'

token uninstall "$AGENT" | ctr 'cat > /tmp/token; cp /tmp/token /tmp/used; cp /etc/systemd/system/trapd-trust.* /tmp/'
if ctr "/usr/local/bin/trapd-agent uninstall $WITH_TOKEN" > "$TMP/out" 2>&1; then ok "the right token removes the agent"; else fail "removal: $(cat "$TMP/out")"; fi
sleep 3
check "agent, guard and helpers are gone" ctr '! systemctl list-unit-files "trapd*" --no-legend | grep -q . && ! systemctl is-active -q trapd-agent && ! systemctl is-active -q trapd-guard && ! systemctl is-active -q trapd-trust.socket'
check "no program or unit file is left" ctr '! find /usr/local/bin /usr/lib/trapd-agent /usr/lib/systemd /etc/systemd /etc/logrotate.d -name "*trapd*" 2>/dev/null | grep -q .'
check "settings, key and identity are kept" ctr 'test -s /etc/trapd/agent.env && test -s /etc/trapd-release/maintenance_signing.pub && cmp /tmp/keep /var/lib/trapd/credentials.json'

ctr 'install -m 0755 /opt/trapd-agent /usr/local/bin/trapd-agent && cp /tmp/used /tmp/token
cp /tmp/trapd-trust.* /etc/systemd/system/ && systemctl daemon-reload && systemctl start trapd-trust.socket'
if out="$(ctr "/usr/local/bin/trapd-agent uninstall $WITH_TOKEN 2>&1")"; then fail "a used token worked again"
elif grep -q "already used" <<<"$out"; then ok "a used token is refused after a reinstall"; else fail "used token: $out"; fi

echo
if [[ "$FAILS" -eq 0 ]]; then echo "UNINSTALL TESTS PASSED"; else echo "UNINSTALL TESTS FAILED: $FAILS"; cat "$TMP/out"; exit 1; fi
