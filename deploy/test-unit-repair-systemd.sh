#!/usr/bin/env bash
# End-to-end check of the apply helper's unit self-repair under a real systemd
# (PID 1 in a privileged container). Starts from the 0.7.14 apply units (no
# StateDirectory=trapd-trust, one PathChanged=), the 0.7.14 honeytoken drop-in
# and the new binary, as a host looks after the old helper applied the
# transition release. A staged offer then has to:
#   1. start the helper under the OLD unit, which only requests the repair,
#   2. rewrite the units / drop-in, create /var/lib/trapd-trust 0700,
#   3. re-run the helper under the NEW unit (it then fails on the missing
#      credentials of this test host, which is past the unit check).
#
# Usage: deploy/test-unit-repair-systemd.sh <path-to-linux-trapd-agent-binary>
# Needs docker with --privileged. Image: debian:trixie-slim + systemd.
set -euo pipefail
BIN="$(realpath "${1:?usage: $0 <trapd-agent binary>}")"
IMAGE="${TRAPD_SYSTEMD_IMAGE:-trapd-systemd-test}"
NAME="trapd-unit-repair-$$"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    printf 'FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' \
        | docker build --network=host -q -t "$IMAGE" - >/dev/null
fi

docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    -v "$BIN:/opt/trapd-agent:ro" "$IMAGE" >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
ctr() { docker exec "$NAME" bash -c "$1"; }
for _ in $(seq 60); do ctr 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"' && break; sleep 1; done

ctr 'install -m 0755 /opt/trapd-agent /usr/bin/trapd-agent
mkdir -p /var/lib/trapd/update /etc/trapd /var/log/trapd /usr/lib/trapd-agent /etc/systemd/system/trapd-agent.service.d
cat > /usr/lib/systemd/system/trapd-agent-update.service <<EOF
[Unit]
Description=TRAPD Agent apply staged update
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/bin/trapd-agent --apply-update
Environment=TRAPD_STATE_DIR=/var/lib/trapd
Environment=TRAPD_CONFIG_DIR=/etc/trapd
Environment=TRAPD_LOG_DIR=/var/log/trapd
Environment=RUST_LOG=info
TimeoutStartSec=300
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/usr/bin /usr/lib/trapd-agent /var/lib/trapd /etc/trapd
EOF
cat > /usr/lib/systemd/system/trapd-agent-update.path <<EOF
[Unit]
Description=Watch for a staged TRAPD Agent update

[Path]
PathChanged=/var/lib/trapd/update/staged.offer.json
Unit=trapd-agent-update.service

[Install]
WantedBy=multi-user.target
EOF
# Stand-in for the agent: the repair restarts it when the drop-in changes.
cat > /usr/lib/systemd/system/trapd-agent.service <<EOF
[Service]
ExecStart=/bin/sleep infinity
EOF
cat > /etc/systemd/system/trapd-agent.service.d/deception.conf <<EOF
[Service]
ProtectSystem=full
ProtectHome=false
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
EOF
systemctl daemon-reload && systemctl enable --now trapd-agent-update.path >/dev/null 2>&1 && systemctl start trapd-agent.service'

FAILS=0
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }

ctr '! test -e /var/lib/trapd-trust' && ok "no trust dir before" || fail "trust dir already there"
ctr 'echo "{}" > /var/lib/trapd/update/staged.offer.json'
for _ in $(seq 60); do
    ctr 'journalctl -u trapd-agent-update.service --no-pager | grep -q "cannot read agent credentials"' && break
    sleep 1
done
JOURNAL="$(ctr 'journalctl --no-pager -u trapd-agent-update.service -u trapd-agent-unit-repair.service')"

grep -q "systemd units are stale" <<<"$JOURNAL" && ok "old helper unit requested the repair" || fail "no repair request"
grep -q "units: repaired" <<<"$JOURNAL" && ok "repair unit finished" || fail "repair did not finish"
grep -q "cannot read agent credentials" <<<"$JOURNAL" && ok "helper re-ran past the unit check" || fail "helper not re-run"
ctr 'grep -qx "StateDirectory=trapd-trust" /usr/lib/systemd/system/trapd-agent-update.service' && ok "apply unit has StateDirectory" || fail "apply unit not rewritten"
ctr 'grep -qx "PathChanged=/var/lib/trapd/update/control-epoch.request.json" /usr/lib/systemd/system/trapd-agent-update.path' && ok "path unit watches epoch requests" || fail "path unit not rewritten"
ctr 'systemctl show -P StateDirectory trapd-agent-update.service | grep -q trapd-trust' && ok "systemd loaded the new apply unit" || fail "daemon-reload missing"
ctr 'grep -qx "ReadOnlyPaths=-/var/lib/trapd-trust" /etc/systemd/system/trapd-agent.service.d/deception.conf' && ok "drop-in keeps trust dir read-only" || fail "drop-in not rewritten"
[[ "$(ctr 'stat -c "%a %U:%G" /var/lib/trapd-trust')" == "700 root:root" ]] && ok "trust dir 0700 root" || fail "trust dir mode: $(ctr 'stat -c "%a %U:%G" /var/lib/trapd-trust' || true)"
[[ "$(ctr 'stat -c "%a %U:%G" /usr/lib/systemd/system/trapd-agent-update.service')" == "644 root:root" ]] && ok "unit file 0644 root" || fail "unit file mode"
ctr 'systemctl show -P ReadOnlyPaths trapd-agent.service | grep -q trapd-trust' && ok "agent restarted with the new drop-in" || fail "agent not restarted"
[[ "$(grep -c "systemd units are stale" <<<"$JOURNAL")" == 1 ]] && ok "repair requested exactly once" || fail "repair loop"

if [[ "$FAILS" -gt 0 ]]; then
    echo "$JOURNAL"
    exit 1
fi
echo "all unit repair checks passed"
