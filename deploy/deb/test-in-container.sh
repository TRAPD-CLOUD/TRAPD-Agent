#!/usr/bin/env bash
# Runs inside a Debian/Ubuntu container (see test-deb.sh). Installs the built
# packages with plain dpkg and checks files, modes, scripts and edge cases.
set -uo pipefail

V1=/work/v1.deb
V2=/work/v2.deb
FAILS=0
export TRAPD_DEB_NO_WAIT=1

ok()   { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi; }
mode() { stat -c '%a %U:%G' "$1" 2>/dev/null; }
expect_mode() { [[ "$(mode "$1")" == "$2" ]] && ok "$1 is $2" || fail "$1: got '$(mode "$1")', want '$2'"; }

STUB=/tmp/stubbin
mkdir -p "$STUB"
cat > "$STUB/systemctl" <<'STUBEOF'
#!/bin/sh
echo "$*" >> /tmp/systemctl.log
exit 0
STUBEOF
chmod +x "$STUB/systemctl"

echo "== fresh install without systemd"
dpkg -i "$V1" >/tmp/install1.log 2>&1 && ok "dpkg -i succeeds without systemd" || { fail "dpkg -i"; cat /tmp/install1.log; }
expect_mode /usr/bin/trapd-agent "755 root:root"
expect_mode /usr/lib/trapd-agent/trapd-agent-exec "644 root:root"
expect_mode /etc/trapd/ca.crt "644 root:root"
expect_mode /etc/trapd/command_signing.pub "644 root:root"
expect_mode /etc/trapd-release/release_signing.pub "644 root:root"
expect_mode /etc/trapd/agent.env "600 root:root"
expect_mode /etc/trapd/binary.sha256 "600 root:root"
expect_mode /var/lib/trapd "700 root:root"
expect_mode /var/log/trapd "700 root:root"
expect_mode /usr/lib/systemd/system/trapd-agent.service "644 root:root"
expect_mode /usr/lib/systemd/system/trapd-guard.service "644 root:root"
check "no setuid/setgid or world-writable file in the package" \
    bash -c '! dpkg -L trapd-agent | while read -r p; do [ -f "$p" ] && stat -L -c "%a" "$p"; done | grep -Eq "^[0-7]{4}$|[2367]$"'
check "agent.env points at the baked backend and has no token" \
    bash -c 'grep -qx "TRAPD_BACKEND_URL=https://api.example.test" /etc/trapd/agent.env && ! grep -q TRAPD_ENROLL_TOKEN /etc/trapd/agent.env'
check "baseline matches the installed binary" \
    bash -c '[ "$(cat /etc/trapd/binary.sha256)" = "sha256:$(sha256sum /usr/bin/trapd-agent | cut -d" " -f1)" ]'
check "main unit runs /usr/bin/trapd-agent" grep -qx 'ExecStart=/usr/bin/trapd-agent' /usr/lib/systemd/system/trapd-agent.service
check "guard unit runs the same binary with the guard argument" \
    grep -qx 'ExecStart=/usr/bin/trapd-agent guard' /usr/lib/systemd/system/trapd-guard.service
check "guard unit is PartOf the agent and the agent wants the guard" \
    bash -c 'grep -qx "PartOf=trapd-agent.service" /usr/lib/systemd/system/trapd-guard.service && grep -qx "Wants=trapd-guard.service" /usr/lib/systemd/system/trapd-agent.service'
check "guard unit is hardened and has no network" \
    bash -c 'grep -qx "NoNewPrivileges=true" /usr/lib/systemd/system/trapd-guard.service && grep -qx "PrivateNetwork=true" /usr/lib/systemd/system/trapd-guard.service && grep -qx "CapabilityBoundingSet=CAP_KILL" /usr/lib/systemd/system/trapd-guard.service'
check "both units keep the shared runtime directory" \
    bash -c 'for u in agent guard; do grep -qx "RuntimeDirectoryPreserve=yes" /usr/lib/systemd/system/trapd-$u.service || exit 1; done'
check "apply unit runs /usr/bin and may write /usr/bin" \
    bash -c 'grep -qx "ExecStart=/usr/bin/trapd-agent --apply-update" /usr/lib/systemd/system/trapd-agent-update.service && grep -q "^ReadWritePaths=/usr/bin " /usr/lib/systemd/system/trapd-agent-update.service'
check "no active /usr/local/bin reference in any unit" \
    bash -c '! grep -hv "^[[:space:]]*#" /usr/lib/systemd/system/trapd-agent*.service /usr/lib/systemd/system/trapd-guard.service /usr/lib/systemd/system/trapd-agent-update.path /usr/lib/systemd/system/trapd-trust.service | grep -q /usr/local/bin'
check "logrotate conffile registered" bash -c 'dpkg-query -W -f="\${Conffiles}" trapd-agent | grep -q /etc/logrotate.d/trapd'
check "postinst printed the pairing hint" grep -q 'pairing.txt' /tmp/install1.log

echo "== reinstall keeps operator edits"
echo "# local edit" >> /etc/trapd/agent.env
head -c 64 /dev/zero > /etc/trapd/binary.sig
dpkg -i "$V1" >/dev/null 2>&1 && ok "reinstall succeeds" || fail "reinstall"
check "agent.env edit preserved" grep -qx '# local edit' /etc/trapd/agent.env
check "reinstall removes prior self-update signature" test ! -e /etc/trapd/binary.sig
chmod 0777 /var/lib/trapd-trust
dpkg -i "$V1" >/dev/null 2>&1
check "package keeps the trust dir root-only (resets a loosened mode)" \
    bash -c '[ "$(stat -c "%a %U:%G" /var/lib/trapd-trust)" = "700 root:root" ]'

echo "== policy-rc.d denial: units are enabled but never started"
mkdir -p /run/systemd/system
[[ -e /usr/sbin/policy-rc.d ]] && mv /usr/sbin/policy-rc.d /tmp/policy-rc.d.orig
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
: > /tmp/systemctl.log
PATH="$STUB:$PATH" dpkg -i "$V1" >/dev/null 2>&1 && ok "install under a denying policy succeeds" || fail "install under policy"
check "units still enabled" grep -qx 'enable trapd-agent.service trapd-guard.service trapd-agent-update.path' /tmp/systemctl.log
check "no start/restart under policy" bash -c '! grep -Eq "^(start|try-restart) " /tmp/systemctl.log'
rm -f /usr/sbin/policy-rc.d

echo "== upgrade with systemd present (stubbed systemctl)"
head -c 64 /dev/zero > /etc/trapd/binary.sig
: > /tmp/systemctl.log
PATH="$STUB:$PATH" dpkg -i "$V2" >/tmp/install2.log 2>&1 && ok "upgrade succeeds" || { fail "upgrade"; cat /tmp/install2.log; }
check "binary replaced by v2" grep -q 'v2-binary' /usr/bin/trapd-agent
check "baseline follows the new binary" \
    bash -c '[ "$(cat /etc/trapd/binary.sha256)" = "sha256:$(sha256sum /usr/bin/trapd-agent | cut -d" " -f1)" ]'
check "upgrade removes prior self-update signature" test ! -e /etc/trapd/binary.sig
check "upgrade preserves the release verification key" test -f /etc/trapd-release/release_signing.pub
check "daemon-reload called" grep -qx 'daemon-reload' /tmp/systemctl.log
check "units enabled" grep -qx 'enable trapd-agent.service trapd-guard.service trapd-agent-update.path' /tmp/systemctl.log
check "agent restarted on upgrade" grep -qx 'try-restart trapd-agent.service' /tmp/systemctl.log
check "trust socket enabled and started before the agent" bash -c 'grep -qx "enable trapd-trust.socket" /tmp/systemctl.log && [ "$(grep -nx "start trapd-trust.socket" /tmp/systemctl.log | cut -d: -f1)" -lt "$(grep -nx "try-restart trapd-agent.service" /tmp/systemctl.log | cut -d: -f1)" ]'
check "guard started on upgrade (older packages had none)" grep -qx 'start trapd-guard.service' /tmp/systemctl.log
check "operator edit still there after upgrade" grep -qx '# local edit' /etc/trapd/agent.env

echo "== signed updater leftovers are cleaned on remove"
touch /usr/bin/trapd-agent.prev /usr/bin/.trapd-agent.new /usr/lib/trapd-agent/trapd-agent-exec.prev
echo EXPIRED-CODE > /var/lib/trapd/pairing.txt
: > /tmp/systemctl.log
PATH="$STUB:$PATH" dpkg -r trapd-agent >/dev/null 2>&1 && ok "remove succeeds" || fail "remove"
check "guard, agent and path unit stopped (guard first)" grep -qx 'stop trapd-agent-update.path trapd-guard.service trapd-agent.service' /tmp/systemctl.log
check "trust socket and helper stopped and disabled" bash -c 'grep -qx "stop trapd-trust.socket trapd-trust.service" /tmp/systemctl.log && grep -qx "disable trapd-trust.socket" /tmp/systemctl.log'
check "units disabled" grep -qx 'disable trapd-agent.service trapd-guard.service trapd-agent-update.path' /tmp/systemctl.log
check "binary removed" bash -c '[ ! -e /usr/bin/trapd-agent ]'
check ".prev/.new leftovers removed" \
    bash -c '[ ! -e /usr/bin/trapd-agent.prev ] && [ ! -e /usr/bin/.trapd-agent.new ] && [ ! -e /usr/lib/trapd-agent ]'
check "agent.env kept on remove" test -f /etc/trapd/agent.env
check "state directory kept on remove" test -d /var/lib/trapd
check "expired pairing instructions removed" bash -c '[ ! -e /var/lib/trapd/pairing.txt ]'

echo EXPIRED-CODE > /var/lib/trapd/pairing.txt
PATH="$STUB:$PATH" dpkg -i "$V1" >/tmp/reinstall.log 2>&1 && ok "reinstall after removal succeeds" || fail "reinstall after removal"
check "reinstall never prints an old pairing code" bash -c '! grep -q EXPIRED-CODE /tmp/reinstall.log'

echo "== purge removes identity and config"
echo '{}' > /var/lib/trapd/credentials.json
echo secret > /etc/trapd/agent.key
dpkg -P trapd-agent >/dev/null 2>&1 && ok "purge succeeds" || fail "purge"
check "state, log and config directories gone" \
    bash -c '[ ! -e /var/lib/trapd ] && [ ! -e /var/log/trapd ] && [ ! -e /etc/trapd ] && [ ! -e /etc/trapd-release ]'

echo "== uninstall protection: the gate decides a removal"
dpkg -i /work/protected.deb >/dev/null 2>&1
# The fixture agent cannot execute: the gate fails, so the removal must fail.
! dpkg -r trapd-agent >/dev/null 2>&1 && ok "removal refused when the gate fails" || fail "removal went through a failing gate"
check "package still installed" dpkg -s trapd-agent
# A gate that authorizes: it gets the token file and the used token is removed.
cat > /usr/bin/trapd-agent <<'GATE'
#!/bin/sh
[ "$1" = uninstall-gate ] && echo "$*" > /tmp/gate-args
exit 0
GATE
chmod 0755 /usr/bin/trapd-agent
echo token > /etc/trapd/uninstall.token
dpkg -r trapd-agent >/dev/null 2>&1 && ok "removal allowed when the gate passes" || fail "removal with a passing gate"
check "gate got the default token file" grep -qx 'uninstall-gate --token-file /etc/trapd/uninstall.token' /tmp/gate-args
check "used token file removed" test ! -e /etc/trapd/uninstall.token
dpkg -P trapd-agent >/dev/null 2>&1; rm -rf /etc/trapd /var/lib/trapd /var/log/trapd /tmp/gate-args

echo "== purge does not follow a symlinked data directory"
dpkg -i "$V1" >/dev/null 2>&1
mkdir -p /tmp/precious && echo keep > /tmp/precious/file
dpkg -r trapd-agent >/dev/null 2>&1
rm -rf /var/lib/trapd && ln -s /tmp/precious /var/lib/trapd
dpkg -P trapd-agent >/dev/null 2>&1
check "symlink target untouched" test -f /tmp/precious/file
rm -f /var/lib/trapd; rm -rf /etc/trapd /var/log/trapd

echo "== script-based install is refused"
mkdir -p /usr/local/bin && echo x > /usr/local/bin/trapd-agent
if dpkg -i "$V1" >/tmp/conflict.log 2>&1; then fail "install over install.sh must fail"; else ok "install over install.sh fails"; fi
check "message explains the conflict" grep -q 'script-based install' /tmp/conflict.log
check "package not left half-installed" bash -c '! dpkg -s trapd-agent 2>/dev/null | grep -q "^Status: install ok installed"'
rm -f /usr/local/bin/trapd-agent
echo x > /etc/systemd/system/trapd-agent.service 2>/dev/null || { mkdir -p /etc/systemd/system && echo x > /etc/systemd/system/trapd-agent.service; }
if dpkg -i "$V1" >/dev/null 2>&1; then fail "install over install.sh unit must fail"; else ok "install over install.sh unit fails"; fi
rm -f /etc/systemd/system/trapd-agent.service
echo x > /etc/systemd/system/trapd-guard.service
if dpkg -i "$V1" >/dev/null 2>&1; then fail "install over an install.sh guard unit must fail"; else ok "install over an install.sh guard unit fails"; fi
rm -f /etc/systemd/system/trapd-guard.service

echo "== script installer upgrade after signed self-update (offline fixtures)"
# Run the actual full installer in this disposable container. Only network and
# service calls are stubbed; replacement files and integrity state are real.
# These are production installer prerequisites; retain real verification in tests.
apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 openssl >/tmp/prerequisites.log 2>&1 \
    || { cat /tmp/prerequisites.log; exit 1; }
mkdir -p /etc/trapd /etc/trapd-release /etc/logrotate.d /var/lib/trapd
echo '# operator config' > /etc/trapd/agent.env
echo identity > /var/lib/trapd/device_id
install -m 644 /work/release_signing.pub /etc/trapd-release/release_signing.pub
head -c 64 /dev/zero > /etc/trapd/binary.sig
cat > "$STUB/curl" <<'CURLEOF'
#!/bin/bash
out= url= wfmt=
while (( $# )); do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -w) wfmt="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
# The fixture assets include the channel pointers (stable.json, beta.json).
artifact="${url##*/}"
src="/work/assets/$artifact"
# /work is read-only; per-case extra assets live in /tmp/extra-assets.
[[ -e "/tmp/extra-assets/$artifact" ]] && src="/tmp/extra-assets/$artifact"
# Like real curl without -f: with -w the status is printed and a 404 is not a
# transport error (install.sh treats an absent v2 bundle as the v1 path).
if [[ ! -e "$src" ]]; then
    [[ -n "$wfmt" ]] && { printf 404; exit 0; }
    exit 22
fi
cp "$src" "$out" || exit 22
if [[ "$artifact" == trapd-agent-linux-x86_64 && -n "${TRAPD_INSTALL_TEST_BAD_CHECKSUM:-}" ]]; then
    printf 'tampered binary\n' > "$out"
fi
if [[ -n "$wfmt" ]]; then printf 200; fi
CURLEOF
chmod +x "$STUB/curl"
PATH="$STUB:$PATH" bash /work/install.sh >/tmp/script-install.log 2>&1 \
    && ok "full script reinstall succeeds" || { fail "script reinstall"; cat /tmp/script-install.log; }
check "script replaces the binary" cmp /work/assets/trapd-agent-linux-x86_64 /usr/local/bin/trapd-agent
check "script links trapdctl" test "$(readlink /usr/local/bin/trapdctl)" = trapd-agent
check "script refreshes binary baseline" \
    bash -c '[ "$(cat /etc/trapd/binary.sha256)" = "sha256:$(sha256sum /usr/local/bin/trapd-agent | cut -d" " -f1)" ]'
check "script removes prior self-update signature" test ! -e /etc/trapd/binary.sig
check "script creates the trust dir root-only before start" \
    bash -c '[ "$(stat -c "%a %U:%G" /var/lib/trapd-trust)" = "700 root:root" ]'
# A published v2 bundle is mandatory: an installer without a pinned verifier
# must refuse it, and so must the pinned one when the verifier or the bundle
# does not check out (here: no verifier among the fixtures, bundle is junk).
mkdir -p /tmp/extra-assets && echo '{}' > /tmp/extra-assets/release-linux.bundle.json && echo '{}' > /tmp/extra-assets/release-updater.bundle.json
sed -e 's/^TRAPD_VERIFIER_TAG="[^"]*"$/TRAPD_VERIFIER_TAG=""/' /work/install.sh > /tmp/install-unpinned.sh
if PATH="$STUB:$PATH" bash /tmp/install-unpinned.sh >/tmp/script-bundle.log 2>&1; then
    fail "script install with a bundle but no pinned verifier"; cat /tmp/script-bundle.log
else
    grep -q "pins no release verifier" /tmp/script-bundle.log && ok "bundle without pinned verifier refused" \
        || { fail "bundle refusal reason"; cat /tmp/script-bundle.log; }
fi
if PATH="$STUB:$PATH" bash /work/install.sh >/tmp/script-bundle.log 2>&1; then
    fail "script install with an unverifiable bundle"; cat /tmp/script-bundle.log
else
    grep -q "could not download the pinned release verifier" /tmp/script-bundle.log \
        && ok "unverifiable bundle refused by the pinned installer" \
        || { fail "pinned bundle refusal reason"; cat /tmp/script-bundle.log; }
fi
rm -f /tmp/install-unpinned.sh
rm -rf /tmp/extra-assets
check "script preserves release verification key" cmp /work/release_signing.pub /etc/trapd-release/release_signing.pub
check "script preserves operator config" grep -qx '# operator config' /etc/trapd/agent.env
check "script preserves device identity" grep -qx 'identity' /var/lib/trapd/device_id
check "script installs the guard unit, identical to deploy/trapd-guard.service" \
    cmp /work/trapd-guard.service /etc/systemd/system/trapd-guard.service
check "script enables agent and guard together" grep -q 'enable --now trapd-agent trapd-guard' /tmp/systemctl.log
check "script's agent unit wants the guard and keeps the runtime directory" \
    bash -c 'grep -qx "Wants=trapd-guard.service" /etc/systemd/system/trapd-agent.service && grep -qx "RuntimeDirectoryPreserve=yes" /etc/systemd/system/trapd-agent.service'
head -c 64 /dev/zero > /etc/trapd/binary.sig
before_baseline="$(cat /etc/trapd/binary.sha256)"
if PATH="$STUB:$PATH" TRAPD_INSTALL_TEST_BAD_CHECKSUM=1 bash /work/install.sh >/tmp/script-rejected.log 2>&1; then
    fail "script accepted a failed checksum"
else
    ok "script refuses a failed checksum"
fi
check "rejected script install leaves the old signature" test -f /etc/trapd/binary.sig
[[ "$(cat /etc/trapd/binary.sha256)" == "$before_baseline" ]] \
    && ok "rejected script install leaves baseline unchanged" || fail "rejected install changed baseline"

echo "== migration from install.sh to the package"
# `trapd-agent uninstall` (deploy/test-uninstall-systemd.sh) needs a real agent, so
# this removes the files by hand and leaves the logrotate file, as older hints did.
# The install without a terminal must not cause a prompt for that file.
check "install.sh left its logrotate file" test -f /etc/logrotate.d/trapd
cp /etc/logrotate.d/trapd /tmp/script-logrotate
rm -f /usr/local/bin/trapd-agent /usr/local/bin/trapdctl /usr/local/bin/trapd-update \
      /etc/systemd/system/trapd-agent.service /etc/systemd/system/trapd-guard.service \
      /etc/systemd/system/trapd-agent-update.service /etc/systemd/system/trapd-agent-update.path \
      /etc/systemd/system/trapd-trust.service /etc/systemd/system/trapd-trust.socket \
      /etc/systemd/system/trapd-update.service /etc/systemd/system/trapd-update.timer
PATH="$STUB:$PATH" dpkg -i "$V1" </dev/null >/tmp/migrate.log 2>&1 \
    && ok "dpkg -i after the hint succeeds non-interactively" || { fail "migration dpkg -i"; cat /tmp/migrate.log; }
check "packaged logrotate replaces the install.sh one" bash -c '! cmp -s /tmp/script-logrotate /etc/logrotate.d/trapd && grep -q copytruncate /etc/logrotate.d/trapd'
PATH="$STUB:$PATH" dpkg -P trapd-agent >/dev/null 2>&1
echo "# operator edit" > /etc/logrotate.d/trapd
PATH="$STUB:$PATH" dpkg -i --force-confold "$V1" </dev/null >/tmp/migrate-edit.log 2>&1 \
    && ok "install with an edited logrotate file and --force-confold" || { fail "edited logrotate install"; cat /tmp/migrate-edit.log; }
check "operator-edited logrotate file is kept" grep -qx '# operator edit' /etc/logrotate.d/trapd
PATH="$STUB:$PATH" dpkg -P trapd-agent >/dev/null 2>&1

echo
if [[ "$FAILS" -eq 0 ]]; then echo "CONTAINER TESTS PASSED"; else echo "CONTAINER TESTS FAILED: $FAILS"; exit 1; fi
