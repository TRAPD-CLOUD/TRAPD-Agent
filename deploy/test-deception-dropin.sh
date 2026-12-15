#!/usr/bin/env bash
# The honeytoken drop-in exists twice: as deploy/trapd-agent-deception.conf
# (shipped in the .deb) and as a heredoc inside install.sh, which must work when
# fetched on its own. This fails when the two drift apart, and when the opt-in
# is no longer off by default.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$HERE/trapd-agent-deception.conf"
INSTALL="$HERE/install.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# [Service] section of the file vs. the heredoc body written by install.sh.
sed -n '/^\[Service\]/,$p' "$CONF" > "$TMP/file.service"
awk '
    /cat > "\$DECEPTION_DROPIN_FILE" <<.EOF.$/ { inside = 1; next }
    inside && /^EOF$/ { exit }
    inside { print }
' "$INSTALL" | sed -n '/^\[Service\]/,$p' > "$TMP/script.service"

[[ -s "$TMP/file.service" && -s "$TMP/script.service" ]] || { echo "FAIL: drop-in section not found" >&2; exit 1; }
diff -u "$TMP/file.service" "$TMP/script.service" || { echo "FAIL: install.sh drop-in differs from $CONF" >&2; exit 1; }
echo "ok   install.sh drop-in matches trapd-agent-deception.conf"

grep -q '^\[Service\]$' "$CONF" && ok=1 || ok=0
[[ "$ok" == 1 ]] || { echo "FAIL: no [Service] section" >&2; exit 1; }
grep -q 'TRAPD_ENABLE_DECEPTION:-}" == "1"' "$INSTALL" && echo "ok   drop-in is opt-in" || { echo "FAIL: opt-in guard missing" >&2; exit 1; }
# The base unit must stay hardened: the drop-in is the only place that lifts it.
for f in "$HERE/trapd-agent.service"; do
    grep -q '^ProtectHome=read-only' "$f" && grep -q '^ProtectSystem=strict' "$f" \
        && ! grep -q 'CAP_DAC_OVERRIDE' <(grep -v '^[[:space:]]*#' "$f") \
        && echo "ok   base unit stays hardened" || { echo "FAIL: base unit lost its hardening" >&2; exit 1; }
done
grep -q '^ReadOnlyPaths=-/var/lib/trapd-trust$' "$CONF" \
    && echo "ok   drop-in keeps the trust state read-only" || { echo "FAIL: drop-in makes /var/lib/trapd-trust writable" >&2; exit 1; }
# #339: a re-run must stop the running agent before it writes protected files
# (binary, units, the drop-in dir), or the agent reports its own install as
# Critical tamper. The stop must precede the first such write.
stop_line=$(grep -n '^    if ! systemctl stop "\${stop_units\[@\]}"; then$' "$INSTALL" | head -1 | cut -d: -f1)
first_write=$(grep -nE '^install -m .*RELEASE_KEY_FILE|^install -m .*INSTALL_BIN' "$INSTALL" | head -1 | cut -d: -f1)
dropin_line=$(grep -n 'install -d -m 0755 "\$DECEPTION_DROPIN_DIR"' "$INSTALL" | head -1 | cut -d: -f1)
[[ -n "$stop_line" && -n "$first_write" && -n "$dropin_line" && "$stop_line" -lt "$first_write" && "$stop_line" -lt "$dropin_line" ]] \
    && echo "ok   install.sh stops the running agent before writing protected files" \
    || { echo "FAIL: install.sh writes protected files before stopping a running agent" >&2; exit 1; }
marker_line=$(grep -n '^    write_planned_stop_marker$' "$INSTALL" | head -1 | cut -d: -f1)
[[ -n "$marker_line" && "$marker_line" -lt "$stop_line" ]] \
    && echo "ok   planned-stop marker is written before the stop" \
    || { echo "FAIL: no planned-stop marker before stopping the agent" >&2; exit 1; }
grep -q '"$dir}/authorized_stop.json"\|${dir}/authorized_stop.json' "$INSTALL" \
    && echo "ok   marker path matches stop_marker.rs" || { echo "FAIL: marker path" >&2; exit 1; }
flag_line=$(grep -n '^    AGENT_STOPPED_FOR_INSTALL=1$' "$INSTALL" | head -1 | cut -d: -f1)
[[ -n "$flag_line" && "$flag_line" -lt "$stop_line" ]] \
    && echo "ok   recovery flag is set before the stop" \
    || { echo "FAIL: recovery flag set after the stop (partial stop is not undone)" >&2; exit 1; }
grep -q 'systemctl start trapd-agent.service || true' "$INSTALL" \
    && echo "ok   failed install restarts a stopped agent" || { echo "FAIL: no restart on failed install" >&2; exit 1; }
bash -n "$INSTALL" && echo "ok   bash -n install.sh"
