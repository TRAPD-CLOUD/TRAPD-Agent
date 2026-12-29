#!/usr/bin/env bash
# TRAPD Agent Installer
#
# Review this installer from a trusted distribution channel. For unattended
# enrollment, provision /etc/trapd/enrollment.token as root with mode 0600.
# Without a provisioned token, a backend-connected agent uses device pairing.
#   sudo TRAPD_BACKEND_URL=https://api.example.com \
#        TRAPD_RELEASE_PUBKEY_B64=<independently-obtained-public-key> bash install.sh
#
# Optional: TRAPD_ENABLE_DECEPTION=1 also installs the systemd drop-in that lets
# the agent plant honeytoken decoys in /home, /root, /srv and /opt (see
# deploy/trapd-agent-deception.conf). Off by default; an existing drop-in is kept.
#
# Releases come only from the release CDN: the version is read from
# https://updates.trapd.de/agent/channels/<channel>.json and the artifacts from
# https://updates.trapd.de/agent/releases/<tag>/. TRAPD_UPDATE_CHANNEL selects
# the channel: stable (default) or beta.
set -euo pipefail
if [[ -n "${TRAPD_ENROLL_TOKEN:-}" ]]; then
    echo "Use /etc/trapd/enrollment.token or device pairing for enrollment." >&2
    exit 1
fi

BINARY_NAME="trapd-agent-linux-x86_64"
EBPF_BINARY_NAME="trapd-agent-exec"
INSTALL_BIN="/usr/local/bin/trapd-agent"
EBPF_INSTALL_DIR="/usr/lib/trapd-agent"
EBPF_INSTALL_BIN="${EBPF_INSTALL_DIR}/trapd-agent-exec"
UPDATE_BIN="/usr/local/bin/trapd-update"
SERVICE_FILE="/etc/systemd/system/trapd-agent.service"
GUARD_SERVICE_FILE="/etc/systemd/system/trapd-guard.service"
SLEEP_HOOK_FILE="/usr/lib/systemd/system-sleep/trapd-agent"
UPDATE_SERVICE_FILE="/etc/systemd/system/trapd-update.service"
UPDATE_TIMER_FILE="/etc/systemd/system/trapd-update.timer"
DECEPTION_DROPIN_DIR="/etc/systemd/system/trapd-agent.service.d"
DECEPTION_DROPIN_FILE="${DECEPTION_DROPIN_DIR}/deception.conf"
LOGROTATE_FILE="/etc/logrotate.d/trapd"
ENV_DIR="/etc/trapd"
LOG_DIR="/var/log/trapd"
STATE_DIR="/var/lib/trapd"

# ── Preflight checks ────────────────────────────────────────────────────────
for cmd in curl systemctl sha256sum; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: '$cmd' is required but not installed." >&2
        exit 1
    fi
done

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root (sudo)." >&2
    exit 1
fi

# BEGIN GENERATED RELEASE VERIFIER
# Shared bootstrap verifier. Embedded into standalone scripts by
# deploy/embed-release-verifier.py; never fetch or execute a remote verifier.
release_verifier() {
    python3 -I - "$@" <<'TRAPD_VERIFY_PY'
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def reject(message):
    raise ValueError(message)


def protected_key(path):
    for entry in (path.parent, path):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            reject("release key and directory must be root-owned, non-symlink and not group/world writable")
    if not path.is_file():
        reject("release key must be a regular file")
    raw = path.read_bytes()
    if len(raw) != 32:
        reject("release key must contain exactly 32 raw Ed25519 public-key bytes")
    return raw


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            reject("duplicate JSON key")
        result[key] = value
    return result


def parse(text):
    return json.loads(text, object_pairs_hook=unique_object)


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        reject("release version must be MAJOR.MINOR.PATCH")
    return tuple(map(int, value.split(".")))


try:
    mode, key_name, stage_name, *args = sys.argv[1:]
    key, stage = Path(key_name), Path(stage_name)
    if mode in ("install", "update"):
        supplied = os.environ.get("TRAPD_RELEASE_PUBKEY_B64", "") if mode == "install" else ""
        if supplied:
            if key.parent.exists() or key.parent.is_symlink():
                info = key.parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    reject("release key directory must be root-owned, non-symlink and not group/world writable")
            raw = base64.b64decode(supplied, validate=True)
            if len(raw) != 32:
                reject("TRAPD_RELEASE_PUBKEY_B64 must decode to exactly 32 bytes")
            if key.exists() or key.is_symlink():
                if protected_key(key) != raw:
                    reject("supplied release key differs from pinned key; rotate trust out-of-band")
        else:
            raw = protected_key(key)
        (stage / "release-key.raw").write_bytes(raw)
        # RFC 8410 SubjectPublicKeyInfo wrapping the existing raw Ed25519 key.
        (stage / "release-key.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + raw)
    elif mode == "channel":
        # Unsigned pointer: it only selects which release to fetch. Signatures,
        # digests and the downgrade rule below still decide what is installed.
        (channel,) = args
        if channel not in ("stable", "beta"):
            reject("release channel must be stable or beta")
        pointer = stage / "channel.json"
        if pointer.stat().st_size > 4096:
            reject("release channel pointer too large")
        data = parse(pointer.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) != {"channel", "version", "tag"} or data["channel"] != channel:
            reject("malformed release channel pointer")
        version(data["version"])
        if data["tag"] != "v" + data["version"]:
            reject("release channel pointer tag does not match its version")
        print(data["tag"])
    elif mode == "verify":
        tag, current = args
        if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", tag):
            reject("unsafe or unsupported release tag")
        expected_version = tag.removeprefix("v")
        if current and version(expected_version) < version(current):
            reject("refusing release downgrade")
        # The signed URL binds each artifact to this tag and asset name. It names
        # where the release was published (GitHub today, the release CDN later),
        # not where this script downloaded it from: the bytes are checked below.
        allowed = [base + tag + "/" for base in ("https://github.com/trapd-cloud/trapd-agent/releases/download/", "https://updates.trapd.de/agent/releases/")]

        def artifact(spec, name):
            if not isinstance(spec, dict) or spec.get("url") not in [prefix + name for prefix in allowed]:
                reject("signed artifact URL/name does not match requested release")
            size = spec.get("size")
            digest = spec.get("sha256")
            if type(size) is not int or not 0 < size <= 200 * 1024 * 1024:
                reject("invalid signed artifact size")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                reject("invalid signed digest")
            path = stage / name
            if path.stat().st_size != size:
                reject("artifact size differs from signed size: " + name)
            hasher = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
            if hasher.hexdigest() != digest:
                reject("artifact differs from signed digest: " + name)

        for statement_name, asset_name in (("release-linux.json", "trapd-agent-linux-x86_64"), ("release-updater.json", "trapd-update.sh")):
            statement = stage / statement_name
            if statement.stat().st_size > 65536:
                reject("release statement too large")
            blob = parse(statement.read_text(encoding="utf-8"))
            if not isinstance(blob, dict) or set(blob) != {"payload", "signature"} or not isinstance(blob["payload"], str):
                reject("malformed signed release")
            signature = base64.b64decode(blob["signature"], validate=True)
            if len(signature) != 64:
                reject("invalid Ed25519 signature length")
            payload_path, sig_path = stage / "payload", stage / "signature"
            payload_path.write_bytes(blob["payload"].encode("utf-8"))
            sig_path.write_bytes(signature)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(stage / "release-key.der"), "-in", str(payload_path), "-sigfile", str(sig_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            payload = parse(blob["payload"])
            if not isinstance(payload, dict) or payload.get("version") != expected_version or payload.get("os") != "linux" or payload.get("arch") != "x86_64":
                reject("signed release version/platform mismatch")
            artifact(payload, asset_name)
            if asset_name == "trapd-agent-linux-x86_64":
                artifact(payload.get("ebpf"), "trapd-agent-exec")
                # binary.sig anchors the agent's startup integrity check in the
                # pinned key, so a rewritten binary.sha256 cannot vouch for a
                # swapped binary. Verified here like the statement itself.
                binary_sig = stage / "binary.sig"
                binary_sig.unlink(missing_ok=True)
                encoded = payload.get("binary_signature")
                if encoded is not None:
                    if not isinstance(encoded, str):
                        reject("malformed binary signature")
                    raw_sig = base64.b64decode(encoded, validate=True)
                    if len(raw_sig) != 64:
                        reject("invalid binary signature length")
                    digest_path, check_path = stage / "binary.digest", stage / "binary.sig.check"
                    digest_path.write_bytes(bytes.fromhex(payload["sha256"]))
                    check_path.write_bytes(raw_sig)
                    try:
                        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(stage / "release-key.der"), "-in", str(digest_path), "-sigfile", str(check_path)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except subprocess.CalledProcessError:
                        reject("binary signature does not verify under the pinned release key")
                    binary_sig.write_bytes(raw_sig)
    else:
        reject("unknown verification mode")
except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError) as error:
    print("ERROR: release verification failed: " + str(error), file=sys.stderr)
    sys.exit(1)
TRAPD_VERIFY_PY
}

prepare_release_verification() {
    for cmd in python3 openssl curl sha256sum sort; do
        command -v "$cmd" >/dev/null || { echo "ERROR: $cmd is required for signed releases." >&2; return 1; }
    done
    # Ed25519 pkeyutl -rawin needs OpenSSL 3 or newer. Verification also fails
    # closed if the installed provider does not support Ed25519.
    case "$(openssl version)" in
        "OpenSSL 3."*|"OpenSSL 4."*) ;;
        *) echo "ERROR: OpenSSL 3 or newer is required." >&2; return 1 ;;
    esac
    RELEASE_STAGE="$(mktemp -d /tmp/trapd-release.XXXXXXXX)"
    trap 'rm -rf "$RELEASE_STAGE"' EXIT
    release_verifier "$1" "$RELEASE_KEY_FILE" "$RELEASE_STAGE"
}

# Single source of releases: the release CDN. There is deliberately no fallback
# to another download location.
RELEASE_CDN="https://updates.trapd.de/agent"

# Sets LATEST_TAG from the channel pointer (TRAPD_UPDATE_CHANNEL, default stable).
resolve_release_tag() {
    local channel="${TRAPD_UPDATE_CHANNEL:-stable}"
    case "$channel" in
        stable|beta) ;;
        *) echo "ERROR: TRAPD_UPDATE_CHANNEL must be stable or beta." >&2; return 1 ;;
    esac
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 4096 "$RELEASE_CDN/channels/$channel.json" -o "$RELEASE_STAGE/channel.json"
    LATEST_TAG="$(release_verifier channel "$RELEASE_KEY_FILE" "$RELEASE_STAGE" "$channel")"
}

# Pinned standalone v2 verifier (crates/trapd-verify-release), published by an
# earlier release. Committed here rather than taken from the release being
# installed, so a compromised release cannot bring its own verifier. Empty
# until the first release that ships the verifier: while empty, a release that
# carries a v2 bundle is refused (fail closed), never silently checked as v1.
TRAPD_VERIFIER_TAG="v0.7.16"
TRAPD_VERIFIER_SHA256_X86_64="1d56a74f81906568a9141a19b854e540c7f39f21416ff3d1ba89fe263d3defb0"
TRAPD_VERIFIER_SHA256_AARCH64="238cc2083dbd92b91863856697c05395405040662842710c23de038aa59e86e2"
# Out-of-band root set, used only while the verifier's compiled root set is
# empty (same rule as the agent).
RELEASE_ROOT_SET_FILE="/etc/trapd-release/root-set.json"

# Fetch an optional release asset. Returns 0 if present, 1 if absent, 2 on any
# other failure. The CDN answers a missing key with 403 (no ListBucket).
fetch_optional_asset() {
    local code
    code="$(curl -sS --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 65536 -o "$2" -w '%{http_code}' "$1")" || return 2
    case "$code" in
        200) return 0 ;;
        403|404) rm -f "$2"; return 1 ;;
        *) rm -f "$2"; return 2 ;;
    esac
}

# Download the pinned verifier and check its digest before it ever runs.
stage_pinned_verifier() {
    local pin name
    case "$(uname -m)" in
        x86_64) pin="$TRAPD_VERIFIER_SHA256_X86_64"; name="trapd-verify-release-linux-x86_64" ;;
        aarch64) pin="$TRAPD_VERIFIER_SHA256_AARCH64"; name="trapd-verify-release-linux-aarch64" ;;
        *) echo "ERROR: no pinned release verifier for $(uname -m)." >&2; return 1 ;;
    esac
    if [[ -z "$TRAPD_VERIFIER_TAG" || ! "$pin" =~ ^[0-9a-f]{64}$ ]]; then
        echo "ERROR: release carries a v2 bundle but this installer pins no release verifier; refusing." >&2
        return 1
    fi
    [[ "$TRAPD_VERIFIER_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid pinned verifier tag." >&2; return 1; }
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 120 --max-filesize 33554432 \
        "${RELEASE_CDN}/releases/${TRAPD_VERIFIER_TAG}/${name}" -o "$RELEASE_STAGE/trapd-verify-release" \
        || { echo "ERROR: could not download the pinned release verifier ${TRAPD_VERIFIER_TAG}; refusing." >&2; rm -f "$RELEASE_STAGE/trapd-verify-release"; return 1; }
    if [[ "$(sha256sum "$RELEASE_STAGE/trapd-verify-release" | awk '{print $1}')" != "$pin" ]]; then
        echo "ERROR: release verifier digest differs from the pinned digest; refusing." >&2
        rm -f "$RELEASE_STAGE/trapd-verify-release"
        return 1
    fi
    chmod 0700 "$RELEASE_STAGE/trapd-verify-release"
}

# Verify one v2 bundle with the pinned verifier. Extra args are passed through.
verify_v2_bundle() {
    local bundle="$1" asset="$2" out
    shift 2
    if ! out="$("$RELEASE_STAGE/trapd-verify-release" --bundle "$RELEASE_STAGE/$bundle" \
        --root-set-fallback "$RELEASE_ROOT_SET_FILE" \
        --expect-version "${LATEST_TAG#v}" --expect-os linux --expect-arch x86_64 \
        --expect-asset-name "$asset" --artifact "$RELEASE_STAGE/$asset" "$@")"; then
        echo "ERROR: v2 release verification failed for $asset: $out" >&2
        return 1
    fi
    [[ "$out" == *'"result":"ok"'* ]] || { echo "ERROR: unexpected verifier output: $out" >&2; return 1; }
}

stage_verified_release() {
    local name base="${RELEASE_CDN}/releases/${LATEST_TAG}" linux_bundle=1 updater_bundle=1 rc
    [[ "$LATEST_TAG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid release tag." >&2; return 1; }
    # A v2 bundle, when published, is mandatory: it replaces the v1 statement.
    fetch_optional_asset "$base/release-linux.bundle.json" "$RELEASE_STAGE/release-linux.bundle.json" || { rc=$?; [[ $rc -eq 1 ]] || { echo "ERROR: cannot fetch release bundle." >&2; return 1; }; linux_bundle=0; }
    fetch_optional_asset "$base/release-updater.bundle.json" "$RELEASE_STAGE/release-updater.bundle.json" || { rc=$?; [[ $rc -eq 1 ]] || { echo "ERROR: cannot fetch release bundle." >&2; return 1; }; updater_bundle=0; }
    if [[ $linux_bundle -ne $updater_bundle ]]; then
        echo "ERROR: release publishes only part of its v2 bundles; refusing." >&2
        return 1
    fi
    if [[ $linux_bundle -eq 0 ]]; then
        for name in release-linux.json release-updater.json; do
            curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 --max-filesize 65536 "$base/$name" -o "$RELEASE_STAGE/$name"
        done
    else
        stage_pinned_verifier
    fi
    for name in "$BINARY_NAME" "$EBPF_BINARY_NAME" trapd-update.sh; do
        curl -fsSL --proto '=https' --proto-redir '=https' --max-time 300 --max-filesize 209715200 "$base/$name" -o "$RELEASE_STAGE/$name"
    done
    if [[ $linux_bundle -eq 0 ]]; then
        release_verifier verify "$RELEASE_KEY_FILE" "$RELEASE_STAGE" "$LATEST_TAG" "$CURRENT_VERSION"
        return
    fi
    # Same downgrade rule as the v1 path.
    if [[ -n "$CURRENT_VERSION" && "$(printf '%s\n%s\n' "$CURRENT_VERSION" "${LATEST_TAG#v}" | sort -V | head -n1)" != "$CURRENT_VERSION" ]]; then
        echo "ERROR: refusing release downgrade." >&2
        return 1
    fi
    verify_v2_bundle release-linux.bundle.json "$BINARY_NAME" \
        --expect-ebpf-asset-name "$EBPF_BINARY_NAME" --ebpf-artifact "$RELEASE_STAGE/$EBPF_BINARY_NAME"
    verify_v2_bundle release-updater.bundle.json trapd-update.sh
}

# Install the verified binary.sig staged by the v1 path into config dir $1, or
# remove a stale one. A v2 bundle stages none: its signature is under a
# delegated key the agent only knows once its trust state caches the delegation.
install_binary_signature() {
    if [[ -f "$RELEASE_STAGE/binary.sig" ]]; then
        install -m 0600 -o root -g root "$RELEASE_STAGE/binary.sig" "$1/.binary.sig.new"
        mv -f "$1/.binary.sig.new" "$1/binary.sig"
    else
        # Also what the guard remembers of the previous signature: it would
        # refuse to start the agent from this release.
        rm -f "$1/binary.sig" /var/lib/trapd/binary_signature.json
    fi
}
# END GENERATED RELEASE VERIFIER

RELEASE_KEY_DIR="/etc/trapd-release"
RELEASE_KEY_FILE="${RELEASE_KEY_DIR}/release_signing.pub"
prepare_release_verification install
CURRENT_VERSION=""
if [[ -e "$INSTALL_BIN" ]]; then
    CURRENT_VERSION="$("$INSTALL_BIN" --version | awk '{print $2}' | sed 's/^v//')"
    [[ -n "$CURRENT_VERSION" ]] || { echo "ERROR: installed version unavailable; refusing replacement." >&2; exit 1; }
fi

# ── Resolve the release from the channel pointer ────────────────────────────
# TRAPD_UPDATE_CHANNEL=stable (default) or beta selects the pointer on the
# release CDN; anything else is refused.
echo "Fetching ${TRAPD_UPDATE_CHANNEL:-stable} release pointer..."
resolve_release_tag
echo "Release: ${LATEST_TAG}"

# Stage and authenticate the entire set before installing any executable.
# A compromised mirror may replace hashes too; only the independent release
# key can authorize the exact version, names, sizes and bytes installed here.
stage_verified_release

AGENT_STOPPED_FOR_INSTALL=0
# Replaces the verifier's staging-cleanup trap; keeps that cleanup.
install_exit() {
    local rc=$?
    [[ -n "${RELEASE_STAGE:-}" ]] && rm -rf "$RELEASE_STAGE"
    if [[ "$rc" -ne 0 && "$AGENT_STOPPED_FOR_INSTALL" == 1 ]]; then
        echo "Install failed; restarting the previously running agent." >&2
        systemctl start trapd-agent.service || true
        systemctl cat trapd-guard.service &>/dev/null && { systemctl start trapd-guard.service || true; }
    fi
}
trap install_exit EXIT

# Re-run / upgrade: stop the running pair before touching anything the agent's
# tamper watcher protects (binary, units, drop-ins, keys). Writing them under a
# running agent raises Critical agent-tamper signals for a legitimate install
# (#339). `systemctl enable --now` below starts the pair again; on a failed
# install the EXIT trap restarts what was running.
# The stop is planned: write the single-use, <= 5 min planned-stop marker the
# agent consumes on SIGTERM (agent/src/selfprotect/stop_marker.rs), so it sends
# informational selfprotect.service_stop_authorized instead of the high
# service_stop_requested. Root-only path, same trust as every other installer
# write; the agent re-validates lifetime and shape and consumes it once.
write_planned_stop_marker() {
    local dir="${STATE_DIR}/maintenance" now tmp
    now="$(date +%s)"
    install -d -m 0700 -o root -g root "$dir"
    tmp="$(mktemp "${dir}/.authorized_stop.XXXXXX")"
    printf '{"v":1,"reason":"upgrade","issued_at":%s,"expires_at":%s}\n' "$now" "$((now + 300))" > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "${dir}/authorized_stop.json"
}
if systemctl is-active --quiet trapd-agent.service; then
    echo "Stopping running TRAPD agent for the install..."
    write_planned_stop_marker
    # Set before the stop: a stop that fails half-way (process killed, job
    # failed) must still be undone by the EXIT trap.
    AGENT_STOPPED_FOR_INSTALL=1
    stop_units=(trapd-agent.service)
    # Older layouts have no guard unit; stopping a missing unit fails.
    if systemctl cat trapd-guard.service &>/dev/null; then
        stop_units+=(trapd-guard.service)
    fi
    if ! systemctl stop "${stop_units[@]}"; then
        rm -f "${STATE_DIR}/maintenance/authorized_stop.json"
        exit 1
    fi
fi

install -d -m 0755 -o root -g root "$RELEASE_KEY_DIR"
install -m 0644 -o root -g root "$RELEASE_STAGE/release-key.raw" "$RELEASE_KEY_FILE"
install -m 0755 "$RELEASE_STAGE/$BINARY_NAME" "${INSTALL_BIN}.new"
mv -f "${INSTALL_BIN}.new" "$INSTALL_BIN"
ln -sfn trapd-agent "$(dirname "$INSTALL_BIN")/trapdctl"
install -d -m 0755 "$EBPF_INSTALL_DIR"
install -m 0644 "$RELEASE_STAGE/$EBPF_BINARY_NAME" "$EBPF_INSTALL_BIN"
command -v restorecon &>/dev/null && restorecon -F "$INSTALL_BIN" "$EBPF_INSTALL_BIN" || true
mkdir -p "$ENV_DIR"
echo "sha256:$(sha256sum "$INSTALL_BIN" | awk '{print $1}')" > "${ENV_DIR}/binary.sha256"
chmod 600 "${ENV_DIR}/binary.sha256"
# binary.sig: the release's own signature over the binary digest, verified
# above under the pinned key. Without it a root attacker could swap the binary
# and rewrite binary.sha256 unnoticed (#337). A prior signature can never
# authenticate this new binary, so it is removed when the release has none.
# The independently provisioned release verification key is preserved.
install_binary_signature "$ENV_DIR"

# ── Create directories ───────────────────────────────────────────────────────
# systemd's StateDirectory=/LogsDirectory= also create these, but doing it here
# keeps a manual (non-systemd) run working too.
if [[ -L "$LOG_DIR" ]]; then
    echo "ERROR: refusing symlink log directory ${LOG_DIR}." >&2
    exit 1
fi
mkdir -p "$ENV_DIR" "$LOG_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR"
chmod 700 "$LOG_DIR"
# The config dir holds agent.env (enrollment token + backend URL), the mTLS
# client key (agent.key) and CA certs.  Make it owner-only so an unprivileged
# user cannot even enumerate which sensitive files are present.
chmod 700 "$ENV_DIR"

# Control-channel hardening (fail-closed). Provision BEFORE first start:
#   - ${ENV_DIR}/ca.crt              PEM CA that pins the backend. REQUIRED unless
#                                    TRAPD_TLS_ALLOW_SYSTEM_ROOTS=1 is set; without
#                                    it the agent refuses to connect at all.
#   - ${ENV_DIR}/command_signing.pub raw 32-byte Ed25519 public key used to verify
#                                    BOTH signed response-commands AND the remote
#                                    config; without it remote config is rejected.

# ── Write agent.env (from env vars if provided) ──────────────────────────────
ENV_FILE="${ENV_DIR}/agent.env"

# Strip any trailing slash from the backend URL so the agent never builds
# double-slash request paths.
TRAPD_BACKEND_URL="${TRAPD_BACKEND_URL:-}"
TRAPD_BACKEND_URL="${TRAPD_BACKEND_URL%/}"

if [[ -n "${TRAPD_BACKEND_URL}" && ! -f "$ENV_FILE" ]]; then
    echo "Writing agent config to ${ENV_FILE}..."
    cat > "$ENV_FILE" <<ENVEOF
TRAPD_BACKEND_URL=${TRAPD_BACKEND_URL}
TRAPD_OUTPUT=file
RUST_LOG=info
ENVEOF
    chmod 600 "$ENV_FILE"
    echo "Config written — agent will enroll automatically on first start."
elif [[ -f "$ENV_FILE" ]]; then
    echo "Keeping existing ${ENV_FILE} (not overwriting)."
else
    echo ""
    echo "⚠️  TRAPD_BACKEND_URL not set."
    echo "   Edit ${ENV_FILE} before starting the agent:"
    cat > "$ENV_FILE" <<ENVEOF
TRAPD_BACKEND_URL=https://your-backend.example.com
TRAPD_OUTPUT=file
RUST_LOG=info
ENVEOF
    chmod 600 "$ENV_FILE"
fi

# ── Write trapd-agent.service (hardened, $HOME-independent) ───────────────────
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=TRAPD Security Agent
Documentation=https://github.com/trapd-cloud/trapd-agent
After=network.target network-online.target
Wants=network-online.target
Wants=trapd-guard.service

[Service]
ExecStart=/usr/local/bin/trapd-agent
Restart=always
RestartSec=5
TimeoutStopSec=30
UMask=0077

Environment=TRAPD_OUTPUT=file
Environment=RUST_LOG=info
# Canonical, \$HOME-independent locations.  Setting these explicitly means the
# agent never depends on systemd providing \$HOME (it does not for system
# services) — this was the historical enrollment crash-loop root cause.
Environment=TRAPD_STATE_DIR=${STATE_DIR}
Environment=TRAPD_CONFIG_DIR=${ENV_DIR}
Environment=TRAPD_LOG_DIR=${LOG_DIR}
Environment=HOME=${STATE_DIR}
Environment=TRAPD_EBPF_PATH=${EBPF_INSTALL_BIN}
EnvironmentFile=-/etc/trapd/agent.env
UnsetEnvironment=TRAPD_ENROLL_TOKEN

# systemd creates/owns these with correct permissions on every start.
StateDirectory=trapd
StateDirectoryMode=0700
LogsDirectory=trapd
LogsDirectoryMode=0700
ConfigurationDirectory=trapd
ConfigurationDirectoryMode=0700
# Control channel to the guard (/run/trapd/guard.sock); see trapd-guard.service.
RuntimeDirectory=trapd
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes

# ── Hardening ────────────────────────────────────────────────────────────────
ProtectSystem=strict
# read-only (not hidden): FIM and ransomware-watch must see /home and /root,
# while the agent itself still cannot modify them.
ProtectHome=read-only
# false: the agent must watch the REAL /tmp for ransomware/dropper activity. A
# private tmpfs is a separate filesystem (own inodes) and would hide all host
# /tmp writes — unlike the bind-mounted, read-only /home above where inotify
# still sees changes.
PrivateTmp=false
ReadWritePaths=-/etc/trapd -/var/lib/trapd -/var/log/trapd
NoNewPrivileges=true
# Capabilities for eBPF loading, network containment and file quarantine.
# CAP_DAC_READ_SEARCH lets the (root) agent read root-owned/0640 logs such as
# /var/log/auth.log and hash files under /home, /root for FIM (read-only).
# CAP_KILL permits response signals to processes owned by other users.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE CAP_BPF CAP_PERFMON CAP_NET_RAW CAP_IPC_LOCK CAP_LINUX_IMMUTABLE CAP_DAC_READ_SEARCH CAP_KILL CAP_CHOWN CAP_FOWNER
MemoryDenyWriteExecute=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true
ProtectControlGroups=true
SystemCallFilter=@system-service @network-io @file-system @process bpf perf_event_open
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

# ── Write trapd-guard.service (second service of the guard pair) ──────────────
# Kept identical to deploy/trapd-guard.service (checked by deploy/deb/test-deb.sh).
cat > "$GUARD_SERVICE_FILE" <<'EOF'
[Unit]
Description=TRAPD Guard (watches the TRAPD Security Agent)
Documentation=https://github.com/trapd-cloud/trapd-agent
# The guard pair: this unit and trapd-agent.service watch each other (see
# agent/src/selfprotect/guard). A stop or restart of the agent unit stops or
# restarts the guard with it, so an operator's `systemctl stop trapd-agent`
# leaves both down. The guard never restarts the agent with `systemctl restart`
# (that would propagate back here); it only ever uses `systemctl start`.
PartOf=trapd-agent.service
After=trapd-agent.service

[Service]
ExecStart=/usr/local/bin/trapd-agent guard
# A clean exit (an authorized stop of the pair) stays stopped; a kill, crash or
# signal brings the guard back.
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
UMask=0077

Environment=RUST_LOG=info
Environment=TRAPD_STATE_DIR=/var/lib/trapd
Environment=TRAPD_CONFIG_DIR=/etc/trapd
Environment=TRAPD_LOG_DIR=/var/log/trapd
Environment=HOME=/var/lib/trapd
EnvironmentFile=-/etc/trapd/agent.env
UnsetEnvironment=TRAPD_ENROLL_TOKEN

# The control channel (/run/trapd/guard.sock, 0600) and the records the guard
# leaves for the agent (/var/lib/trapd/guard-events). Both units declare the
# runtime directory and keep it, so neither one's stop removes the other's socket.
RuntimeDirectory=trapd
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
StateDirectory=trapd
StateDirectoryMode=0700
LogsDirectory=trapd
LogsDirectoryMode=0700
ConfigurationDirectory=trapd
ConfigurationDirectoryMode=0700

# ── Hardening ─────────────────────────────────────────────────────────────────
# The guard reads /proc/<pid>, hashes the agent binary, writes a few small
# records and runs `systemctl start`. It needs none of the agent's sensor
# capabilities and no network at all.
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=-/var/lib/trapd -/var/log/trapd -/run/trapd
NoNewPrivileges=true
# CAP_KILL: SIGKILL a hung (SIGSTOPped) agent before it is restarted.
CapabilityBoundingSet=CAP_KILL
AmbientCapabilities=
MemoryDenyWriteExecute=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true
ProtectControlGroups=true
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=true
# AF_UNIX: the control channel and systemctl's private manager socket.
RestrictAddressFamilies=AF_UNIX
PrivateNetwork=true
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

# ── Optional: honeytoken drop-in (opt-in) ────────────────────────────────────
# The base unit above is read-only for /home and /root, so decoys planted there
# fail. Installed only on request, because it widens what a compromised agent
# could modify. Kept on later runs, so a re-install does not silently drop it.
if [[ "${TRAPD_ENABLE_DECEPTION:-}" == "1" ]]; then
    install -d -m 0755 "$DECEPTION_DROPIN_DIR"
    cat > "$DECEPTION_DROPIN_FILE" <<'EOF'
# Opt-in: lets the agent plant honeytoken decoys on this host. Keep identical to
# the [Service] section of deploy/trapd-agent-deception.conf (checked in CI).
[Service]
ProtectSystem=full
ProtectHome=false
# Merged with the base unit's CapabilityBoundingSet.
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
# ProtectSystem=full leaves /var writable: keep the update chain's trust state
# (epoch floors) read-only for the agent, as under the base unit.
ReadOnlyPaths=-/var/lib/trapd-trust
EOF
    chmod 644 "$DECEPTION_DROPIN_FILE"
    echo "Honeytoken drop-in installed (${DECEPTION_DROPIN_FILE})."
elif [[ -f "$DECEPTION_DROPIN_FILE" ]]; then
    echo "Keeping existing honeytoken drop-in (${DECEPTION_DROPIN_FILE})."
fi

# ── Suspend announcement hook (identical to deploy/trapd-agent-sleep) ────────
install -d -m 0755 "$(dirname "$SLEEP_HOOK_FILE")"
cat > "$SLEEP_HOOK_FILE" <<'HOOK'
#!/bin/sh
# systemd-sleep hook: tell the TRAPD agent the host is about to suspend, so the
# backend expects the coming silence instead of reporting a silent agent.
# The agent sends one final heartbeat on SIGUSR2 (bounded to 1.5 s); the short
# wait gives it that time before the host suspends. Never blocks suspend: the
# hook always exits 0.
case "$1" in
pre)
    if systemctl is-active --quiet trapd-agent.service; then
        systemctl kill --signal=SIGUSR2 --kill-whom=main trapd-agent.service 2>/dev/null && sleep 2
    fi
    ;;
esac
exit 0
HOOK
chmod 0755 "$SLEEP_HOOK_FILE"

# ── Install already-verified legacy updater (manual recovery only) ───────────
install -m 0755 "$RELEASE_STAGE/trapd-update.sh" "$UPDATE_BIN"

# ── Write update service + timer ─────────────────────────────────────────────
cat > "$UPDATE_SERVICE_FILE" <<'EOF'
[Unit]
Description=TRAPD Agent Auto-Update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/trapd-update
EOF

cat > "$UPDATE_TIMER_FILE" <<'EOF'
[Unit]
Description=Daily TRAPD Agent Auto-Update

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

# ── Signed self-update: apply helper ─────────────────────────────────────────
# The agent runs with ProtectSystem=strict and cannot write /usr/local/bin. It
# only stages a verified update under /var/lib/trapd/update/. This path unit
# starts a short-lived root helper (the *current* binary) that re-verifies the
# signatures, swaps the binary, restarts the agent and rolls back if the new
# version does not report healthy.
APPLY_SERVICE_FILE="/etc/systemd/system/trapd-agent-update.service"
APPLY_PATH_FILE="/etc/systemd/system/trapd-agent-update.path"

cat > "$APPLY_SERVICE_FILE" <<'EOF'
[Unit]
Description=TRAPD Agent apply staged update
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/trapd-agent --apply-update
Environment=TRAPD_STATE_DIR=/var/lib/trapd
Environment=TRAPD_CONFIG_DIR=/etc/trapd
Environment=TRAPD_LOG_DIR=/var/log/trapd
Environment=RUST_LOG=info
TimeoutStartSec=300
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/usr/local/bin /usr/lib/trapd-agent /var/lib/trapd /etc/trapd
# Tamper-protected trust state of the update chain (delegation / release /
# signature policy epoch floors, cached release delegation). Only this root
# helper writes it; the agent unit does not list it in ReadWritePaths, so
# under ProtectSystem=strict a compromised agent cannot lower a floor.
StateDirectory=trapd-trust
StateDirectoryMode=0700
EOF

cat > "$APPLY_PATH_FILE" <<'EOF'
[Unit]
Description=Watch for a staged TRAPD Agent update

[Path]
PathChanged=/var/lib/trapd/update/staged.offer.json
# Control-epoch raise request spooled by the agent (plan phase 5.3); the
# helper re-verifies its hybrid signature before touching /var/lib/trapd-trust.
PathChanged=/var/lib/trapd/update/control-epoch.request.json
Unit=trapd-agent-update.service

[Install]
WantedBy=multi-user.target
EOF

# ── Policy trust helper ──────────────────────────────────────────────────────
# The only writer of the policy trust record in /var/lib/trapd-trust. systemd
# owns the socket and starts the helper for the agent's first request.
TRUST_SERVICE_FILE="/etc/systemd/system/trapd-trust.service"
TRUST_SOCKET_FILE="/etc/systemd/system/trapd-trust.socket"

cat > "$TRUST_SERVICE_FILE" <<'EOF'
[Unit]
Description=TRAPD Agent policy trust helper
Requires=trapd-trust.socket
After=trapd-trust.socket
# Every command and config waits for this service. A start limit would turn a
# few quick restarts into a lasting outage.
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/trapd-agent trust-helper
Environment=TRAPD_STATE_DIR=/var/lib/trapd
Environment=TRAPD_CONFIG_DIR=/etc/trapd
Environment=TRAPD_LOG_DIR=/var/log/trapd
Environment=RUST_LOG=info
UMask=0077
StateDirectory=trapd-trust
StateDirectoryMode=0700
# Everything else, the agent's own state included, is read-only.
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
NoNewPrivileges=true
MemoryDenyWriteExecute=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectClock=true
ProtectHostname=true
ProtectControlGroups=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectKernelTunables=true
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
EOF

cat > "$TRUST_SOCKET_FILE" <<'EOF'
[Unit]
Description=TRAPD Agent policy trust socket

[Socket]
ListenStream=/var/lib/trapd-trust/helper.sock
SocketUser=root
SocketGroup=root
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF

# ── Logrotate config ──────────────────────────────────────────────────────────
cat > "$LOGROTATE_FILE" <<'EOF'
/var/log/trapd/events.ndjson {
    daily
    rotate 14
    compress
    missingok
    notifempty
    create 0600 root root
}
EOF

# ── Kernel perf policy ────────────────────────────────────────────────────────
# Ubuntu's kernel.perf_event_paranoid=4 lets only CAP_SYS_ADMIN attach
# tracepoints; the unit has CAP_PERFMON. Lowers 4 to 3 via
# /etc/sysctl.d/60-trapd-perf.conf; undo with `trapd-agent perf-sysctl revert`.
"$INSTALL_BIN" perf-sysctl apply \
    || echo "⚠️  Could not adjust kernel.perf_event_paranoid; eBPF telemetry may be unavailable."

# ── Update-chain trust state ─────────────────────────────────────────────────
# Root-only home of the epoch floors and cached delegation. Created before the
# agent's first start: ReadOnlyPaths=-/var/lib/trapd-trust (honeytoken drop-in)
# is skipped for an absent path and does not apply retroactively once the
# update helper's StateDirectory= creates it. Also resets a pre-existing dir.
install -d -m 0700 -o root -g root /var/lib/trapd-trust

# ── Enable services ───────────────────────────────────────────────────────────
systemctl daemon-reload
# Before the agent, so that it finds the socket at its first start.
# Never fatal: without it the agent runs without signed policy statements.
systemctl enable --now trapd-trust.socket \
    || echo "WARNING: trapd-trust.socket did not start; check 'systemctl status trapd-trust.socket'." >&2
systemctl enable --now trapd-agent trapd-guard
systemctl enable --now trapd-agent-update.path
# The signed in-agent channel owns automatic rollout. Never enable the legacy
# timer as a fallback when trust provisioning is missing.
systemctl disable --now trapd-update.timer 2>/dev/null || true

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo "✅ TRAPD Agent ${LATEST_TAG} installed and started."
echo ""
if systemctl is-active --quiet trapd-agent; then
    echo "   Status: running"
    echo "   Logs:   journalctl -u trapd-agent -f"
else
    echo "   Status: check 'journalctl -u trapd-agent' for errors"
fi
