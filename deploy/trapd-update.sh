#!/usr/bin/env bash
# TRAPD Agent auto-updater.
#
# Installed once by deploy/install.sh to /usr/local/bin/trapd-update and run
# on demand via `sudo trapd-update`. The legacy daily timer is disabled.
#
# Manual legacy recovery only. Automatic updates use the signed agent channel.
# All artifacts, including this script's self-refresh, require the independently
# provisioned release key. No checksum-only fallback is permitted.
# Releases come only from https://updates.trapd.de (see deploy/install.sh);
# TRAPD_UPDATE_CHANNEL=stable (default) or beta selects the channel.
set -euo pipefail

BINARY_NAME="trapd-agent-linux-x86_64"
EBPF_BINARY_NAME="trapd-agent-exec"
INSTALL_BIN="/usr/local/bin/trapd-agent"
EBPF_INSTALL_DIR="/usr/lib/trapd-agent"
EBPF_INSTALL_BIN="${EBPF_INSTALL_DIR}/trapd-agent-exec"
UPDATE_BIN="/usr/local/bin/trapd-update"
CONFIG_DIR="/etc/trapd"

log() { echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") trapd-update: $*"; }

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root (sudo)." >&2
    exit 1
fi
RELEASE_KEY_FILE="/etc/trapd-release/release_signing.pub"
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
prepare_release_verification update
CURRENT_VERSION="$("$INSTALL_BIN" --version | awk '{print $2}' | sed 's/^v//')"
[[ -n "$CURRENT_VERSION" ]] || { log "ERROR: installed version unavailable; refusing update." >&2; exit 1; }

# TRAPD_UPDATE_CHANNEL=stable (default) or beta selects the release pointer.
resolve_release_tag

# Verify ALL artifacts before replacing the updater or agent, even if the
# advertised version matches. Failed/missing signatures abort the whole run.
stage_verified_release
if [[ -z "${TRAPD_UPDATE_NO_SELF_REFRESH:-}" ]] && ! cmp -s "$RELEASE_STAGE/trapd-update.sh" "$0"; then
    log "Installing verified updater (${LATEST_TAG}) and re-running."
    install -m 0755 "$RELEASE_STAGE/trapd-update.sh" "${UPDATE_BIN}.new"
    mv -f "${UPDATE_BIN}.new" "$UPDATE_BIN"
    rm -rf "$RELEASE_STAGE"
    TRAPD_UPDATE_NO_SELF_REFRESH=1 exec "$UPDATE_BIN" "$@"
fi

if [[ "$CURRENT_VERSION" == "${LATEST_TAG#v}" ]]; then
    log "Already up to date (${CURRENT_VERSION})."
    exit 0
fi

log "Updating ${CURRENT_VERSION} → ${LATEST_TAG}..."
install -m 0755 "$RELEASE_STAGE/$BINARY_NAME" "${INSTALL_BIN}.new"
install -d -m 0755 "$EBPF_INSTALL_DIR"
install -m 0644 "$RELEASE_STAGE/$EBPF_BINARY_NAME" "${EBPF_INSTALL_BIN}.new"
mv -f "${EBPF_INSTALL_BIN}.new" "$EBPF_INSTALL_BIN"
mv -f "${INSTALL_BIN}.new" "$INSTALL_BIN"
command -v restorecon &>/dev/null && restorecon -F "$INSTALL_BIN" "$EBPF_INSTALL_BIN" || true
mkdir -p "$CONFIG_DIR"
echo "sha256:$(sha256sum "$INSTALL_BIN" | awk '{print $1}')" > "$CONFIG_DIR/binary.sha256"
chmod 600 "$CONFIG_DIR/binary.sha256"
# Same rule as install.sh: the verified release signature, or none at all.
install_binary_signature "$CONFIG_DIR"
systemctl restart trapd-agent
log "Updated to ${LATEST_TAG}."
