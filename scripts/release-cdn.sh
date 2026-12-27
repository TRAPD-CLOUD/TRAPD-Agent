#!/usr/bin/env bash
# Publishes agent releases to the release CDN (https://updates.trapd.de) and
# moves the channel pointers. Run by .github/workflows/release.yml (publish +
# beta) and .github/workflows/promote-release.yml (stable); see
# deploy/RELEASE-RUNBOOK.md.
#
#   release-cdn.sh publish <tag> <asset-dir>
#   release-cdn.sh set-channel <stable|beta> <tag> [--allow-downgrade]
#
# Needs AWS credentials for the release publisher role and, for set-channel,
# RELEASE_CDN_DISTRIBUTION_ID.
#
# Layout (bucket trapd-agent-releases, served by CloudFront):
#   agent/releases/<tag>/<asset>  create-only: the bucket policy refuses a put
#                                 without If-None-Match and every delete, so a
#                                 published object can never change.
#   agent/channels/<channel>.json {"channel":"<channel>","version":"X.Y.Z","tag":"vX.Y.Z"}
#
# The channel pointer is not signed. It only selects a release; installers
# still verify the signed release statements and refuse downgrades.
set -euo pipefail

BUCKET="trapd-agent-releases"
CDN="https://updates.trapd.de"
RELEASES="agent/releases"
CHANNELS="agent/channels"
IMMUTABLE_CACHE="public, max-age=31536000, immutable"
POINTER_CACHE="public, max-age=60"
TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+$'
NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]*$'
# Written last, in this order: a release is complete once SHA256SUMS exists.
STATEMENTS=(release-statements.ndjson release-linux.json release-updater.json)
# Optional, uploaded after the artifacts and before STATEMENTS. Installers treat
# published v2 bundles as mandatory, so the bundles come as a set or not at all.
V2_BUNDLES=(release-linux.bundle.json release-updater.bundle.json release-windows.bundle.json)
# Statement for the MSI, read by the console's Windows installer. Not part of
# V2_BUNDLES: releases up to 0.8.7 carry that set without it.
MSI_BUNDLE="release-windows-msi.bundle.json"
# The console pins this version's MSI by digest. It refuses every other release
# that has no MSI bundle, so stable must not point at one.
LAST_STABLE_WITHOUT_MSI_BUNDLE="0.7.16"
OPTIONAL_STATEMENTS=("${V2_BUNDLES[@]}" "$MSI_BUNDLE" release-verifier.json)
COMPLETION_MARKER="SHA256SUMS"

die() { echo "::error::$*" >&2; exit 1; }

check_tag() { [[ "$1" =~ $TAG_RE ]] || die "invalid release tag '$1' (expected vX.Y.Z)"; }

sha256_of() { sha256sum "$1" | awk '{print $1}'; }

content_type() {
    case "$1" in
        *.cdx.json) echo "application/vnd.cyclonedx+json" ;;
        *.json) echo "application/json" ;;
        *.ndjson) echo "application/x-ndjson" ;;
        *.deb) echo "application/vnd.debian.binary-package" ;;
        *.sh | *.ps1 | *.sha256 | SHA256SUMS) echo "text/plain; charset=utf-8" ;;
        *) echo "application/octet-stream" ;;
    esac
}

# Create-only upload. A re-run finds the object already there (412): identical
# bytes are fine, anything else means the published release differs from this
# build and must never be papered over.
put_immutable() {
    local tag="$1" file="$2" name key err existing attempt
    name="$(basename "$file")"
    key="${RELEASES}/${tag}/${name}"
    err="$(mktemp)"
    for attempt in 1 2 3; do
        if aws s3api put-object --bucket "$BUCKET" --key "$key" --body "$file" \
            --if-none-match '*' \
            --cache-control "$IMMUTABLE_CACHE" \
            --content-type "$(content_type "$name")" >/dev/null 2>"$err"; then
            echo "uploaded ${key}"
            rm -f "$err"
            return 0
        fi
        if grep -q 'PreconditionFailed' "$err"; then
            existing="$(mktemp)"
            aws s3api get-object --bucket "$BUCKET" --key "$key" "$existing" >/dev/null \
                || die "${key} exists but could not be read back for comparison"
            if [[ "$(sha256_of "$existing")" == "$(sha256_of "$file")" ]]; then
                echo "already published, identical: ${key}"
                rm -f "$err" "$existing"
                return 0
            fi
            rm -f "$err" "$existing"
            die "${key} is already published with different content. Published releases are immutable: cut a new version instead."
        fi
        # A concurrent conditional write; S3 asks the client to retry.
        if grep -q 'ConditionalRequestConflict' "$err" && [[ "$attempt" -lt 3 ]]; then
            sleep 5
            continue
        fi
        cat "$err" >&2
        rm -f "$err"
        die "upload of ${key} failed"
    done
}

fetch_cdn() { # url dest
    curl -fsS --proto '=https' --max-time 300 --retry 6 --retry-delay 10 --retry-all-errors "$1" -o "$2"
}

cmd_publish() {
    local tag="$1" dir="$2" file name listed
    check_tag "$tag"
    [[ -d "$dir" ]] || die "asset directory $dir does not exist"

    local -a files=() first=() optional=()
    for file in "$dir"/*; do
        name="$(basename "$file")"
        [[ -f "$file" && ! -L "$file" ]] || die "unexpected non-regular file in asset directory: ${name}"
        [[ "$name" =~ $NAME_RE ]] || die "unsafe asset name: ${name}"
        files+=("$name")
    done
    for name in "${STATEMENTS[@]}" "$COMPLETION_MARKER"; do
        [[ -f "$dir/$name" ]] || die "release is missing ${name}"
    done

    local bundles=0
    for name in "${V2_BUNDLES[@]}"; do
        [[ -f "$dir/$name" ]] && bundles=$((bundles + 1))
    done
    [[ "$bundles" -eq 0 || "$bundles" -eq "${#V2_BUNDLES[@]}" ]] \
        || die "v2 bundles must be published as a complete set (${V2_BUNDLES[*]}); installers refuse a partial set"

    # Never publish what does not match its own checksums.
    while read -r _ listed; do
        [[ "$listed" =~ $NAME_RE && -f "$dir/$listed" ]] || die "SHA256SUMS lists ${listed}, which is missing"
    done <"$dir/$COMPLETION_MARKER"
    for name in "$COMPLETION_MARKER" "${files[@]}"; do
        [[ "$name" == "$COMPLETION_MARKER" || "$name" == *.sha256 ]] || continue
        (cd "$dir" && sha256sum --check --strict --quiet "$name") || die "local checksum verification failed: ${name}"
    done

    for name in "${files[@]}"; do
        case " ${STATEMENTS[*]} ${COMPLETION_MARKER} " in
            *" ${name} "*) continue ;;
        esac
        case " ${OPTIONAL_STATEMENTS[*]} " in
            *" ${name} "*) optional+=("$name") ;;
            *) first+=("$name") ;;
        esac
    done

    for name in "${first[@]}" "${optional[@]}" "${STATEMENTS[@]}" "$COMPLETION_MARKER"; do
        put_immutable "$tag" "$dir/$name"
    done

    # End to end: every object as the CDN serves it equals the local build.
    local check
    check="$(mktemp -d)"
    for name in "${files[@]}"; do
        fetch_cdn "${CDN}/${RELEASES}/${tag}/${name}" "$check/$name"
        cmp -s "$dir/$name" "$check/$name" || die "${CDN}/${RELEASES}/${tag}/${name} differs from the built asset"
    done
    rm -rf "$check"
    echo "Published ${#files[@]} assets to ${CDN}/${RELEASES}/${tag}/ and verified them through the CDN."
}

# Prints the version of the current pointer, or nothing if there is none.
# Read from S3, not the CDN, so a cached copy cannot hide the latest write.
# Without s3:ListBucket a missing key answers AccessDenied, not NoSuchKey.
current_pointer_version() {
    local channel="$1" out err
    out="$(mktemp)"
    err="$(mktemp)"
    if ! aws s3api get-object --bucket "$BUCKET" --key "${CHANNELS}/${channel}.json" "$out" >/dev/null 2>"$err"; then
        if grep -Eq 'NoSuchKey|AccessDenied' "$err"; then
            echo "::notice::no readable ${channel} pointer yet; treating the channel as empty" >&2
            rm -f "$out" "$err"
            return 0
        fi
        cat "$err" >&2
        die "could not read the current ${channel} pointer"
    fi
    python3 -I - "$out" "$channel" <<'PY' || die "the current ${channel} pointer is malformed; fix it by hand before moving it"
import json, re, sys
def unique(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)
data = json.loads(open(sys.argv[1], encoding="utf-8").read(), object_pairs_hook=unique)
if not isinstance(data, dict) or set(data) != {"channel", "version", "tag"} or data["channel"] != sys.argv[2]:
    raise SystemExit(1)
if not isinstance(data["version"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", data["version"]) or data["tag"] != "v" + data["version"]:
    raise SystemExit(1)
print(data["version"])
PY
    rm -f "$out" "$err"
}

# 0 when $1 < $2 (numeric MAJOR.MINOR.PATCH).
version_lt() {
    python3 -I -c 'import sys; a, b = (tuple(map(int, v.split("."))) for v in sys.argv[1:]); sys.exit(0 if a < b else 1)' "$1" "$2"
}

cmd_set_channel() {
    local channel="$1" tag="$2" allow_downgrade="${3:-}" version current pointer probe id
    case "$channel" in
        stable | beta) ;;
        *) die "channel must be stable or beta" ;;
    esac
    check_tag "$tag"
    case "$allow_downgrade" in
        "" | --allow-downgrade) ;;
        *) die "unknown option $allow_downgrade" ;;
    esac
    [[ -n "${RELEASE_CDN_DISTRIBUTION_ID:-}" ]] || die "RELEASE_CDN_DISTRIBUTION_ID is not set"
    version="${tag#v}"

    # Only a complete release (its completion marker is written last) can be
    # pointed at.
    probe="$(mktemp -d)"
    fetch_cdn "${CDN}/${RELEASES}/${tag}/${COMPLETION_MARKER}" "$probe/${COMPLETION_MARKER}" \
        || die "${tag} is not published on the release CDN (no ${COMPLETION_MARKER})"
    fetch_cdn "${CDN}/${RELEASES}/${tag}/release-linux.json" "$probe/release-linux.json" \
        || die "${tag} has no release-linux.json on the release CDN"
    if [[ "$channel" == stable ]] && version_lt "$LAST_STABLE_WITHOUT_MSI_BUNDLE" "$version"; then
        fetch_cdn "${CDN}/${RELEASES}/${tag}/${MSI_BUNDLE}" "$probe/${MSI_BUNDLE}" \
            || die "${tag} has no ${MSI_BUNDLE} on the release CDN; the console's Windows installer would refuse it. Cut a new version."
    fi
    rm -rf "$probe"

    current="$(current_pointer_version "$channel")"
    if [[ -n "$current" ]] && version_lt "$version" "$current"; then
        if [[ "$allow_downgrade" != "--allow-downgrade" ]]; then
            die "refusing to move ${channel} back from ${current} to ${version}; pass --allow-downgrade (promote workflow input allow_downgrade) if this is intended"
        fi
        echo "::warning::moving ${channel} back from ${current} to ${version} (explicitly allowed). Installed hosts never downgrade; only new installs get ${version}."
    fi

    pointer="$(mktemp)"
    printf '{"channel":"%s","version":"%s","tag":"%s"}\n' "$channel" "$version" "$tag" >"$pointer"
    aws s3api put-object --bucket "$BUCKET" --key "${CHANNELS}/${channel}.json" --body "$pointer" \
        --cache-control "$POINTER_CACHE" --content-type "application/json" >/dev/null
    echo "wrote ${CHANNELS}/${channel}.json -> ${tag}"

    id="$(aws cloudfront create-invalidation --distribution-id "$RELEASE_CDN_DISTRIBUTION_ID" \
        --paths "/${CHANNELS}/*" --query Invalidation.Id --output text)"
    echo "invalidation ${id} created; waiting"
    aws cloudfront wait invalidation-completed --distribution-id "$RELEASE_CDN_DISTRIBUTION_ID" --id "$id"

    probe="$(mktemp)"
    fetch_cdn "${CDN}/${CHANNELS}/${channel}.json" "$probe"
    cmp -s "$pointer" "$probe" || die "the CDN does not serve the new ${channel} pointer yet"
    rm -f "$pointer" "$probe"
    echo "${CDN}/${CHANNELS}/${channel}.json now points at ${tag}"
}

case "${1:-}" in
    publish)
        [[ $# -eq 3 ]] || die "usage: $0 publish <tag> <asset-dir>"
        cmd_publish "$2" "$3"
        ;;
    set-channel)
        [[ $# -eq 3 || $# -eq 4 ]] || die "usage: $0 set-channel <stable|beta> <tag> [--allow-downgrade]"
        cmd_set_channel "$2" "$3" "${4:-}"
        ;;
    *)
        die "usage: $0 publish <tag> <asset-dir> | set-channel <stable|beta> <tag> [--allow-downgrade]"
        ;;
esac
