#!/usr/bin/env bash
# Run the backend's compatibility gate (TRAPD ADR B-0027) for a release and
# write compat-proof.json, the input of `cargo xtask sign-compat`.
#
#   compat-gate.sh CANDIDATE BACKEND_DIR PUBLIC_STABLE EVENTS_DIR OUT.json
#
#   CANDIDATE    version being released (X.Y.Z)
#   BACKEND_DIR  checkout of the backend repository; backend/compat/window.json
#                in it lists the supported releases
#   PUBLIC_STABLE  version the public stable channel serves (X.Y.Z). New installs
#                run it, so a window without it is out of date
#   EVENTS_DIR   compat-events-<os>.json of the candidate, one per platform
#
# Env: DETECTION_CLI (path of the built detection-cli), BACKEND_REVISION
# (commit of BACKEND_DIR).
#
# Fails closed: OUT.json exists only when the gate exited 0 and the proof
# covers the candidate on every platform a release ships. This log is public
# and the backend's rules are not, so a failure prints the status per level
# but no finding; reproduce it in a backend checkout (backend/compat/README.md).
set -euo pipefail
[[ $# -eq 5 ]] || { echo "usage: $0 CANDIDATE BACKEND_DIR PUBLIC_STABLE EVENTS_DIR OUT.json" >&2; exit 2; }
candidate=$1 backend=$2 stable=$3 events=$4 out=$5
window=$backend/backend/compat/window.json
# Platforms every release ships (release-statements.ndjson).
platforms='["linux","windows"]'

rm -f "$out"
[[ $stable =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::the public stable version is not X.Y.Z"; exit 1; }
# Supported are the two newest stable releases and the paused ones, as in the
# backend (`Window::supported_on`).
jq -e --arg v "$stable" --argjson platforms "$platforms" '
  . as $w
  | all($platforms[]; . as $os
      | (($w.stable_releases[$os] | unique | sort_by(split(".") | map(tonumber)) | reverse | .[:2])
         + ($w.paused_releases[$os] // []))
      | index($v) != null)' "$window" >/dev/null 2>&1 \
  || { echo "::error::backend/compat/window.json is missing, invalid or does not support the public stable agent $stable on every platform; export it again (scripts/export-compat-window.sh in the backend repository)"; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/artifacts"
cp "$backend"/backend/compat/artifacts/*.json "$work/artifacts/"
found=0
for file in "$events"/compat-events-*.json; do
  [[ -f $file ]] || continue
  name=$(basename "$file")
  # An artifact of another build must not stand in for the candidate.
  jq -e --arg v "$candidate" --arg n "$name" \
    '.agent_version == $v and $n == "compat-events-\(.os).json"' "$file" >/dev/null \
    || { echo "::error::$name does not belong to agent $candidate"; exit 1; }
  cp "$file" "$work/artifacts/candidate-$name"
  found=$((found + 1))
done
[[ $found -gt 0 ]] || { echo "::error::no recorded events for agent $candidate"; exit 1; }

status=0
"$DETECTION_CLI" compat gate --window "$window" --artifacts "$work/artifacts" \
  --inventories "$backend/backend/compat/inventories" \
  --expectations "$backend/backend/compat/expectations.json" \
  --rules "$backend/backend/fixtures/detection" \
  --candidate "$candidate" --backend-revision "$BACKEND_REVISION" \
  > "$work/proof.json" 2> "$work/gate.err" || status=$?

if [[ $status -ne 0 && $status -ne 1 ]] || ! jq -e '.results | type == "array"' "$work/proof.json" >/dev/null 2>&1; then
  echo "::error::the compatibility gate could not run (exit $status): invalid window, artifact or reference data"
  exit 1
fi
jq -r '.results[] | "\(.os) \(.agent_version): \(.status) (schema \(.level1_schema.status), fields \(.level2_fields.status), detection \(.level3_detection.status))"' \
  "$work/proof.json"
if [[ $status -ne 0 ]]; then
  echo "::error::agent $candidate is not proven compatible: $(jq -r .status "$work/proof.json")"
  exit 1
fi
jq -e --arg v "$candidate" --argjson platforms "$platforms" '
  . as $proof
  | .format == "trapd/compat-proof/v1" and .status == "compatible" and .candidate == $v
    and all($platforms[]; . as $os
      | any($proof.results[]; .agent_version == $v and .os == $os and .status == "compatible"))' \
  "$work/proof.json" >/dev/null \
  || { echo "::error::the proof does not cover agent $candidate on every released platform"; exit 1; }
mv "$work/proof.json" "$out"
echo "agent $candidate is compatible; proof written."
