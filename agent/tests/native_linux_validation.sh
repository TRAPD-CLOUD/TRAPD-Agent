#!/usr/bin/env bash
# Run every catalogued Linux validation scenario on this host as root via the
# offline CLI and check the runner's contract:
#   - every scenario is executed or names a missing prerequisite;
#   - every scenario's process group was cleaned up;
#   - nothing is left running under the agent;
# Needs a built agent (`cargo build -p trapd-agent`), root, and python3.
# Marking and the detection chain need the connected agent and are not tested
# here.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${TRAPD_AGENT_BIN:-$root/target/debug/trapd-agent}
[[ $(id -u) == 0 ]] || { echo "needs root" >&2; exit 2; }
[[ -x "$bin" ]] || { echo "build the agent first: $bin" >&2; exit 2; }

out=$(mktemp /tmp/trapd-validation-out.XXXXXX)
trap 'rm -f "$out"' EXIT
"$bin" validation run --offline >"$out" 2>/dev/null

python3 - "$out" <<'PY'
import json, sys
results = json.load(open(sys.argv[1]))
assert results, "no scenarios ran"
bad = [r for r in results if r["exec_status"] not in ("executed", "prerequisite_missing")]
assert not bad, f"unexpected status: {bad}"
dirty = [r["scenario"] for r in results if r["cleanup"] not in ("ok", "none")]
assert not dirty, f"cleanup failed: {dirty}"
for r in results:
    for s in r.get("steps", []):
        assert s.get("pid") and s.get("process_start_time"), f"identity missing: {r['scenario']}"
print(f"{len(results)} scenarios: " + ", ".join(f"{r['scenario']}={r['exec_status']}" for r in results))
PY

# Nothing of any scenario still runs (process groups were killed).
left=$(ps -eo args= | grep -E "^/bin/sh -c : '" || true)
[[ -z "$left" ]] || { echo "scenario processes left running:" >&2; echo "$left" >&2; exit 1; }
echo "native validation runner: ok"
