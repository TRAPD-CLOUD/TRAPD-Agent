#!/usr/bin/env bash
# Run every catalogued Linux validation scenario via the offline CLI and check
# the runner's contract:
#   - every scenario is executed or names a missing prerequisite;
#   - every scenario's process group was cleaned up;
#   - nothing is left running under the agent;
#   - the decoy directory (trapd_validation::catalog::DECOY_DIR) is gone.
#
#   native_linux_validation.sh [host|docker]          (default: host)
#
# host:   on this host as root (needs root and python3).
# docker: in an unprivileged, network-less ubuntu:24.04 container (needs
#         docker and python3 on the host). There is no eBPF in the container,
#         so a second agent process runs offline next to the runner with the
#         polling collector and local NDJSON output; the check then also
#         requires that the polling sensor saw every executed scenario's
#         process (same pid and start time the runner reported), which is what
#         the registry attributes on a connected polling agent, and that no
#         event of the offline agent carries a validation mark.
#
# Needs a built agent (`cargo build -p trapd-agent`; TRAPD_AGENT_BIN to
# override). Marking itself needs a connected agent with an announced run (the
# registry lives in the agent process, the offline CLI is a separate process)
# and is not tested here; the backend's scripts/validation-e2e.sh covers the
# marked path.
set -euo pipefail
mode=${1:-host}
[[ $mode == host || $mode == docker ]] || { echo "usage: $0 [host|docker]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${TRAPD_AGENT_BIN:-$root/target/debug/trapd-agent}
[[ -x "$bin" ]] || { echo "build the agent first: $bin" >&2; exit 2; }
decoy_dir=/dev/shm/trapd-validation

dir=$(mktemp -d /tmp/trapd-native-validation.XXXXXXXX)
container="trapd-native-validation-$(basename "$dir" | cut -d. -f2 | tr 'A-Z' 'a-z')"
image=ubuntu:24.04
cleanup() {
  if [[ $mode == docker ]]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
    # Files written by the container's root.
    docker run --rm --network none -v "$dir:/test" "$image" sh -c 'rm -rf /test/*' >/dev/null 2>&1 || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT

if [[ $mode == host ]]; then
  [[ $(id -u) == 0 ]] || { echo "needs root" >&2; exit 2; }
  "$bin" validation run --offline >"$dir/results.json" 2>"$dir/run.log" \
    || { cat "$dir/run.log" >&2; exit 1; }
  # Nothing of any scenario still runs (process groups were killed).
  ps -eo args= | grep -E "^/bin/sh -c : '" > "$dir/left.txt" || true
  if [[ -e $decoy_dir ]]; then echo present > "$dir/decoy.txt"; else echo absent > "$dir/decoy.txt"; fi
else
  cp "$bin" "$dir/agent"
  cat > "$dir/run.sh" <<'SH'
#!/bin/bash
set -euo pipefail
install -d -m 0700 /var/lib/trapd /var/log/trapd
# Offline, local NDJSON output, no eBPF object: the polling collector.
export TRAPD_OFFLINE=1 TRAPD_OUTPUT=stdout TRAPD_STATE_DIR=/var/lib/trapd \
  TRAPD_LOG_DIR=/var/log/trapd TRAPD_EBPF_PATH=/nonexistent
/test/agent > /test/events.ndjson 2>/test/agent.log & agent=$!
trap 'kill -TERM "$agent" 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do grep -q 'polling' /test/agent.log 2>/dev/null && break; sleep 0.5; done
sleep 3
status=0
/test/agent validation run --offline \
  > /test/results.json 2> /test/run.log || status=$?
ps -eo args= | grep -E "^/bin/sh -c : '" > /test/left.txt || true
if [[ -e /dev/shm/trapd-validation ]]; then echo present > /test/decoy.txt; else echo absent > /test/decoy.txt; fi
# One more polling round before the stop.
sleep 3
kill -TERM "$agent"
wait "$agent" || true
exit "$status"
SH
  docker run --rm --name "$container" --network none -v "$dir:/test" "$image" bash /test/run.sh \
    || { cat "$dir/run.log" >&2; tail -40 "$dir/agent.log" >&2 || true; exit 1; }
fi

"$bin" validation list --json > "$dir/catalog.json"
python3 - "$dir" "$mode" <<'PY'
import json, sys
from pathlib import Path
d, mode = Path(sys.argv[1]), sys.argv[2]
results = json.loads((d / "results.json").read_text())
assert results, "no scenarios ran"
bad = [r for r in results if r["exec_status"] not in ("executed", "prerequisite_missing")]
assert not bad, f"unexpected status: {bad}"
dirty = [r["scenario"] for r in results if r["cleanup"] not in ("ok", "none")]
assert not dirty, f"cleanup failed: {dirty}"
for r in results:
    for s in r.get("steps", []):
        assert s.get("pid") and s.get("process_start_time"), f"identity missing: {r['scenario']}"
left = (d / "left.txt").read_text().strip()
assert not left, f"scenario processes left running:\n{left}"
assert (d / "decoy.txt").read_text().strip() == "absent", "decoy directory left behind"
executed = [r for r in results if r["exec_status"] == "executed"]
assert executed, "no scenario could run here"
print(f"{len(results)} scenarios: " + ", ".join(f"{r['scenario']}={r['exec_status']}" for r in results))
if mode == "docker":
    log = (d / "agent.log").read_text()
    assert "detected by polling only" in log, "the agent did not fall back to polling"
    seen, marked = set(), []
    for line in (d / "events.ndjson").read_text().splitlines():
        try:
            t = json.loads(line).get("unmapped", {}).get("trapd", {})
        except ValueError:
            continue
        if "validation" in t:
            marked.append(t.get("class"))
        data = t.get("data")
        if t.get("class") == "process" and isinstance(data, dict) and data.get("pid"):
            seen.add((data["pid"], data.get("process_start_time")))
    assert not marked, f"offline agent emitted marked events: {marked}"
    # A `connect_loopback` step is a bash that is refused at once and exits:
    # the catalog documents it as eBPF-only (the /proc/net poll only sees
    # established connections), so a polling agent cannot see it either.
    catalog = {c["id"]: c for c in json.loads((d / "catalog.json").read_text())["scenarios"]}
    def kind(r, step):
        return next(iter(catalog[r["scenario"]]["variants"][r["variant"]]["steps"][step["step"]]))
    # The same holds for `cat` and `chmod` with --version and for the shell
    # that creates an empty file: they exit long before the next poll.
    instant = {"lnx.creds.file_in_command", "lnx.privesc.setuid_in_command",
               "lnx.evasion.log_tamper", "lnx.persistence.startup_file",
               "lnx.persistence.cron_file", "lnx.persistence.systemd_unit",
               "lnx.persistence.ssh_authorized_keys"}
    def ebpf_only(r, step):
        return kind(r, step) == "connect_loopback" or r["scenario"] in instant
    checked = [(r, s) for r in executed for s in r["steps"] if not ebpf_only(r, s)]
    missed = [f"{r['scenario']} (pid {s['pid']})" for r, s in checked
              if (s["pid"], s["process_start_time"]) not in seen]
    assert not missed, f"polling collector did not see the scenario process: {missed}"
    skipped = sorted({r["scenario"] for r in executed for s in r["steps"] if ebpf_only(r, s)})
    print(f"polling collector saw all {len(checked)} step processes of the executed scenarios "
          f"(eBPF-only, not checked: {', '.join(skipped) or 'none'}); no marked events")
PY
echo "native validation runner ($mode): ok"
