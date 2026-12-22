#!/usr/bin/env bash
# Record the events a Linux agent build emits for the validation scenarios, as
# a compatibility artifact (TRAPD ADR B-0027 D1).
#
#   compat_events_linux.sh AGENT_BIN EBPF_OBJECT OUT.json [RUNNER_BIN]
#
# The agent under test runs offline with the eBPF and the polling sensors in a
# privileged, network-less container; `validation run --offline` runs next to
# it. RUNNER_BIN (default: AGENT_BIN) provides the scenarios, so releases older
# than the runner (< 0.8.0) can be recorded with a newer one.
#
# Needs docker and python3. The container shares the host's PID namespace
# (eBPF reports init-namespace pids): use a CI runner or a disposable machine.
# --dns 127.0.0.1 keeps the host's resolver address out of the recorded events.
# COMPAT_IMAGE names a prepared image with curl, a netcat and sudo; without it
# one is built from ubuntu:24.04.
set -euo pipefail
[[ $# -eq 3 || $# -eq 4 ]] || { echo "usage: $0 AGENT_BIN EBPF_OBJECT OUT.json [RUNNER_BIN]" >&2; exit 2; }
agent=$(realpath -e "$1") ebpf=$(realpath -e "$2") out=$3 runner=$(realpath -e "${4:-$1}")
root=$(cd "$(dirname "$0")/../.." && pwd)
version=$("$agent" --version | sed -n 's/^trapd-agent v//p')
[[ -n $version ]] || { echo "cannot read the agent version" >&2; exit 1; }

dir=$(mktemp -d)
name="trapd-compat-events-$(basename "$dir" | tr -dc 'a-zA-Z0-9')"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$dir"; }
trap cleanup EXIT
mkdir "$dir/out"

image=${COMPAT_IMAGE:-}
if [[ -z $image ]]; then
  image=trapd-compat-events
  docker build -q -t "$image" - >/dev/null <<'DOCKER'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends curl netcat-openbsd sudo >/dev/null
DOCKER
fi

cat > "$dir/run.sh" <<'SH'
#!/bin/bash
set -euo pipefail
# A privileged container has no tracefs; a host does.
[[ -e /sys/kernel/tracing/events ]] || mount -t tracefs nodev /sys/kernel/tracing
export TRAPD_OFFLINE=1 TRAPD_OUTPUT=stdout TRAPD_EBPF_PATH=/opt/trapd/ebpf RUST_LOG=info
/opt/trapd/agent > /out/events.ndjson 2> /out/agent.log & agent=$!
for _ in $(seq 1 60); do
  grep -q 'eBPF exec tracer attached' /out/agent.log && break
  kill -0 "$agent" || { echo "the agent exited" >&2; exit 1; }
  sleep 0.5
done
grep -q 'eBPF exec tracer attached' /out/agent.log || { echo "the eBPF sensor did not attach" >&2; exit 1; }
sleep 5 # polling baseline
status=0
/opt/trapd/runner validation run --offline > /out/results.json 2> /out/run.log || status=$?
sleep 7 # last polling round and output flush
kill -TERM "$agent"
wait "$agent" || true
exit "$status"
SH

docker run --rm --name "$name" --privileged --pid=host --network none --dns 127.0.0.1 \
  --tmpfs /dev/shm:rw,exec,nosuid,nodev,size=64m \
  -v "$agent:/opt/trapd/agent:ro" -v "$runner:/opt/trapd/runner:ro" \
  -v "$ebpf:/opt/trapd/ebpf:ro" -v "$dir/run.sh:/run.sh:ro" -v "$dir/out:/out" \
  "$image" bash /run.sh \
  || { cat "$dir/out/run.log" >&2 || true; tail -40 "$dir/out/agent.log" >&2 || true; exit 1; }

python3 "$root/scripts/compat_artifact.py" --os linux --version "$version" \
  --events "$dir/out/events.ndjson" --results "$dir/out/results.json" > "$dir/artifact.json"
mv "$dir/artifact.json" "$out"
echo "recorded agent $version: $out"
