#!/bin/bash
set -euo pipefail
mkdir -p /sys/kernel/tracing
mount -t tracefs tracefs /sys/kernel/tracing || true
# Per-program run counters, so a failure can tell a hook that never ran from one
# whose event was lost later (diagnostics only; read back before the stop).
sysctl -qw kernel.bpf_stats_enabled=1 || true
install -d -m 0700 /var/lib/trapd /var/log/trapd
cp /test/state/*.json /var/lib/trapd/
export TRAPD_OFFLINE=1 TRAPD_OUTPUT=stdout TRAPD_STATE_DIR=/var/lib/trapd TRAPD_LOG_DIR=/var/log/trapd TRAPD_EBPF_PATH=/test/trapd-agent-exec
/test/agent > /test/events.ndjson 2>/test/agent.log & agent=$!
echo "$agent" > /test/agent.pid
trap 'kill -TERM "$agent" 2>/dev/null || true' EXIT
sleep 8
# Short-lived processes: /proc/<pid>/cmdline is gone before the agent reads
# it, so the command line must come from the kernel (issue #218).
for i in $(seq 1 30); do /bin/true trapd-argv-probe "$i" 'two words'; done
# The same for a burst of concurrent ones, which the execve-entry capture
# could lose under exec churn.
burst=()
for i in $(seq 1 100); do /bin/true trapd-argv-burst "$i" & burst+=($!); done
wait "${burst[@]}"
/test/probe /test/decoy.txt 2097152
/test/probe /test/decoy.txt 65536
ln -s decoy-invalid /test/invalid-alias
/test/failed-exec /test/invalid-alias
cat /test/decoy.txt >/dev/null
stat /test/decoy.txt >/dev/null
sleep 2
cat /test/decoy.txt >/dev/null
sleep 2
if [[ "$MODE" == inode ]]; then
ln /test/decoy.txt /test/alias.txt
cat /test/alias.txt >/dev/null
fi
sleep 2
if [[ "$MODE" == inode ]]; then
ln -s decoy.txt /test/link.txt
cd /test
cat link.txt >/dev/null
fi
sleep 2
/test/probe /test/decoy.txt 1
/test/probe /test/decoy.txt 2
/test/probe /test/decoy.txt 513
if [[ "$MODE" == inode ]]; then
ln /test/decoy-exec /test/exec-alias
ln -s decoy-exec /test/exec-link
./exec-alias /test/decoy.txt 0
./exec-link /test/decoy.txt 0
/test/thread-exec ./exec-alias /test/decoy.txt
fi
mv /test/decoy.txt /test/decoy-renamed.txt
sleep 4
for fd in /proc/"$agent"/fd/*; do
  kind=$(readlink "$fd" 2>/dev/null) || continue
  [[ "$kind" == anon_inode:bpf* || "$kind" == "anon_inode:[perf_event]" ]] || continue
  echo "$kind $(grep -vE '^(pos|flags|mnt_id|ino):' /proc/"$agent"/fdinfo/"${fd##*/}" | tr -s ' \t' ' ' | tr '\n' ' ')"
done > /test/bpf-progs.txt 2>&1 || true
kill -TERM "$agent"
# Give the collector a bounded drain period.
for i in {1..25}; do kill -0 "$agent" 2>/dev/null || break; sleep 1; done
kill -KILL "$agent" 2>/dev/null || true
wait "$agent" 2>/dev/null || true
trap - EXIT
