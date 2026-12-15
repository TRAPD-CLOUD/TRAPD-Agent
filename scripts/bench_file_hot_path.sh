#!/usr/bin/env bash
# Kernel cost of the agent's eBPF programs on the file write hot path (issue #306).
#
# Starts the agent offline with the given eBPF object, enables
# kernel.bpf_stats_enabled, runs a fixed file workload (create+write, rename,
# chmod, unlink in a temporary directory) and prints, per attached program,
# how often it ran and the average time per run (run_time_ns / run_cnt from
# the program's fdinfo), plus the total eBPF time per workload operation.
# Run it once with the object of main and once with the object under test to
# compare; see docs/ebpf-file-hot-path-benchmark.md.
#
# Usage: sudo scripts/bench_file_hot_path.sh <trapd-agent> <trapd-agent-exec> [ops]
# Needs root, python3 and a kernel with BTF. Leaves bpf_stats_enabled as found.
set -euo pipefail

agent_bin="$(realpath "$1")"
object="$(realpath "$2")"
ops="${3:-100000}"
[[ $EUID -eq 0 ]] || { echo "needs root" >&2; exit 2; }

work="$(mktemp -d /tmp/trapd-bench.XXXXXXXX)"
stats_before="$(sysctl -n kernel.bpf_stats_enabled)"
agent=""
cleanup() {
    [[ -z "$agent" ]] || kill -TERM "$agent" 2>/dev/null || true
    [[ -z "$agent" ]] || wait "$agent" 2>/dev/null || true
    sysctl -qw kernel.bpf_stats_enabled="$stats_before" || true
    rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work"/{state,config,logs,files}
chmod 0700 "$work/state"
TRAPD_OFFLINE=1 TRAPD_OUTPUT=off TRAPD_STATE_DIR="$work/state" \
    TRAPD_CONFIG_DIR="$work/config" TRAPD_LOG_DIR="$work/logs" \
    TRAPD_EBPF_PATH="$object" "$agent_bin" >/dev/null 2>"$work/agent.log" &
agent=$!

# Wait until the agent holds program fds (programs loaded and attached).
for _ in $(seq 1 60); do
    if ls -l /proc/"$agent"/fd 2>/dev/null | grep -q 'anon_inode:bpf-prog'; then break; fi
    kill -0 "$agent" 2>/dev/null || { tail -30 "$work/agent.log"; exit 1; }
    sleep 1
done
sleep 5
sysctl -qw kernel.bpf_stats_enabled=1

snapshot() {
    for fd in /proc/"$agent"/fd/*; do
        kind=$(readlink "$fd" 2>/dev/null) || continue
        [[ "$kind" == anon_inode:bpf-prog || "$kind" == anon_inode:bpf_link ]] || continue
        echo "$kind $(grep -vE '^(pos|flags|mnt_id|ino):' /proc/"$agent"/fdinfo/"${fd##*/}" | tr -s ' \t' ' ' | tr '\n' ' ')"
    done
}

snapshot >"$work/before.txt"
start=$(date +%s%N)
python3 - "$work/files" "$ops" <<'PY'
import os, sys
d, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    a = os.path.join(d, "a%d" % (i % 64))
    b = a + ".b"
    fd = os.open(a, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    os.write(fd, b"x")
    os.close(fd)
    os.rename(a, b)
    os.chmod(b, 0o640)
    os.unlink(b)
PY
end=$(date +%s%N)
snapshot >"$work/after.txt"

python3 - "$work/before.txt" "$work/after.txt" "$ops" "$((end - start))" <<'PY'
import re, sys
def load(path):
    progs, hooks = {}, {}
    for line in open(path):
        f = dict(re.findall(r"(\w+): (\S+)", line))
        if line.startswith("anon_inode:bpf-prog"):
            progs[f.get("prog_id")] = (int(f.get("run_time_ns", 0)), int(f.get("run_cnt", 0)))
        else:
            hooks[f.get("prog_id")] = f.get("tp_name") or f.get("func_name") or f.get("link_type")
    return progs, hooks
before, _ = load(sys.argv[1])
after, hooks = load(sys.argv[2])
ops, wall = int(sys.argv[3]), int(sys.argv[4])
rows, total = [], 0
for pid, (ns, cnt) in after.items():
    ns0, cnt0 = before.get(pid, (0, 0))
    dns, dcnt = ns - ns0, cnt - cnt0
    if dcnt <= 0:
        continue
    total += dns
    rows.append((dns, dcnt, hooks.get(pid, "prog_id=%s" % pid)))
print("%-32s %12s %10s" % ("hook", "runs", "ns/run"))
for dns, dcnt, name in sorted(rows, reverse=True):
    print("%-32s %12d %10.0f" % (name, dcnt, dns / dcnt))
# One workload op = open+write+close, rename, chmod, unlink.
print("workload ops: %d, wall: %.0f ns/op, eBPF: %.0f ns/op (all programs, all processes)"
      % (ops, wall / ops, total / ops))
PY
