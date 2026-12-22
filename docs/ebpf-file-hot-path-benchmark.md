# eBPF cost on the file write hot path

Issue #306 adds the program file of the writer (`mm->exe_file` device and inode)
to every write open, unlink, rename, chmod and chown event. This measures what
the agent's eBPF programs cost on such a workload.

## What is measured

`scripts/bench_file_hot_path.sh` starts the agent offline (`TRAPD_OFFLINE=1`,
output off, temporary state) with a given eBPF object. It switches on
`kernel.bpf_stats_enabled` for the run only. Then it performs a fixed
workload (`ops` times: create+write+close, rename, chmod, unlink of a file in a
temporary directory). For each attached program it reads `run_cnt` and
`run_time_ns` from the program's fdinfo, before and after.

Output: runs and average ns per run for each hook, and the total eBPF time per
workload operation. This covers all programs and all processes on the host,
so run it on an otherwise quiet machine.

## How to run

```sh
cargo xtask build-ebpf --release
cargo build --release --manifest-path agent/Cargo.toml
sudo scripts/bench_file_hot_path.sh target/release/trapd-agent \
    target/bpfel-unknown-none/release/trapd-agent-exec 100000
```

To compare, build the object of `main` (for example in a second worktree) and
run the script with each object, several times, on the same host. The
difference in `raw_sys_enter` ns/run (and in eBPF ns/op) is the cost of the
change. `bpf_stats_enabled` itself adds a little per run, the same for both.

CI runs the script once in the `ebpf` job of the weekly scheduled and of
manually started CI runs (not on pull requests), on the GitHub runner's
kernel, as an informational step that never fails the job. Runner timings are noisy, so
treat them as an order of magnitude, not a gate.
