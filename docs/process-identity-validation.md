# Process identity validation on Linux

Lab procedure for the evidence TRAPD#667 asks for: do the start times and boot
ids the agent emits form the canonical process identity
`(boot_id, pid, start_time)` of ADR B-0025 D2 on a given kernel?

A result is evidence for one kernel. Recording it does not pass a ticket or a
gate; that is a decision of the reviewer of TRAPD#667.

## What is compared

`agent/tests/native_linux_identity.sh` starts test processes, reads field 22 of
their `/proc/<pid>/stat` in the host's time namespace, and compares it with what
a real agent process writes to its event output. The agent runs offline with
temporary state, four times: polling and eBPF, each in the host's time namespace
and in one whose boot-time clock is 100000 s ahead (what
`unshare --time --boottime 100000` sets up; done with the system call, because
the `unshare` of older distributions lacks the options).

| Check | Question |
|---|---|
| `polling_ticks_equal_proc` | `create` and `terminate` of one process carry the `/proc` ticks |
| `ebpf_exec_ticks_equal_proc` | so does the eBPF `exec` event |
| `ebpf_kernel_ticks_equal_proc` | an `unlink` event, whose start time comes from the kernel record alone, equals the `/proc` ticks |
| `polling_process_in_time_namespace`, `ebpf_process_in_time_namespace` | a time namespace of the observed process changes nothing |
| `polling_agent_in_time_namespace`, `ebpf_agent_in_time_namespace`, `ebpf_kernel_agent_in_time_namespace` | an agent inside one still emits host ticks |
| `pid_reuse_yields_two_keys` | a PID given to a second process: `terminate` carries the first start time, `create` the second, same `boot_id` |
| `ebpf_fork_and_exec_share_one_start_time` | a process that forks, waits 554 ms, execs and execs again (as a systemd service does) has the `/proc` ticks on `fork` and both `exec` events, which are dated in kernel order |
| `ebpf_fork_agent_in_time_namespace` | the same from an agent whose own clocks are shifted, with the right wall-clock time |
| `ebpf_preload_record_precedes_the_exec` | the extra `exec` record of an `LD_PRELOAD` program is not dated behind the exec |
| `ebpf_thread_is_no_process` | a new thread is marked `thread` without a start time; a child forked by a thread names the process, not the thread, as parent |
| `ebpf_same_tick_reuse_has_no_start_time` | two processes with one PID in one tick (TRAPD#667, probe 2): the second one carries no start time, so its identity is unknown |
| `boot_id_is_the_kernels` | every event carries the kernel's boot id, not marked as a fallback |
| `agent_restart_keeps_the_key` | two agent runs (different `run_id`) name one running process alike |
| `reboot_changes_the_boot_id` | needs a result from before a reboot |

The JSON result also records kernel, distribution, libc, architecture,
`CLK_TCK`, whether the kernel has BTF and time namespaces, and the hashes of the
agent and the eBPF object.

## Procedure

Use a disposable lab VM without an installed agent, as root. The script needs
`python3` 3.6 or newer. It writes `kernel.ns_last_pid` to provoke PID reuse and
mounts tracefs if it is missing; everything else is temporary.

Build once, with the glibc floor of the release for older distributions, and copy
both files to every VM:

```sh
cargo xtask build-ebpf --release
cargo build --release -p trapd-agent
```

On each VM:

```sh
agent/tests/native_linux_identity.sh ./trapd-agent ./trapd-agent-exec before.json
reboot
agent/tests/native_linux_identity.sh ./trapd-agent ./trapd-agent-exec "$(uname -r).json" before.json
```

`KEEP=1` keeps the agent logs and events of the run.

## Reading the result

Each check is `pass`, `fail` or `not_run` with a reason. What could not be
measured is `not_run`, never `pass`. `result` and the exit status:

- `pass` (0): every check passed. The only checks excused are those on time
  namespaces on a kernel that has none (before 5.6, or `CONFIG_TIME_NS=n`); they
  stay `not_run` in the record.
- `fail` (1): at least one emitted value was wrong.
- `incomplete` (3): nothing was wrong, but the checks in `open` were not
  measured. Not a pass: fix the reason and run again.
- no result file (2): wrong usage, or the script was aborted. This says nothing
  about the kernel. An older result under the same name is deleted at the start,
  so a file that exists is always from the last run.

The first run on a VM ends `incomplete` by design: only the second one, after the
reboot, can answer `reboot_changes_the_boot_id`.

An eBPF check that is `not_run` for want of a start time means the kernel offers
no BTF or the eBPF object is too old. The agent then has no kernel start time there and emits what `/proc` says.

## Kernels to cover

| Kernel | Why | Result |
|---|---|---|
| before 5.5, e.g. 4.18 (EL 8, glibc 2.28) | `real_start_time` instead of `start_boottime` | open |
| 5.10 (Debian 11) | first long-term kernel with `start_boottime` and time namespaces | open |
| 5.14 (EL 9) | vendor kernel with backports | open |
| 5.15.0-208 (Ubuntu 22.04) | long-term kernel of a supported distribution | `pass`, 2026-12-28 |
| 6.8.0-1077-azure (Ubuntu 22.04) | current distribution | `pass`, 2026-12-28 |
| 6.x of Ubuntu 24.04 and Debian 12 | current distributions | open |

Both runs of 2026-12-28 used one lab VM (glibc 2.35, `CLK_TCK` 100, BTF) and an
unsigned build of 0.8.8 with #484 and #485. An agent was installed and running
beside the script, so they are not from a clean VM. Against that running agent,
400 pairs of processes with one PID were forced on each kernel. No stored key of
boot id, PID and start time named two programs:

| Kernel | Pairs in one tick | Second process stored without a start time |
|---|---|---|
| 5.15.0-208 | 368 | 368 |
| 6.8.0-1077-azure | 358 | 358 |

Kernels 5.10 and EL 8's 4.18 have time namespaces but do not add the offset to
the start times in `/proc`; 5.14 and 6.8 do. The agent measures this, so the
checks with the agent inside a time namespace must run on both kinds.

The agent is released for x86-64, where `USER_HZ` is fixed at 100 (as on arm64),
so no VM can show another `CLK_TCK`. The conversion is covered
by unit tests with other rates (`recent_exec.rs`, `procstart.rs`).

Not measured by the script: the three-valued comparison of two processes with one
PID and one tick ("ambiguous") is the backend's; the agent's own comparison is
covered by the unit tests of `ProcessKey`.
