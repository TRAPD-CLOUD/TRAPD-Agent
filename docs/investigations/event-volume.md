# Event volume on Linux: who needs `fork` and `open`

Which `process`/`fork` and `filesystem`/`open` events can be withheld or summed up without
losing a detection, a process chain or a view? This is the agent's part of the analysis, read at
`4a977ab`. The backend is a private repository; its part is kept there, and only
the verdicts are repeated here. "Measured" means a run of the real agent on kernel 6.18 in a VM.

Verdicts: **safe** (nobody needs the event), **aggregate** (somebody needs the number, not the
single event), **stay** (somebody needs the single event).

## Result

| Event | Verdict |
|---|---|
| `fork` of a *thread* | aggregate. It names no process |
| `fork` whose child execs at once and did nothing before | safe, if the `exec` names the same parent and carries the fork's data |
| `fork` whose child acts before its exec, never execs, or has another parent at the exec | stay |
| many quiet `fork`s without exec | aggregate beyond a budget |
| `open` with `sensitive_class`, of a validation run, or of a path in [Paths that stay single](#paths-that-stay-single) | stay |
| any other `open` | aggregate per process, directory, file type and minute |

Sums are sent as one real event with `suppressed_repeats`, which the backend adds to counts and to its
volume baseline. The baseline is kept per calendar minute, so nothing of one minute may be
sent after the first event of the next. A new `filesystem` action could match file rules, and a `log` record would
drop out of the baseline, so neither is an option.

## What the numbers contain

- `sched_process_fork` fires for threads too, and its two ids are *task* ids: a program that a
  thread starts had the thread's id as its parent. Events with `thread: true` tell how large that
  share is on a host.
- On kernels whose `sched_process_fork` record holds the names as `__data_loc` (seen on 6.18; #335
  finding 3 shows the same on 7.0) the agent read wrong offsets and discarded **every** fork
  record. Measured: 0 fork events before the raw tracepoint, 100 in the same workload with it. A
  host on such a kernel sends *more* events until forks are folded.
- `open` events are opens for writing only, plus the sensitive reads of `sensitive_files.rs`.

## Start times: why one attack became two stories

The two times 554 ms apart are not two `process_start_time` values. That field was the same on fork,
exec and re-exec of one process in every run. They are the **event times** of its fork and of its exec.
The agent dated an `exec` to the end of its enrichment. Measured with a program of 30 MB: the exec was
dated 28 ms after the program's own first file open. What the program did in that gap sorted before its exec and
was attached to the fork. `exec` and `fork` are now dated to the kernel's record.

Whoever keys a process must use `boot_id`, `pid` and `process_start_time`, never the time of one
of its events: a process that execs twice has two exec events.

## Consumers in the agent

| Consumer | Event | Verdict |
|---|---|---|
| Rootkit view `agent/src/rootkit/kernel_view.rs:130` | fork, open | safe: runs in the collector, before any reduction |
| `/proc/<pid>/mem` writes, `fs_rules`, file actor: `agent/src/collectors/linux/ebpf_syscalls.rs`, arm `afd_file_open` | open | safe: same |
| Prevention `agent/src/prevention/engine/events.rs` | neither is read | safe |
| Flight recorder `agent/src/forensics/recorder.rs:210,236` | both | safe: gets the prevention copy, before any reduction |
| Validation marks `agent/src/validation/registry.rs:235` | open | marked events stay |
| Local audit log | both | safe: written before any reduction |
| Local mirror and SIEM forwarder | both | get the reduced events |

## Consumers in the backend

| Consumer | `fork` | `open` |
|---|---|---|
| Shipped rules | safe, a fork has no image or command line | stay for the paths below |
| Sequences | safe | stay for the paths below |
| Process chain | stay when the child acts before its exec or never execs | safe |
| Story tree | safe once the exec names the creator, else stay | safe |
| Volume baseline | aggregate with weight | aggregate with weight |
| Console views | needs a backend change before the switch goes on | aggregate; the exact path of a summed-up file is lost |
| Rules a customer wrote | not seen | the agent does not know them: a rule on a directory or type keeps its count; one on a file name or on the number of different files needs its directory configured |

## Paths that stay single

`stands_alone` in `agent/src/pipeline/reduce/open.rs` (with the change that counts opens) is the
list, and its test holds one path per rule condition. Compared without case:

- everything below `/etc/`, also in a container's root; cron and at spools; systemd, init, udev, PAM
  and autostart directories;
- shell start-up, history, SSH and cloud credential files in any home;
- program, library, module, boot, package and web directories; common script types;
- hidden files everywhere, and what lies in hidden directories of `/tmp`, `/var/tmp` and
  `/dev/shm`; system logs, and other logs when emptied;
- devices, `/proc` and `/sys` except sinks such as `/dev/null` and bookkeeping files;
- relative, empty, not normalised and possibly cut paths.

## Not determined

Rules customers wrote; the share of threads in the lab's 36 %; how the volume baseline of a real host
reacts when the switches go on.
