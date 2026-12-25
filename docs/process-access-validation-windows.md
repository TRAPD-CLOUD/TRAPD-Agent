# Process access sensor on Windows: lab validation

**Status: not run.** Nothing here is evidence yet. The sensor (issue #302) stays
off by default until these steps show acceptable cost and reliability.

What it does: `AGENTS.md`, `agent/src/collectors/process_access.rs`.

## Setup

- Isolated lab machine with a snapshot, elevated PowerShell, an unsigned dev
  build of the agent. Repeat on each client and server version to be supported.
- **Order: backend first, then the switch.** The backend maps events again with
  the `trapd-schema` revision it pins. One that does not know `process_access`
  rejects these events and they are lost (`AGENTS.md`, *ProcessAccessData*).
  Update and deploy the backend before setting the switch on any host, or run the agent offline and read its local NDJSON.
- Switch on: add `TRAPD_ETW_PROCESS_ACCESS=1` to `agent.env`, keep `etw_enabled`
  set in the signed config, restart the service.
- `logman query -ets` must list `TRAPD-Agent-ProcAccess`. The heartbeat coverage
  must say `process_access_sensor: etw` within 30 seconds.

## 1. Cost

Issue #302 fails the sensor if it needs more than **one percentage point of one
core** in addition. Run each load for 30 minutes, once with the switch off and
once with it on, with the same build:

1. idle desktop, one user logged on;
2. office work: browser, mail, document editing;
3. a software build or another load that starts many processes;
4. Task Manager or Process Explorer open, and a full Defender scan.

Sample the agent process every 5 seconds and compare the means (100 = one core):

```powershell
$p = (Get-CimInstance Win32_Service -Filter "Name='trapd-agent'").ProcessId
$samples = foreach ($i in 1..360) {
  $a = (Get-Process -Id $p).TotalProcessorTime.TotalSeconds; Start-Sleep 5
  ((Get-Process -Id $p).TotalProcessorTime.TotalSeconds - $a) / 5 * 100
}
$samples | Measure-Object -Average -Maximum
(Get-Process -Id $p).PrivateMemorySize64
```

Also record `process_access_counters` from the heartbeat at start and end:

| Counter | Meaning |
|---|---|
| `cpu_core_ppm`, `cpu_core_ppm_peak` | consumer thread, 10 000 = one percentage point; the worker thread is only in the process total above |
| `events_seen`, `events_lost` | records handled and lost by ETW |
| `emitted`, `folded`, `not_relevant` | events sent, repeats folded, accesses without a meaningful right |
| `rate_limited`, `queue_full`, `fold_overflow`, `identity_overflow` | must stay 0 under loads 1 to 3 |
| `caller_limited` | part of `rate_limited`: one caller used up its share |
| `masks_folded` | part of `folded`: a further mask of the same caller and target |
| `caller_flood` | harmless opens ignored from a flooding caller; must stay 0 under loads 1 to 4 |
| `source_unknown`, `target_unknown` | events without the creation time of one side |

## 2. Reliability

Run every case 100 times and count the matching events. Expected: all of them,
with the right `source_*` and `target_*`. Identical repeats within a minute are
folded into `repeats`, so count `events + repeats`.

| Case | How | Expected |
|---|---|---|
| Read LSASS | On a snapshot with LSA protection off: `rundll32 comsvcs.dll, MiniDump <lsass pid> <file> full`; delete the dump | `open_process` on `lsass.exe`, class `vm_read` or `all_access` |
| Refused | The same with LSA protection on | no event, `denied` rises |
| Injection | `cargo test ... native_process_access_ -- --ignored` (the CI test) | `open_process` with `vm_write`, then `remote_thread` |
| Short-lived source | the same tool exiting right after the call | `source_exe` and `source_start_time` present |
| Ordinary process start | start 1000 processes in a loop | **no** `remote_thread` for them |
| Pid reuse | keep starting short processes for an hour | no event whose exe and creation time belong to different processes |

Then list the ten most frequent `source_exe` / `target_exe` pairs of load 2.
They are the candidates for exclusions in the backend rules.

## 3. Failure

| Step | Expected |
|---|---|
| `logman stop TRAPD-Agent-ProcAccess -ets` | `unavailable` within 10 s, capability `process_access` `unavailable`, back to `etw` after about 60 to 90 s |
| `logman update trace TRAPD-Agent-ProcAccess --p Microsoft-Windows-Kernel-Audit-API-Calls -ets` | `unavailable` after about 30 s, then a new session |
| a loop of `OpenProcess` calls from one ordinary user process | `caller_flood` rises, a read of LSASS and an injection by the same process are still reported; if events are lost, `process_access_loudest` names the loop, and a pause (`shed`) starts at 30 s |
| switch off, restart | `off`, capability `disabled_by_policy` |

## Known limits

- User-mode ETW: an administrator can stop the session or remove a provider. The
  heartbeat then says so, but accesses during the gap are not recovered.
- Handles that were inherited, duplicated or returned by `CreateProcess` are not
  audited. Asking LSASS for `dup_handle` rights is.
- Many processes that flood together can still use up a limit or cause a pause;
  the limit of the protected processes is out of reach for targets of their own.
- Process hollowing reuses the initial thread and shows no remote thread.
- `granted_access` is the requested mask of a successful call.
- The calls of the verified `services.exe` are filtered: code injected into it is
  not seen as a source, only the injection itself.
- The account of a process that exits at once is known only if the main ETW
  session captured it at its start.

## Results

None yet. Record: Windows edition and build, agent build, hardware, both CPU
means per load, counters, and the reliability table with counts.

Switch it on by default only when every supported build passes 1 and 2.
