# Windows process and boot identity: lab validation

**Status: not run.** The script below has been parsed and its verdict logic
self-tested on Linux. No phase has been run on Windows, so nothing here is
evidence yet.

What has to be shown before the identity of ADR B-0025 D2 becomes binding on
Windows: TRAPD#668 (creation time), TRAPD#669 (boot identity), and the field
checks of TRAPD-Agent#410 and #413. How it works: `AGENTS.md`, *Process identity
on Windows*.

## Setup

- Isolated lab machine, snapshot or image to return to, elevated PowerShell. No
  installed TRAPD agent: the script refuses to run next to one.
- An unsigned dev build of `trapd-agent.exe` is enough. Use the same build for
  all phases; the summary refuses to combine results of different builds.
- The Windows build must be the same for all phases too, including the update
  revision. The sleep phases need hardware, the others can run in a VM: install
  the same build on both, and pause Windows Update until all phases are done.
  The summary lists differing builds and is then `not_run`.
- Script: `agent/tests/native_windows_identity.ps1`. It runs the agent offline
  from `C:\trapd-identity` with `TRAPD_PERSISTED_BOOT_ID=1`. It creates that
  folder itself and refuses one that it did not create. Delete it at the end.
- Repeat on every Windows client and server build that is to be supported. On
  Server it is not known whether `PrefetchParameters\BootId` exists; without it
  the agent keeps the marked per-process id.

```powershell
$t = '.\agent\tests\native_windows_identity.ps1'
& $t -Phase SelfTest                              # logic only, measures nothing
& $t -Phase RecordHost                            # before any other change
& $t -Phase StartTimes -AgentExe .\trapd-agent.exe
```

`RecordHost` stores the start type and state of `w32time` and of Hyper-V's
`vmictimesync`, `HibernateEnabled` and `HiberbootEnabled`. Run it on each machine
before changing any of them; `TimeChange`, `Hibernate` and `FastStartup` refuse
to start without it. Write down the hypervisor's own time synchronisation setting
yourself, the guest cannot read it.

## Restoring the machine

After the last phase, and after every aborted one:

1. `& $t -Phase RestoreHost`. It puts the recorded settings back, reads them
   again and lists what is not as recorded. Do this before deleting
   `C:\trapd-identity`.
2. Switch the time synchronisation of the hypervisor back to what it was.
3. `w32tm /resync /force`, then compare the clock with another machine.

If the script or the machine is killed during `TimeChange`, its clean-up does not
run. Left behind are then: a clock that is 10 minutes ahead or behind, a stopped
`w32time`, possibly a running `trapd-agent` copy from `C:\trapd-identity\bin`, and
its ETW sessions. Do the three steps above, end the process, and stop the
sessions that `logman query -ets` lists as `TRAPD-Agent*` with
`logman stop <name> -ets`, or restart. Without a time source set the clock with
`Set-Date`.

## Results

Each phase writes `<phase>-<time>.result.json` to `C:\trapd-identity\results`
(`-ResultDir` changes it) with one entry per check:

| Status | Meaning |
|---|---|
| `pass` | measured and correct |
| `fail` | measured and wrong |
| `not_run` | not measured, or the scenario could not be proven to have happened |

Exit code: 0 all pass, 1 a fail, 2 something open. `-Phase Summary` combines the
latest result of every phase and lists what is open. To combine two machines, or
the separate folder of `SnapshotRestore`, copy all `*.result.json` files into one
folder and pass it as `-ResultDir`.

A failed boot identity check starts with its kind:

- `false_continuity`: two kernel sessions share a `boot_id`. Blocks the method.
- `lost_correlation`: one kernel session got two. Safe, but not what D2 asks for.
- `no_host_identity`: the agent fell back to the per-process id.

Whether two samples belong to one kernel session is decided by `wininit`,
`services` and `lsass`: same PIDs and creation times means the same session. This
is independent of the values under test, and it also answers Fast Startup, where
the right answer is not known in advance. `os_counter` and `os_boot_time` judge
the two OS values the agent relies on separately.

## Order and duration

Run the phases in the order of the two tables below, `RecordHost` first and
`RestoreHost` last. Nothing has been timed on a machine. The figures are the waits
built into the script: an agent run takes at least 17 s (5 s after the ETW
session is up, 12 s to settle) plus its start, for which the script allows 60 s.

| Phase | Agent runs | At least |
|---|---|---|
| `StartTimes` | 1 | 1 min with the default `-ProcessCount` |
| `PidReuse` | 1 | 1 min, at most 16 min: it starts processes until 3 PIDs were reused, for 15 min at most |
| `SwitchOff` | 2 | 1 min |
| `AgentRestart`, `TimeChange`, `UpdateRollback` | 3 each | 1 min each |
| `Metadata` | 16 | 5 min |
| `Restart`, `ColdStart`, `Hibernate`, `FastStartup` | 2 each | 1 min plus the restart |
| `Standby` | 2 | 1 min plus the sleep, at least 1 min |
| `SnapshotRestore` | 3 | 1 min plus checkpoint, restart and restore |

## Phases without interruption (VM is enough)

| Phase | Covers |
|---|---|
| `StartTimes` | #668: ETW start time equals `GetProcessTimes` for `-ProcessCount` processes (default 200) on create and terminate, processes older than the agent, sequence numbers in the manifest. #410: PING marker, no terminate without a start time |
| `PidReuse` | #410, #413: both owners of a reused PID get exactly one stop of their own generation, and none of another |
| `SwitchOff` | default behaviour: id per process, marked, no file written |
| `AgentRestart` | #669: same `boot_id` over three agent runs, own `run_id` each |
| `Metadata` | #669: missing, empty, corrupt, oversized, unknown version, not writable |
| `TimeChange` | #669: clock 10 min forward and back. Stop time synchronisation first: `Stop-Service w32time`, and the hypervisor's (Hyper-V: `Stop-Service vmictimesync`). Restore as above |
| `UpdateRollback` | #669: `-OtherAgentExe <other version>`; add `-OtherAgentPersists` when that version also has the persisted identity |

## Phases with an interruption

Run `-Step Before`, perform the action, log on again, run `-Step After`, all with
`-AgentExe`. `After` checks the System log for the action and reports `not_run`
when it cannot find it.

| Phase | Action | Needs |
|---|---|---|
| `Restart` | `shutdown /r /t 0` | VM |
| `ColdStart` | `shutdown /s /t 0` (without `/hybrid`), then power on | VM |
| `Standby` | sleep for at least a minute, wake | hardware with S3 or modern standby |
| `Hibernate` | `powercfg /h on`, `shutdown /h`, power on | hardware |
| `FastStartup` | `HiberbootEnabled` = 1, `shutdown /s /hybrid /t 0`, power on | hardware |
| `SnapshotRestore` | see below | VM |

`powercfg /a` lists what the machine supports; the 2026-12-17 lab VM supports
none of the three sleep phases.

`SnapshotRestore` needs a `-ResultDir` that the restore does not touch, for
example a share:

1. `-Step Before`. The script stops the agent again; no agent may run when the
   checkpoint is taken.
2. With the VM running, take a checkpoint **that includes the memory**: on
   Hyper-V a *standard* checkpoint (`Set-VM -CheckpointType Standard`), not a
   production one; elsewhere a snapshot with memory. A disk-only checkpoint boots
   anew after the restore and does not test this case.
3. Restart the VM, then `-Step Diverge -ResultDir \\host\share\identity`. It
   refuses to run in the boot of `Before`.
4. Restore the checkpoint. The VM must continue where it was, without booting.
5. `-Step After -ResultDir \\host\share\identity`.

`After` is `not_run` unless the kernel session is that of `Before` and differs
from that of `Diverge`. It fails when that session then gets another `boot_id`.

The expected result is that the restored boot has its old `boot_id` again and a
new `run_id`. The agent cannot detect the restore. A checkpoint taken *while the
agent runs* also restores its `run_id` and sequence counter; that case is not
covered by the script and remains for detection on the server.

## Not covered by the script

- `ProcessSequenceNumber`: only its presence in the manifest is recorded, not
  that it is unique per boot. It stays an optional attribute.
- The installed service. After the phases pass, install the MSI, restart the service
  twice and compare `boot_id` in `C:\ProgramData\TRAPD\state\telemetry.json`. Check with a
  standard user that `boot_identity.json` can be neither read nor replaced.
- The polling fallback without ETW: its start times are unit-tested only.

## After a complete pass

Attach the result files to TRAPD#668 and TRAPD#669. The owner closed #669 and set
the method as the default on 2026-12-28 without the phases on hardware (standby,
hibernate, Fast Startup). They stay unmeasured until someone runs them.
