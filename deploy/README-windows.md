# TRAPD Agent MSI for Windows

The release asset `trapd-agent-windows-x86_64.msi` installs the x64 Rust agent
as an automatic LocalSystem service in `C:\Program Files\TRAPD Agent`.
The MSVC release uses a static CRT, so no separate Visual C++ runtime is needed.
Windows Installer controls service stop/start, repair, major upgrade and removal.
Newer product versions replace the old package in a transaction; downgrades are
rejected. Configuration and device identity survive upgrade and uninstall.

## Install

### Home users: double-click, then pair

The release MSI of the hosted TRAPD service is the installer: no separate
bootstrapper `.exe` is needed. It carries the hosted backend URL and its public
trust anchors (`ca.crt`, `command_signing.pub`), so nothing has to be configured.

1. Double-click `trapd-agent-windows-x86_64.msi` and accept the UAC prompt.
2. Open **Start menu → TRAPD → Pair this computer with TRAPD** (accept UAC again).
   It shows the pairing code and opens the pairing page in your browser.
3. Sign in to TRAPD, check that the hostname is this computer, and confirm.
   The agent then enrolls by itself.

The code is only visible to administrators on purpose: whoever sees it can
approve this computer into their own workspace. The helper
(`C:\Program Files\TRAPD Agent\pair.ps1`) elevates itself for that reason. If your
standard account elevates through a different administrator account, the browser
may open for that account; type the displayed code at the pairing page instead.
Until you confirm, the agent waits (and still stops, upgrades and uninstalls
normally); local collection starts after pairing.

A generic MSI (built without trust anchors, e.g. in forks or for self-hosted
setups) has no default backend: provision `ca.crt` and `command_signing.pub` and
pass `BACKENDURL` as described below. Anchors already present in
`C:\ProgramData\TRAPD\config` are never overwritten or removed by the MSI, so a
self-hosted installation can use either flavour. The flip side: a rotated
hosted CA is not replaced by an MSI upgrade.

### Managed or silent install

Install from an elevated PowerShell prompt:

```powershell
msiexec.exe /i .\trapd-agent-windows-x86_64.msi /qn /norestart
```

On a generic MSI this immediately starts local collection and writes
`C:\ProgramData\TRAPD\logs\events.ndjson`. Without a configured backend,
the agent collects in offline mode. To connect it, provision these files in
`C:\ProgramData\TRAPD\config` before installing (after installation the directory is
read-only for administrators, see Self-protection):

- `ca.crt`: PEM certificate authority that pins the backend TLS connection.
- `command_signing.pub`: raw 32-byte Ed25519 key for signed remote configuration.
- `agent.env`: backend URL (the MSI preserves an existing file).

```ini
TRAPD_BACKEND_URL=https://backend.example.com
TRAPD_OUTPUT=file
RUST_LOG=info
```

Device pairing is the default. For unattended enrollment pass
`ENROLLTOKENFILE=<path>` to the MSI or `-EnrollTokenFile <path>` to install.ps1.
The SYSTEM custom action reads the protected file and stages its token in the
64-bit registry. The agent reads that registry value directly and clears it
after enrollment. Only the file path belongs on the installer command line.
Remove the source file after installation.

Pass `RELEASESTATEMENTSFILE=<path>` with the release's `release-statements.ndjson`
so the first start verifies the executable against the release key, not only
against the hash baseline it records itself. The MSI stores the signature as
`config\binary.sig` only if it verifies for the installed executable; otherwise the
install continues and `agent.log` has the reason. install.ps1 passes it by
itself. An MSI install or upgrade without the property removes an
existing `binary.sig`; a repair puts back the one the guard remembered. `msiexec /f` ignores properties; repair with
`msiexec /i <msi> REINSTALL=ALL REINSTALLMODE=amus RELEASESTATEMENTSFILE=<path>`.

TLS pinning fails closed unless `TRAPD_TLS_ALLOW_SYSTEM_ROOTS=1` is explicitly
configured. First enrollment needs a reachable backend and a valid token.

### AMSI/ETW hook allowlist (`TRAPD_API_HOOK_ALLOW`)

The memory scanner reports any change to the first bytes of
`AmsiScanBuffer`, `EtwEventWrite` and `NtTraceEvent` in processes that loaded
`amsi.dll` (`evasion.amsi_patched`, `evasion.etw_patched`). Other security
products sometimes inline-hook these functions. A hook is excused without any
setting when it ends in a module with a valid signature below `Program Files`,
`Program Files (x86)` or the Defender platform directory, only administrators,
SYSTEM and TrustedInstaller can change that file and every directory above it,
and the code it jumps to equals the file. A hook that ends in a signed file
below `C:\Windows` is reported as a context signal, not as an alert.

The allowlist is for products whose hook module does not meet this, for example
because it is not signed. **It is empty by default.** List one product directory
at a time:

```text
TRAPD_API_HOOK_ALLOW=C:\Program Files\VendorEDR;C:\Program Files\OtherAV\bin
```

- Entries are `;`-separated absolute directories. A trailing `\` is implied, so
  the match stops at a directory boundary.
- An entry needs at least two levels below the drive (`C:\Program Files\X`,
  or `\\server\share\dir`). Drive roots, relative paths, `.`/`..`, and anything
  under `C:\Windows` are rejected; the agent logs a warning with the count of
  rejected entries and logs the active list at startup.
- An excused hook must also jump into a module that is not in a user-writable
  location and whose file and directory only administrators, SYSTEM or
  TrustedInstaller can write. Early returns, jumps into unbacked memory and any
  other byte change are never excused.
- The list cannot excuse a hook that runs through private memory which does more
  than jump: there is no module to match. Such hooks are reported as
  `jump_to_unbacked_memory`; the backend keeps both rules in shadow until they
  were measured with real products.
- Add only directories of products you have verified. Every entry is a place
  where an attacker with admin rights could hide an AMSI/ETW bypass.

An optional `trapd-agent-windows-install.ps1` release selector downloads the MSI
and its checksum from the release CDN (`https://updates.trapd.de`, channel
pointer `agent/channels/<channel>.json`, see `RELEASE-RUNBOOK.md`), with
`-Channel stable` (default) or `-Channel beta`. It invokes
Windows Installer; it does not replace service binaries independently. The
SHA256 file comes from the same release, so it proves integrity only. The script
therefore also requires a valid Authenticode signature (`Get-AuthenticodeSignature`
status `Valid`) and fails closed unless the signer matches `-ExpectedThumbprint`
(or env `TRAPD_SIGNER_THUMBPRINT`). Obtain this certificate pin through a
trusted provisioning channel. An optional `-ExpectedPublisher` adds a publisher
name check. Update the pin before distributing a release with a rotated certificate.
Release builds are signed (see "Signing" below); SmartScreen still warns on a
download until the publisher has reputation.

## Collected data and platform coverage

| Data / path | Windows implementation |
|---|---|
| System snapshots | CPU, RAM, uptime and OS via sysinfo |
| Process create/terminate | Real-time **ETW** (Microsoft-Windows-Kernel-Process): every start and stop with parent PID, image path, native creation time; command line, account and SHA256 enriched from the live process. Catches short-lived processes polling misses. Falls back to 3-second polling when ETW is disabled (`etw_enabled=false`) or the session cannot start. |
| Image / DLL load | ETW image-load events; a protected-process image loaded from a user-writable folder raises a DLL side-load finding |
| TCP connections | Real-time **ETW** (Microsoft-Windows-Kernel-Network) connect/accept with owning PID, or the native IP Helper tables when ETW is off |
| DNS | Real-time **ETW** (Microsoft-Windows-DNS-Client) completed queries with the querying process — feeds IOC-domain and DNS-tunnel detection |
| File changes | ReadDirectoryChangesW via notify, with live configuration reload |
| File integrity | Periodic SHA256 baseline, content changes and deletion in the shared filesystem schema |
| Authentication | Security events 4624/4625, target user and remote IP/port when the event supplies them; requires Windows audit policy |
| Native logs | Security, System, Application, Sysmon, WMI-Activity and PowerShell channel reads have individual status in heartbeat coverage. Persisted cursors track record IDs |
| Application log files | Shared file readers discover IIS/HTTPERR, Apache, nginx and database logs. Operators can configure file sources and a UDP syslog listener. The systemd journal and Unix datagram socket are Linux sources. |
| Additional ETW providers | Driver loads, named pipes and AMSI depend on provider availability. Heartbeat coverage includes provider state and ETW loss. Script content capture requires opt-in. |
| Registry persistence | Snapshot and diff of a fixed table of persistence and hijack keys (Run, services, IFEO, Winlogon, per-user COM servers and UAC shell handlers, scheduled tasks), woken by change notifications. A separate ETW session (Microsoft-Windows-Kernel-Registry, filtered in the agent) adds the writing process and values that exist for less than a poll interval; `registry_writer_etw_enabled=false` in the signed config switches it off. Heartbeat coverage reports its state and counters. The ETW part is not yet verified on a Windows host. |
| Device changes | SetupAPI compares USB snapshots every five seconds. An attachment and removal between snapshots can be missed. Serial capture defaults off. |
| Process memory | The Windows sweep inspects live processes for memory findings when memory scanning is enabled. OS access rights limit inspection. |
| Interactive sessions | Session open/close via native Terminal Services API |
| Inventory | OS/hardware, disks, native adapter addresses/MAC/status, machine software from both registry views, local users, TCP listeners, SBOM and CVE correlation |
| Detection | Shared IOC, behaviour, IOA and Sigma engine, plus Windows LOLBin / persistence / defense-evasion / credential-access rules (`detection/windows_rules.rs`); Windows process events project to product `windows`; signed config reloads Sigma, anomaly switches, suppressions and per-rule modes |
| Coverage transparency | Heartbeat reports the effective sensor state (ETW session health, events lost, audit-policy state, how decoys are watched) and shadow-mode rule hit counts, so "not seen" is never shown as "did not happen" |
| Backend | Shared enrollment, signed config, heartbeat, inventory and authenticated event ingest |
| Delivery diagnostics | Persistent queue with restart recovery, telemetry report and `diagnostics telemetry` |
| Honeytokens | Operator-listed file decoys **and** operator-approved adaptive decoys that fit each user (role, naming style, a cold directory the user owns but has not touched for weeks — never the desktop or a synced folder). Per-host generated bait, timestamp camouflage, not-content-indexed. Reads attributed to a process/account via a read-audit SACL + 4663 and graded (owner-interactive vs. foreign) to keep false alarms down. Deployment/health events and ownership-verified cleanup during MSI removal; legacy registry decoys removed, no longer planted. Adaptive learning is opt-in (`deception_activity_learning_enabled`), local-only, purged on disable/uninstall. |

See the [Linux and Windows parity matrix](../docs/quality/telemetry-verification-audit.md#coverage-visibility-and-parity) for collector limits.

Windows honeytoken ownership is persisted in `<state>/windows_honeytoken_deployments.json`.
Cleanup removes only registered, unchanged artifacts; file identity and content are
checked before deletion. Modified files and preexisting registry values are preserved,
and registry container keys remain. Registered paths are considered for cleanup even
after configuration removes them. On upgrade, legacy decoys without ownership records
are preserved with a warning rather than adopted or deleted automatically.

The ETW sensor is user-mode: no kernel driver is installed. It therefore does
**not** capture LSASS handle access. An existing, configured Sysmon channel can
supplement it with observed memory-capable process access signals; TRAPD does
not install its driver or claim complete kernel coverage. An attacker with
administrator rights can stop
the `TRAPD-Agent` session itself — that stop is detected and reported, but not
prevented. There is also no packet/TLS sensor, no Linux rootkit/memory scanner,
no Linux CIS audit, no systemd journal reader, no Linux
session forensics, and no Linux prevention/response enforcement in this package.
When ETW is disabled, process polling falls back to its documented short-event
gaps. While ETW provides process events, the poller maintains a baseline.
It does not report a cross-view gap count. The current fallback boot ID changes on agent
restart; native process creation time still distinguishes PID reuse within a run.

ETW process-creation command lines are read from the live process, so a process
that exits within microseconds may yield a start event without its command line
(marked in `enrichment`); 4688 Security-event command lines (requiring the audit
policy) now produce structured process records. Security 4657 and an existing
Sysmon channel supplement registry polling with persisted operation records.
See [native event prerequisites and coverage limits](../docs/windows-native-event-coverage.md).

Default file roots are `%SystemRoot%\System32\drivers\etc` and
`%PUBLIC%\Documents`. Explicit Windows `fs_watch_paths` and `fim_paths` in signed
configuration replace those roots. FIM scans cap files (10,000), individual
files (16 MiB), total reading (128 MiB) and scan time (10 s). An incomplete scan
keeps the prior baseline and logs its failure. Event logs begin at their current
tail on first start and resume persisted record IDs on subsequent starts.

## Service, state and removal

```powershell
Get-Service trapd-agent
Restart-Service trapd-agent
trapdctl status     # runs? enrolled? connected? (PowerShell as administrator)
trapdctl version
trapdctl help
& 'C:\Program Files\TRAPD Agent\trapd-agent.exe' diagnostics telemetry
msiexec.exe /x .\trapd-agent-windows-x86_64.msi /qn /norestart
```

`trapdctl` works in every PowerShell opened after the installation: the MSI adds
`C:\Program Files\TRAPD Agent\bin` to the machine `PATH`. It only shows, it changes
nothing. `trapdctl status` exits with 0 when the agent runs, 1 when it does not or
its state is unknown, and 2 for a wrong command. Hosts that got this version by
self-update have no `trapdctl` until the next MSI; use `trapd-agent.exe ctl status`.

The data tree is restricted to SYSTEM and Administrators. State, configuration,
logs and enrollment registry settings are retained after uninstall for a later
reinstall. MSI removal stops/removes the service, removes the executable,
revokes planted decoys and deletes the learned activity profile
(`state\deception_activity.json`). An upgrade keeps the profile. Use MSI removal for an MSI-managed installation.

If MSI removal fails in the `CleanupDecoys` step, the cause is in
`C:\ProgramData\TRAPD\logs\agent.log`. Decoy removal there is best effort; the
step fails only when TRAPD containment firewall rules cannot be removed
(leftover rules would keep the host isolated once the agent is gone). Restore
the Windows Firewall services (`BFE`, `MpsSvc`) or delete the TRAPD rule group
manually, then repeat the removal.

### Developer-only `install` / `uninstall` verbs

`trapd-agent.exe install` / `uninstall` register and delete the service
directly. They bypass the MSI (no recovery actions, no directory ACLs, and
`uninstall` deletes the binary behind Windows Installer's back), so they are
for development builds only and **refuse to run on a machine the MSI manages**
(`HKLM\SOFTWARE\TRAPD\Agent`, `Installed=1`). That marker survives MSI removal
by design (configuration is retained), so a developer machine that once had the
MSI must set `TRAPD_ALLOW_DEV_INSTALL=1` to use the verbs. Never use them on a
production host. The registered service path is quoted by the service API
whenever it contains spaces, so it is not an unquoted-service-path
(CWE-428) risk.

### Logs and the Windows Event Log

`C:\ProgramData\TRAPD\logs\agent.log` rotates at 10 MiB and keeps three
generations (`agent.log.1` to `agent.log.3`). If the file cannot be opened,
logging falls back to stderr (invisible for a service). Service start, stop and
fatal start-up errors are also written to the **Application** event log under
the source `TRAPD Agent` (event ids 1 started, 2 stopped, 3 fatal). The service
registers that source itself at start-up (the MSI is not involved); the key
`HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\TRAPD Agent`
remains after removal, which is harmless. Messages are short summaries on
purpose, because the Application log is readable by standard users; details stay
in `agent.log`.

### Service status

The service reports `START_PENDING` (with checkpoints and a wait hint) while it
initialises and `RUNNING` only after the binary-integrity check has passed, so a
tampered binary never appears as running. Waiting for pairing/enrollment happens
in `RUNNING` and still honours stop. On stop it reports `STOP_PENDING`; if
background tasks (Event Log reads, firewall calls) do not finish within 10 s
they are abandoned so the stop cannot hang.

### Self-update and the MSI version

A signed self-update (when a release key is provisioned) replaces
`trapd-agent.exe` without changing what Windows Installer recorded: *Apps &
features* keeps showing the version of the MSI that was installed, while
`trapd-agent.exe --version`, the heartbeat and the Event Log entry show the
running version. Editing Windows Installer's own uninstall entry is deliberately
not done (it is owned by the MSI and rewritten on repair). Consequences: use the
reported agent version for inventory; a *repair* or reinstall of an older MSI
puts that MSI's binary back (and resets the integrity baseline), and a newer MSI
upgrades normally. The update helper only runs from a staging directory that is
private to SYSTEM and Administrators and launches a copy whose hash it has
re-verified while holding it write-locked.

## Build and verification

On Windows, install WiX 4.0.6 and its utility extension, then build:

```powershell
dotnet tool install --global wix --version 4.0.6
wix extension add -g WixToolset.Util.wixext/4.0.6
cargo build --release --target x86_64-pc-windows-msvc --manifest-path agent/Cargo.toml
.\deploy\windows\build-msi.ps1 -AgentExe target\x86_64-pc-windows-msvc\release\trapd-agent.exe
```

To bake the hosted anchors locally, put `ca.crt` (PEM), `command_signing.pub`
(raw 32 bytes) and `backend_url` (plain https URL) into a directory and pass
`-TrustDir <dir>` to `build-msi.ps1`; it rejects anything else (private keys,
stray text, non-https or oddly quoted URLs). `verify-baked-msi.ps1` checks a
built package without installing it. Add `release_signing.pub` (raw 32 bytes,
from `TRAPD_HOSTED_RELEASE_PUBKEY`) to bake the release key: the Windows agent
self-updates like the Linux one and installs only releases whose signed
statement verifies against `C:\ProgramData\TRAPD\config\release_signing.pub`
(without it the updater does not start). Agents with a compiled root set
verify v2 bundles (`release-windows.bundle.json`: root, delegation, release
statement) instead; see `RELEASE-RUNBOOK.md`, trust chain v2.

The v2 trust state (cached delegations, delegation and release epoch floors,
pending finalization) lives in `C:\ProgramData\TRAPD\config\trust`. The
service gives it its own protected ACL, independent of the config folder and of
`TRAPD_LEGACY_ACLS`: owner SYSTEM, SYSTEM full control, Administrators read and
execute, inheritance from the parent disabled. It is applied at service start
(when the folder exists) and before every trust state write, and every file in
the folder is reset to the same access; links in it are removed and a subfolder
is refused. If the ACL cannot be applied, the trust state is not written and the
update fails. Hosts installed by older MSIs, whose config folder grants
Administrators full control, are corrected this way. Unlike
Linux there is no privilege split: on Linux the agent service has
read-only access to `/var/lib/trapd-trust` and only the root apply helper
writes it; on Windows the service and the apply helper it spawns both run as
SYSTEM, so a compromised agent process can also write the trust state. At
agent start the service retries a trust finalization that a crash left
pending, but only when no update is staged and no rollback is unfinished
(Linux wakes the root helper for the same retry).

`.github/workflows/windows-package.yml` builds and tests on a native Windows
runner. The acceptance test runs on the generic MSI (it asserts that an install
without a backend never contacts one); the hosted MSI differs only by the two
trust files and the default `BACKENDURL`. It is built when the repository
variables `TRAPD_HOSTED_BACKEND_URL`, `TRAPD_HOSTED_CA_PEM` and
`TRAPD_HOSTED_COMMAND_PUBKEY` (base64 of the raw key) are all set; all values are
public. `deploy/windows/test-msi.ps1` installs the MSI and checks service startup,
offline collection, ACLs, a pinned TLS test backend, signed configuration, process/Sigma/TCP/file/FIM/
event-log telemetry, heartbeat, inventory, durable replay after an outage and
restart, MSI repair, failed-upgrade rollback, major upgrade, downgrade rejection and uninstall. The release job waits
for that acceptance job before publishing the MSI. Test logs are uploaded as CI
artifacts. Running this test requires an isolated Windows machine with admin
rights; it installs a service and generates synthetic security telemetry.

## Policy trust record (switched off)

The record of accepted policy revisions, consumed commands and signed time
(`AGENTS.md`, *Policy trust record*) is implemented for Windows but **not
active**: `WINDOWS_TRUST_VERIFIED_ON_VM` in `agent/src/trust/mod.rs` is `false`.
The agent creates no record and no pipe, does not report `policy_statement` and
keeps using `config_issued_at.json` and `command_nonces.json`. No environment
variable, configuration or backend message changes that; only a release does,
after the acceptance below.

### Design

- **Owner.** The `trapd-agent` service holds the record in
  `C:\ProgramData\TRAPD\config\trust` (owner SYSTEM, SYSTEM full control,
  Administrators read). It checks that the folder really carries this ACL and
  otherwise accepts no config or command. There is no second service: both would
  run as [LocalSystem](https://learn.microsoft.com/windows/win32/services/localsystem-account),
  whose privileges include debugging other processes and taking ownership, so it
  would be more privileged code without a boundary. The MSI is unchanged.
- **Commit.** Temp file, `FlushFileBuffers`, then
  [`MoveFileEx`](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw)
  with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`. If another program
  holds the record open without sharing deletion, the commit fails and nothing
  is applied or executed.
- **Clock.** `GetTickCount64`, which
  [accounts for sleep and hibernation](https://learn.microsoft.com/windows/win32/sysinfo/interrupt-time);
  `QueryUnbiasedInterruptTime` does not. The boot id is a random value in the
  volatile key `HKLM\SOFTWARE\TRAPD\Agent\Boot`. Such a key
  [is lost only in a full shutdown](https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regcreatekeyexw),
  so fast startup counts as the same boot. A wrong or missing id only makes the
  time bound too low.
- **Uninstall.** After the first policy statement a token needs a signed time
  newer than itself. The MSI checks the token before it stops the service, so the
  check asks the running agent over `\\.\pipe\trapd-trust` (SYSTEM only, no remote
  clients, server verified against the service's process id, status only). The
  question starts a heartbeat, which brings the signed time. The agent must be
  running and reach its backend; otherwise the uninstall is refused with
  `rejected_time_uncertain` and nothing is removed.
- **Upgrade, repair, uninstall.** The folder belongs to no MSI component, so the
  record survives all three. A reinstall continues with it.

### Limits

- Not protected against SYSTEM, and therefore not against an administrator or a
  compromised agent process. On Linux the agent cannot write its record.
- The durability of a rename rests on NTFS and the drive honouring the
  write-through; Microsoft documents no atomicity guarantee for `MoveFileEx`.
- A restored VM snapshot restores the record too; the backend sees the rollback.
- An older or gated-off build that finds a record refuses every config and
  command. Install the newer version again with the MSI.

### Acceptance on a Windows VM

Use a clean snapshot of Windows 11 and of Windows Server with a test backend that
signs statements, bindings and time. Build the MSI with the constant set to
`true`, then:

1. **ACL and boot id.** As SYSTEM (scheduled task or `psexec -s`) run the agent's
   test executable with `native_system_trust_ --ignored`.
2. **Migration.** Install the current release, accept a config and a command,
   upgrade. The record exists, the old config is `AlreadyApplied`, the old
   command is refused, and editing the two old files changes nothing.
3. **Revisions.** Accept revision 7, then send 6, 7 with other content, and a
   config without a statement: all refused, the conflict is in the heartbeat.
4. **Consumption.** Kill the service between consumption and result
   (`taskkill /f`), and separately cut the VM's power, 20 times each during a
   command stream. The record is readable every time, no command runs twice, the
   open one is reported as `interrupted_unknown`.
5. **Time.** Sleep, hibernate, shut down with fast startup, restart and set the
   clock back a day. The time bound never passes real time, continues after the
   first three, and stands still after the restart. A destructive command is
   refused until a new signed time arrived.
6. **Access.** A standard user can neither read nor write the folder or open the
   pipe; an administrator can read the record but not write it or open the pipe.
7. **Stop and uninstall.** With an accepted statement: `maintenance --purpose
   stop` and `msiexec /x` succeed with a fresh token within 90 s. With the service
   stopped, and with the backend unreachable, the uninstall is refused and the
   agent stays complete.
8. **Lifecycle.** Repair, major upgrade, failed upgrade with rollback, uninstall
   and reinstall keep the record and its counter. `deploy/windows/test-msi.ps1`
   passes with this build.

Record the results with the change that sets the constant to `true`.

## Self-protection

- Process death: SCM recovery actions restart the service (configured by the MSI).
- Service DACL: SYSTEM full control; Administrators may query, start, interrogate and
  read the service but cannot stop, reconfigure, delete or re-ACL it, and an `OWNER
  RIGHTS` entry removes the owner's implicit WRITE_DAC. `sc stop`, `Stop-Service`,
  `sc config` and `sc sdset` from an elevated shell are refused. The sanctioned stop is
  `trapd-agent.exe maintenance --purpose stop --token-file <file>`: the command pre-checks
  the token, hands it to the service and the service, running as SYSTEM, verifies and
  claims it itself before it stops. MSI install, repair, upgrade and removal and the
  signed self-update run as SYSTEM and are unaffected. Helpdesk `Stop-Service` no longer
  works; use the token.
- Registry and directories: `HKLM\SYSTEM\CurrentControlSet\Services\trapd-agent` and
  `HKLM\SOFTWARE\TRAPD\Agent` grant SYSTEM full control and Administrators read; the
  install, data, config, state and log directories grant SYSTEM full control and
  Administrators read and execute. Consequently `agent.env`, the trust anchors and the
  state cannot be edited from an elevated shell: set `BACKENDURL`/`ENROLLTOKEN` through
  the MSI, or place files in `config\` before installing. Developers running the agent
  by hand should use `TRAPD_STATE_DIR`/`TRAPD_CONFIG_DIR` outside `ProgramData`.
- Detection, not prevention: an administrator with take-ownership or `SeDebugPrivilege`
  can still bypass these ACLs. The agent re-reads them at start and every 10 minutes,
  watches the service key with `RegNotifyChangeKeyValue`, re-applies the expected ACLs
  and reports `selfprotect.service_acl_changed` / `selfprotect.service_registry_changed`
  (high, T1562.001).
- Rollback: `msiexec /i ... TRAPD_LEGACY_ACLS=1` restores the previous service,
  registry and directory ACLs and writes a marker (`HKLM\SOFTWARE\TRAPD\Agent\LegacyAcls`)
  that switches the drift check off. The property is not remembered; pass it on every
  upgrade, otherwise the upgrade hardens the host.
- Maintenance tokens need `maintenance_signing.pub` in `config\`. The hosted MSI bakes it
  in when `TRAPD_HOSTED_MAINTENANCE_PUBKEY` (base64, 32 bytes) is set; otherwise provision
  it like `release_signing.pub`.
- Guard pair: the MSI installs a second service, `trapd-guard` (the same executable run as
  `trapd-agent.exe guard`, same protected DACL, depends on `trapd-agent`). Agent and guard
  watch each other: process-handle wait for death, a ping every 2 s over a SYSTEM-only named
  pipe (`\\.\pipe\trapd-guard`) for suspension, hung after 10 s of silence. The survivor
  terminates a hung peer, restarts the service (at most 3 times per 10 minutes) and reports
  `selfprotect.peer_lost` (`peer`, `reason` died|hung, `announced_stop`,
  `maintenance_authorized`); a binary that fails its integrity check is not restarted
  (`selfprotect.peer_binary_tampered`). Every 2 minutes the guard also compares the program
  with the last valid release signature it saw (`state\binary_signature.json`): a signature
  that was removed or no longer verifies, or an unsigned replacement, raises the same rule
  with `evidence.problem`, even if `binary.sha256` was rewritten. The guard has no backend credentials: it leaves
  records in `state\guard-events\` and the agent ships them. A stop with a maintenance token,
  uninstall or upgrade marker is announced to the guard and is neither restarted nor reported;
  token and uninstall stops end both services. `TRAPD_GUARD=0` in `agent.env` switches the
  pair off. Stopping both within the same ~10 s needs purpose-built tooling and shows up as a
  heartbeat gap at the backend.
- Process mitigation policies (best effort, logged on failure): legacy extension
  points disabled, no images from remote shares or low-integrity locations.
- While running, the agent re-hashes its executable every 15 minutes and raises
  `selfprotect.binary_modified` (Critical) when it no longer matches the
  baseline; coverage reports `binary_integrity`. It does not stop itself: the
  next start fails closed.
- Collectors that exit with an error are restarted with exponential backoff
  (5 s up to 5 min) and listed in coverage `failed_collectors`; a wedged
  pipeline consumer, event-log or ETW loop (no progress for 2-3 minutes) is
  listed in coverage `stalled_components`.

## Signing (SignPath, required for releases)

The workflow signs the final MSI through the SignPath GitHub action. Release
builds (`release.yml`, tag `v*`) pass `require_signing: true`, so the job fails
unless `secrets.SIGNPATH_API_TOKEN` and the repository variables
`SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and `SIGNPATH_SIGNING_POLICY_SLUG`
are configured (`SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` is optional). CI and PR
builds (`ci.yml`) leave it unset and ship an unsigned MSI with a notice. The signed
package replaces the unsigned one before the checksum is taken, and the job fails
if the signature is not valid. The calling workflow must pass the secret
(`secrets: inherit`) and grant the job `actions: read` for the SignPath action.
SignPath's artifact configuration must sign `*.msi` inside the uploaded
`unsigned-msi` artifact. Publish the signing certificate's thumbprint or
subject so users can pass it to `install.ps1`.

Not covered yet: the `trapd-agent.exe` inside the MSI and the standalone
`trapd-agent-windows-x86_64.exe` asset are unsigned (signing the executable
changes its hash, which the signed release statement covers, so it has to happen
before that statement is created). Signed self-update is available once the
release and command keys are provisioned (see `stage-trust.ps1`); otherwise
updates ship as a new MSI.

Packaging references: [WiX services](https://docs.firegiant.com/wix/schema/wxs/serviceinstall/),
[utility service recovery](https://docs.firegiant.com/wix/schema/util/serviceconfig/),
[Windows Installer ACLs](https://docs.firegiant.com/wix/schema/wxs/permissionex/).
